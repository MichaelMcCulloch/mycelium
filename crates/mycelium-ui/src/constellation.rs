// SPDX-License-Identifier: AGPL-3.0-or-later
//! Sovereign Device Constellation Manifest, Crockford Recovery Key Coding, & `MYZ9` Wire Compression.

use std::cell::RefCell;
use std::collections::HashSet;
use std::io::Read;
use std::sync::{Mutex as StdMutex, OnceLock};
use flate2::{Compress, Compression, FlushCompress, Status, read::ZlibDecoder};
use mycelium_caps::{
    CAP_ADMIN_ROTATE, CAP_SOCIAL_PLAINTEXT_MASK, HardwarePostureTier,
    authorize_principal_speaks_for_kernel, principal_holds_author_content,
    principal_holds_blind_infra_cap, principal_holds_read_decrypt_for_scope,
};
use mycelium_crypto::{CryptoSubstrate, Suite03MlKem1024MlDsa87};
use rand_core::{TryRng, UnwrapErr};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;
use crate::error::UiError;
use crate::verified_kernels::{
    MAX_CONSTELLATION_DEVICES, MAX_MYZ9_UNCOMPRESSED_FRAME_BYTES, MAX_PRE_DECOMP_WIRE_FRAME_BYTES,
    authorize_myz9_wire_frame_2mib, authorize_pre_decompression_wire_frame,
};

/// Maximum scrubbed profile avatar or cover banner image size (`512 KiB`).
pub const MAX_PROFILE_IMAGE_BYTES: usize = 512 * 1024;
/// Maximum character length of a user-visible device label (`48` chars).
pub const MAX_DEVICE_LABEL_CHARS: usize = 48;
/// Domain-separation prefix for `SignedDeviceManifest` signatures (`Suite 0x03`).
pub const DEVICE_MANIFEST_SIG_CTX: &[u8] = b"mycelium-principal-speaks-for-manifest";
/// Magic header prefixing zlib-compressed payloads (`MYZ9`).
pub const COMPRESSED_WIRE_MAGIC: &[u8; 4] = b"MYZ9";
/// Maximum decompressed `MeshSyncFrame` CBOR payload (`32 MiB`) before `MYZ9` compression / after decompression.
pub const MAX_SYNC_FRAME_DECOMPRESSED_BYTES: usize = 32 * 1024 * 1024;
/// Maximum byte length of additive forward-compatible `signed_ext_tail` on [`SignedDeviceManifest`] (`16 KiB`).
pub const MAX_MANIFEST_SIGNED_EXT_TAIL_BYTES: usize = 16 * 1024;
const RECOVERY_CSUM_DOMAIN: &[u8] = b"MYC-RECOVERY-CSUM-V1";
const CROCKFORD_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Active leaf principal bound to a sovereign `RootId` inside [`SignedDeviceManifest`]
/// with attenuated `SpeaksFor` capability rights and hardware attestation posture.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConstellationDeviceEntry {
    pub device_id: [u8; 32],
    #[serde(with = "serde_bytes")] pub device_sig_vk: Vec<u8>, #[serde(with = "serde_bytes")] pub static_kem_ek: Vec<u8>,
    pub preimage_anchor_24: [u8; 24], pub label: String, pub added_hlc_ms: u64,
    pub cap_rights: u16, pub posture_tier: HardwarePostureTier,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform_cred_cbor: Option<Vec<u8>>,
}
/// Sovereign `RootId`-signed constellation manifest authorizing active `DeviceId` limbs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedDeviceManifest {
    pub root_id: [u8; 32], #[serde(with = "serde_bytes")] pub root_sig_vk: Vec<u8>,
    pub epoch: u64, pub updated_hlc_ms: u64,
    pub devices: Vec<ConstellationDeviceEntry>, pub revoked_device_ids: Vec<[u8; 32]>,
    #[serde(with = "serde_bytes")] pub root_sig: Vec<u8>,
    #[serde(default, skip_serializing_if = "Vec::is_empty", with = "serde_bytes")]
    pub signed_ext_tail: Vec<u8>,
}

const MANIFEST_CACHE_SHARDS: usize = 64;
const MANIFEST_CACHE_PER_GEN: usize = 256;

struct ManifestCacheShard {
    hot: HashSet<[u8; 32]>,
    warm: HashSet<[u8; 32]>,
}

impl ManifestCacheShard {
    fn new() -> Self {
        Self { hot: HashSet::with_capacity(MANIFEST_CACHE_PER_GEN), warm: HashSet::new() }
    }

    fn contains(&mut self, digest: &[u8; 32]) -> bool {
        if self.hot.contains(digest) {
            return true;
        }
        if self.warm.remove(digest) {
            self.insert(*digest);
            return true;
        }
        false
    }

    fn insert(&mut self, digest: [u8; 32]) {
        if self.hot.contains(&digest) {
            return;
        }
        self.warm.remove(&digest);
        if self.hot.len() >= MANIFEST_CACHE_PER_GEN {
            self.warm = core::mem::replace(&mut self.hot, HashSet::with_capacity(MANIFEST_CACHE_PER_GEN));
        }
        self.hot.insert(digest);
    }
}

static VERIFIED_MANIFEST_DIGESTS: OnceLock<[StdMutex<ManifestCacheShard>; MANIFEST_CACHE_SHARDS]> = OnceLock::new();

fn verified_manifest_shard(digest: &[u8; 32]) -> &'static StdMutex<ManifestCacheShard> {
    let shards = VERIFIED_MANIFEST_DIGESTS.get_or_init(|| core::array::from_fn(|_| StdMutex::new(ManifestCacheShard::new())));
    &shards[usize::from(digest[0]) & (MANIFEST_CACHE_SHARDS - 1)]
}

fn manifest_verify_digest(msg: &[u8], root_sig_vk: &[u8], root_sig: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(msg);
    hasher.update(&(root_sig_vk.len() as u32).to_le_bytes());
    hasher.update(root_sig_vk);
    hasher.update(&(root_sig.len() as u32).to_le_bytes());
    hasher.update(root_sig);
    *hasher.finalize().as_bytes()
}

fn ct_eq_slice(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && core::hint::black_box(a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y))) == 0
}

impl SignedDeviceManifest {
    fn canonical_sign_bytes(&self) -> Result<Vec<u8>, UiError> {
        let mut out = Vec::with_capacity(512);
        ciborium::into_writer(&(self.root_id, self.epoch, self.updated_hlc_ms, &self.devices, &self.revoked_device_ids), &mut out)
            .map_err(|e| UiError::InvalidIpcRequest(format!("encode SignedDeviceManifest: {e}")))?;
        for d in &self.devices {
            out.extend_from_slice(&d.device_id);
            out.extend_from_slice(&d.cap_rights.to_le_bytes());
            out.push(d.posture_tier.as_u8());
            if let Some(ref cred_cbor) = d.platform_cred_cbor {
                out.extend_from_slice(&(cred_cbor.len() as u32).to_le_bytes());
                out.extend_from_slice(cred_cbor);
            }
        }
        out.extend_from_slice(&self.signed_ext_tail);
        Ok(out)
    }

    /// Construct and Suite-`0x03` sign a [`SignedDeviceManifest`].
    pub fn sign(
        root_id: [u8; 32], root_sig_vk: Vec<u8>, root_sig_sk: &[u8], epoch: u64, updated_hlc_ms: u64,
        devices: Vec<ConstellationDeviceEntry>, revoked_device_ids: Vec<[u8; 32]>,
    ) -> Result<Self, UiError> {
        if epoch == 0 || devices.is_empty() || devices.len() > MAX_CONSTELLATION_DEVICES {
            return Err(UiError::InvalidIpcRequest(format!("constellation epoch/count out of bounds: epoch={epoch}, len={}", devices.len())));
        }
        if !ct_eq_slice(blake3::hash(&root_sig_vk).as_bytes(), &root_id) {
            return Err(UiError::InvalidIpcRequest("root_sig_vk does not match root_id".into()));
        }
        let mut manifest = Self {
            root_id,
            root_sig_vk,
            epoch,
            updated_hlc_ms,
            devices,
            revoked_device_ids,
            root_sig: Vec::new(),
            signed_ext_tail: Vec::new(),
        };
        let msg = manifest.canonical_sign_bytes()?;
        manifest.root_sig = Suite03MlKem1024MlDsa87.sig_sign(root_sig_sk, &msg, DEVICE_MANIFEST_SIG_CTX)?;
        Ok(manifest)
    }

    /// Verify root key binding, device key bindings, non-revocation, and `Suite 0x03` signature.
    #[must_use] pub fn verify(&self) -> bool {
        if self.epoch == 0
            || self.devices.is_empty()
            || self.devices.len() > MAX_CONSTELLATION_DEVICES
            || self.signed_ext_tail.len() > MAX_MANIFEST_SIGNED_EXT_TAIL_BYTES
        {
            return false;
        }
        if self.root_sig_vk.is_empty() || self.root_sig.is_empty() || !ct_eq_slice(blake3::hash(&self.root_sig_vk).as_bytes(), &self.root_id) { return false; }
        let revoked: HashSet<[u8; 32]> = self.revoked_device_ids.iter().copied().collect();
        let mut seen = HashSet::with_capacity(self.devices.len());
        let devices_ok = self.devices.iter().all(|d| {
            !revoked.contains(&d.device_id)
                && seen.insert(d.device_id)
                && !d.device_sig_vk.is_empty()
                && ct_eq_slice(blake3::hash(&d.device_sig_vk).as_bytes(), &d.device_id)
        });
        if !devices_ok { return false; }
        let Ok(msg) = self.canonical_sign_bytes() else { return false; };
        let digest = manifest_verify_digest(&msg, &self.root_sig_vk, &self.root_sig);
        let shard = verified_manifest_shard(&digest);
        if shard.lock().is_ok_and(|mut c| c.contains(&digest)) {
            return true;
        }
        let ok = Suite03MlKem1024MlDsa87.sig_verify(&self.root_sig_vk, &msg, &self.root_sig, DEVICE_MANIFEST_SIG_CTX);
        if ok && let Ok(mut cache) = shard.lock() {
            cache.insert(digest);
        }
        ok
    }

    /// Returns the deterministic 32-byte BLAKE3 manifest digest binding canonical
    /// manifest bytes, root verifying key, and Suite-`0x03` signature.
    #[must_use]
    pub fn manifest_digest(&self) -> [u8; 32] {
        match self.canonical_sign_bytes() {
            Ok(msg) => manifest_verify_digest(&msg, &self.root_sig_vk, &self.root_sig),
            Err(_) => [0u8; 32],
        }
    }

    /// Returns `true` iff `did` is present in `devices` and not listed in `revoked_device_ids`.
    #[must_use] pub fn is_device_active(&self, did: &[u8; 32]) -> bool { self.devices.iter().any(|d| &d.device_id == did) && !self.revoked_device_ids.contains(did) }
    /// Returns `true` iff `did` is listed in `revoked_device_ids`.
    #[must_use] pub fn is_device_revoked(&self, did: &[u8; 32]) -> bool { self.revoked_device_ids.contains(did) }

    /// Returns the active, non-revoked [`ConstellationDeviceEntry`] for `did`, if any.
    #[must_use]
    pub fn device_entry(&self, did: &[u8; 32]) -> Option<&ConstellationDeviceEntry> {
        if self.revoked_device_ids.contains(did) {
            return None;
        }
        self.devices.iter().find(|d| &d.device_id == did)
    }

    /// Returns the effective `SpeaksFor` capability bitmask for `did`, or `0` if missing or revoked.
    #[must_use]
    pub fn effective_rights_for_device(&self, did: &[u8; 32]) -> u16 {
        self.device_entry(did).map_or(0, |d| d.cap_rights)
    }

    /// Returns the hardware attestation posture tier for `did` if active and not revoked.
    #[must_use]
    pub fn posture_for_device(&self, did: &[u8; 32]) -> Option<HardwarePostureTier> {
        self.device_entry(did).map(|d| d.posture_tier)
    }

    /// Evaluates the externally verified [`HardwarePostureTier`] for active device `did` at `now_unix_s`.
    ///
    /// If `entry.posture_tier` claims [`HardwarePostureTier::HardwareTee`] or
    /// [`HardwarePostureTier::DedicatedHsm`], decodes `platform_cred_cbor` and verifies it via
    /// [`mycelium_keystore::verify_platform_cred`] (`cred.peer_id == *did`,
    /// `HardwareBacked | SelfMeshInherited`); if missing or invalid, clamps external EigenTrust
    /// posture to [`HardwarePostureTier::UnattestedSoftware`].
    #[must_use]
    pub fn verified_external_posture_for_device(&self, did: &[u8; 32], now_unix_s: u64) -> HardwarePostureTier {
        let Some(entry) = self.device_entry(did) else {
            return HardwarePostureTier::UnattestedSoftware;
        };
        match entry.posture_tier {
            HardwarePostureTier::UnattestedSoftware => HardwarePostureTier::UnattestedSoftware,
            claimed @ (HardwarePostureTier::HardwareTee | HardwarePostureTier::DedicatedHsm) => {
                let Some(ref cred_cbor) = entry.platform_cred_cbor else {
                    return HardwarePostureTier::UnattestedSoftware;
                };
                let Ok(cred) = mycelium_keystore::PlatformCredAttestation::from_cbor_bytes(cred_cbor) else {
                    return HardwarePostureTier::UnattestedSoftware;
                };
                if !ct_eq_slice(&cred.peer_id, did) {
                    return HardwarePostureTier::UnattestedSoftware;
                }
                if let Some(voucher) = cred.self_mesh_voucher()
                    && !ct_eq_slice(&voucher.user_root_id, &self.root_id)
                {
                    return HardwarePostureTier::UnattestedSoftware;
                }
                match mycelium_keystore::verify_platform_cred(&cred, now_unix_s, &self.root_id) {
                    Ok(
                        mycelium_keystore::AttestationTier::HardwareBacked
                        | mycelium_keystore::AttestationTier::SelfMeshInherited,
                    ) => claimed,
                    _ => HardwarePostureTier::UnattestedSoftware,
                }
            }
        }
    }

    /// Returns the highest externally verified [`HardwarePostureTier`] across all active,
    /// non-revoked devices in this manifest at `now_unix_s`.
    #[must_use]
    pub fn max_verified_external_posture(&self, now_unix_s: u64) -> HardwarePostureTier {
        self.devices
            .iter()
            .filter(|d| !self.is_device_revoked(&d.device_id))
            .map(|d| self.verified_external_posture_for_device(&d.device_id, now_unix_s))
            .max_by_key(|tier| tier.as_u8())
            .unwrap_or(HardwarePostureTier::UnattestedSoftware)
    }

    /// Plane-1 check: evaluates Verus-proven [`authorize_principal_speaks_for_kernel`] for `did`.
    #[must_use]
    pub fn device_holds_rights(
        &self,
        did: &[u8; 32],
        required_rights: u16,
        posture_floor: HardwarePostureTier,
    ) -> bool {
        let revoked = self.is_device_revoked(did);
        match self.devices.iter().find(|d| &d.device_id == did) {
            Some(entry) => authorize_principal_speaks_for_kernel(
                true,
                revoked,
                true,
                entry.cap_rights,
                required_rights,
                entry.posture_tier.as_u8(),
                posture_floor.as_u8(),
            ),
            None => authorize_principal_speaks_for_kernel(
                false,
                revoked,
                true,
                0,
                required_rights,
                HardwarePostureTier::UnattestedSoftware.as_u8(),
                posture_floor.as_u8(),
            ),
        }
    }

    /// Plane-1 check: evaluates Verus-proven [`principal_holds_read_decrypt_for_scope`] for `did`.
    #[must_use]
    pub fn is_device_authorized_for_read_decrypt(
        &self,
        did: &[u8; 32],
        posture_floor: HardwarePostureTier,
    ) -> bool {
        let revoked = self.is_device_revoked(did);
        match self.devices.iter().find(|d| &d.device_id == did) {
            Some(entry) => principal_holds_read_decrypt_for_scope(
                true,
                revoked,
                entry.cap_rights,
                entry.posture_tier.as_u8(),
                posture_floor.as_u8(),
            ),
            None => principal_holds_read_decrypt_for_scope(
                false,
                revoked,
                0,
                HardwarePostureTier::UnattestedSoftware.as_u8(),
                posture_floor.as_u8(),
            ),
        }
    }

    /// Plane-1 check: evaluates Verus-proven [`principal_holds_author_content`] for `did`.
    #[must_use]
    pub fn is_device_authorized_for_author_content(&self, did: &[u8; 32]) -> bool {
        let revoked = self.is_device_revoked(did);
        match self.devices.iter().find(|d| &d.device_id == did) {
            Some(entry) => principal_holds_author_content(true, revoked, entry.cap_rights),
            None => principal_holds_author_content(false, revoked, 0),
        }
    }

    /// Plane-1 check: evaluates Verus-proven [`principal_holds_blind_infra_cap`] for `did`.
    #[must_use]
    pub fn is_device_authorized_for_infra(
        &self,
        did: &[u8; 32],
        required_infra_rights: u16,
    ) -> bool {
        let revoked = self.is_device_revoked(did);
        match self.devices.iter().find(|d| &d.device_id == did) {
            Some(entry) => {
                principal_holds_blind_infra_cap(true, revoked, entry.cap_rights, required_infra_rights)
            }
            None => principal_holds_blind_infra_cap(false, revoked, 0, required_infra_rights),
        }
    }

    /// Canonical UI role projection (`"primary"` / `"restricted"` / `"relay_box"`) for `cap_rights`.
    #[must_use]
    pub const fn role_label(cap_rights: u16) -> &'static str {
        if (cap_rights & CAP_SOCIAL_PLAINTEXT_MASK) == 0 {
            "relay_box"
        } else if (cap_rights & CAP_ADMIN_ROTATE) != 0 {
            "primary"
        } else {
            "restricted"
        }
    }
}
/// Cleanly truncate a device label to at most [`MAX_DEVICE_LABEL_CHARS`] characters.
#[must_use] pub fn truncate_device_label(raw: &str) -> String { raw.trim().chars().take(MAX_DEVICE_LABEL_CHARS).collect() }
/// Default human-readable label for a device.
#[must_use] pub fn default_device_label() -> String { "Mycelium Device".to_string() }
/// Generate a fresh `32-byte` (`256-bit`) recovery secret from the OS CSPRNG.
pub fn generate_recovery_secret() -> Result<Zeroizing<[u8; 32]>, UiError> {
    let mut secret = Zeroizing::new([0u8; 32]);
    UnwrapErr(rand::rngs::SysRng).try_fill_bytes(&mut *secret).map_err(|e| UiError::LiveMesh(format!("CSPRNG failure: {e}")))?;
    Ok(secret)
}
fn recovery_checksum16(secret: &[u8; 32]) -> [u8; 2] {
    let mut buf = Zeroizing::new([0u8; RECOVERY_CSUM_DOMAIN.len() + 32]);
    buf[..RECOVERY_CSUM_DOMAIN.len()].copy_from_slice(RECOVERY_CSUM_DOMAIN);
    buf[RECOVERY_CSUM_DOMAIN.len()..].copy_from_slice(secret);
    let h = blake3::hash(&*buf);
    [h.as_bytes()[0], h.as_bytes()[1]]
}

/// Encode `secret` + `2-byte` BLAKE3 checksum into a zeroizing dashed Crockford Base32 `MYC-...` recovery code.
#[must_use]
pub fn encode_recovery_code_zeroizing(secret: &[u8; 32]) -> Zeroizing<String> {
    let csum = recovery_checksum16(secret);
    let mut raw = Zeroizing::new([0u8; 34]);
    raw[..32].copy_from_slice(secret);
    raw[32..34].copy_from_slice(&csum);
    let (mut chars, mut bit_buf, mut bit_count) = (Vec::with_capacity(55), 0u16, 0u8);
    for &byte in raw.iter() {
        bit_buf = (bit_buf << 8) | u16::from(byte);
        bit_count += 8;
        while bit_count >= 5 {
            bit_count -= 5;
            chars.push(CROCKFORD_ALPHABET[((bit_buf >> bit_count) & 0x1F) as usize] as char);
        }
    }
    if bit_count > 0 {
        chars.push(CROCKFORD_ALPHABET[((bit_buf << (5 - bit_count)) & 0x1F) as usize] as char);
    }
    let mut out = Zeroizing::new(String::with_capacity(3 + 11 * 6));
    out.push_str("MYC");
    for group in chars.chunks(5) {
        out.push('-');
        for &ch in group {
            out.push(ch);
        }
    }
    out
}

/// Encode `secret` + `2-byte` BLAKE3 checksum into a dashed Crockford Base32 `MYC-...` recovery code.
#[must_use]
pub fn encode_recovery_code(secret: &[u8; 32]) -> String {
    encode_recovery_code_zeroizing(secret).as_str().to_owned()
}

/// Decode and checksum-verify a `MYC-...` Crockford Base32 recovery code into `secret_32`.
pub fn decode_recovery_code(code: &str) -> Result<Zeroizing<[u8; 32]>, UiError> {
    let norm: Zeroizing<String> = Zeroizing::new(
        code.chars()
            .filter(|c| !c.is_whitespace() && *c != '-')
            .map(|c| c.to_ascii_uppercase())
            .collect(),
    );
    let bad = || UiError::InvalidIpcRequest("invalid recovery code checksum".into());
    let body = norm.strip_prefix("MYC").filter(|b| b.len() == 55).ok_or_else(bad)?;
    let (mut raw, mut out_idx, mut bit_buf, mut bit_count) =
        (Zeroizing::new([0u8; 34]), 0usize, 0u16, 0u8);
    for b in body.bytes() {
        let upper = match b.to_ascii_uppercase() {
            b'O' => b'0',
            b'I' | b'L' => b'1',
            other => other,
        };
        let val = CROCKFORD_ALPHABET.iter().position(|&c| c == upper).ok_or_else(bad)? as u8;
        bit_buf = (bit_buf << 5) | u16::from(val);
        bit_count += 5;
        if bit_count >= 8 {
            bit_count -= 8;
            if out_idx >= 34 {
                return Err(bad());
            }
            raw[out_idx] = ((bit_buf >> bit_count) & 0xFF) as u8;
            out_idx += 1;
        }
    }
    if out_idx != 34 || bit_count != 3 || (bit_buf & 0x07) != 0 {
        return Err(bad());
    }
    let mut secret = Zeroizing::new([0u8; 32]);
    secret.copy_from_slice(&raw[..32]);
    let exp = recovery_checksum16(&secret);
    if ct_eq_slice(&raw[32..34], &exp) {
        Ok(secret)
    } else {
        Err(bad())
    }
}

/// Compress `raw` using fast zlib (reusing a thread-local `flate2::Compress`) and prefix with `MYZ9`.
pub fn compress_myz9_zeroizing(raw: &[u8], max_raw_bytes: usize) -> Result<Zeroizing<Vec<u8>>, UiError> {
    if raw.len() > max_raw_bytes {
        return Err(UiError::InvalidIpcRequest(format!("uncompressed payload {} bytes exceeds {} byte limit", raw.len(), max_raw_bytes)));
    }
    thread_local! {
        static ZLIB_COMPRESS: RefCell<Compress> = RefCell::new(Compress::new(Compression::fast(), true));
    }
    let compress_with = |comp: &mut Compress| -> Result<Zeroizing<Vec<u8>>, UiError> {
        comp.reset();
        let mut out = Zeroizing::new(Vec::with_capacity(COMPRESSED_WIRE_MAGIC.len() + raw.len().min(65_536) + 64));
        out.extend_from_slice(COMPRESSED_WIRE_MAGIC);
        let start_in = comp.total_in();
        loop {
            let consumed = (comp.total_in() - start_in) as usize;
            let remaining = &raw[consumed..];
            if out.capacity() - out.len() < 128 {
                let grow = remaining.len().clamp(256, 65_536);
                out.reserve(grow);
            }
            let status = comp
                .compress_vec(remaining, &mut out, FlushCompress::Finish)
                .map_err(|e| UiError::InvalidIpcRequest(format!("compress MYZ9 payload: {e}")))?;
            if status == Status::StreamEnd {
                break;
            }
        }
        Ok(out)
    };
    ZLIB_COMPRESS.with(|cell| {
        if let Ok(mut comp) = cell.try_borrow_mut() {
            compress_with(&mut comp)
        } else {
            let mut fallback = Compress::new(Compression::fast(), true);
            compress_with(&mut fallback)
        }
    })
}

/// Decompress an `MYZ9`-prefixed zlib payload with a strict `max_decompressed` ceiling.
pub fn decompress_myz9_zeroizing(raw: &[u8], max_decompressed: usize) -> Result<Zeroizing<Vec<u8>>, UiError> {
    let max_wire_limit = if (max_decompressed as u64) <= MAX_MYZ9_UNCOMPRESSED_FRAME_BYTES {
        MAX_PRE_DECOMP_WIRE_FRAME_BYTES as usize
    } else {
        max_decompressed.saturating_add(64)
    };
    if !authorize_pre_decompression_wire_frame(true, raw.len(), max_wire_limit) {
        return Err(UiError::InvalidIpcRequest(format!("MYZ9 wire frame {} bytes rejected by pre-decompression gate", raw.len())));
    }
    if (max_decompressed as u64) <= MAX_MYZ9_UNCOMPRESSED_FRAME_BYTES
        && !authorize_myz9_wire_frame_2mib(raw.len() as u64, true, true, 0).frame_authorized
    {
        return Err(UiError::InvalidIpcRequest(format!("MYZ9 wire frame {} bytes exceeds 2 MiB pre-decompression ceiling", raw.len())));
    }
    let compressed = raw.strip_prefix(COMPRESSED_WIRE_MAGIC).ok_or_else(|| UiError::InvalidIpcRequest("missing MYZ9 compression header".into()))?;
    let mut decompressed = Zeroizing::new(Vec::new());
    ZlibDecoder::new(compressed).take((max_decompressed as u64).saturating_add(1)).read_to_end(&mut decompressed)
        .map_err(|e| UiError::InvalidIpcRequest(format!("decompress MYZ9 payload: {e}")))?;
    if (max_decompressed as u64) <= MAX_MYZ9_UNCOMPRESSED_FRAME_BYTES {
        let post = authorize_myz9_wire_frame_2mib(raw.len() as u64, true, true, decompressed.len() as u64);
        if !post.frame_authorized || !post.myz9_decompressor_invoked {
            return Err(UiError::InvalidIpcRequest(format!("decompressed MYZ9 payload {} bytes exceeds 2 MiB decompression-bomb ceiling", decompressed.len())));
        }
    }
    if decompressed.len() > max_decompressed {
        return Err(UiError::InvalidIpcRequest(format!("decompressed payload exceeds {} byte limit", max_decompressed)));
    }
    Ok(decompressed)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct KeyActor {
        id: [u8; 32],
        vk: Vec<u8>,
        sk: Zeroizing<Vec<u8>>,
        kem_ek: Vec<u8>,
    }

    fn make_actor(seed: u8) -> KeyActor {
        let (vk, sk) = Suite03MlKem1024MlDsa87.sig_keygen(&[seed; 64]).unwrap();
        let (kem_ek, _kem_dk) = Suite03MlKem1024MlDsa87.kem_keygen(&[seed.wrapping_add(50); 64]).unwrap();
        let id = *blake3::hash(&vk).as_bytes();
        KeyActor { id, vk, sk, kem_ek }
    }

    fn derive_device_preimage_anchor_24(seed: &[u8; 32], root_id: &[u8; 32], device_id: &[u8; 32], epoch: u64) -> [u8; 24] {
        let mut h = blake3::Hasher::new_derive_key("mycelium-device-preimage-anchor");
        h.update(seed);
        h.update(root_id);
        h.update(device_id);
        h.update(&epoch.to_le_bytes());
        h.finalize().as_bytes()[..24].try_into().unwrap()
    }

    fn device_entry_with_caps(
        actor: &KeyActor,
        root_id: &[u8; 32],
        seed: &[u8; 32],
        label: &str,
        hlc_ms: u64,
        cap_rights: u16,
        posture_tier: HardwarePostureTier,
    ) -> ConstellationDeviceEntry {
        ConstellationDeviceEntry {
            device_id: actor.id,
            device_sig_vk: actor.vk.clone(),
            static_kem_ek: actor.kem_ek.clone(),
            preimage_anchor_24: derive_device_preimage_anchor_24(seed, root_id, &actor.id, 1),
            label: truncate_device_label(label),
            added_hlc_ms: hlc_ms,
            cap_rights,
            posture_tier,
            platform_cred_cbor: None,
        }
    }

    fn device_entry(actor: &KeyActor, root_id: &[u8; 32], seed: &[u8; 32], label: &str, hlc_ms: u64) -> ConstellationDeviceEntry {
        device_entry_with_caps(
            actor,
            root_id,
            seed,
            label,
            hlc_ms,
            mycelium_caps::CAP_PRESET_PRIMARY_DEVICE,
            HardwarePostureTier::HardwareTee,
        )
    }

    #[test]
    fn signed_manifest_sign_verify_cbor_roundtrip_and_max_capacity() {
        let root = make_actor(1);
        let d1 = make_actor(2);
        let d2 = make_actor(3);
        let rev = make_actor(4);
        let seed = [0x5Au8; 32];
        let e1 = device_entry(&d1, &root.id, &seed, "Primary Phone", 1_700_000_000_100);
        let e2 = device_entry(&d2, &root.id, &seed, "Linux Workstation", 1_700_000_000_200);

        let manifest = SignedDeviceManifest::sign(
            root.id,
            root.vk.clone(),
            &root.sk,
            1,
            1_700_000_000_300,
            vec![e1, e2],
            vec![rev.id],
        )
        .unwrap();
        assert!(manifest.verify());
        assert!(manifest.is_device_active(&d1.id));
        assert!(manifest.is_device_active(&d2.id));
        assert!(!manifest.is_device_revoked(&d1.id));
        assert!(!manifest.is_device_active(&rev.id));
        assert!(manifest.is_device_revoked(&rev.id));
        assert!(!manifest.is_device_active(&[0x99u8; 32]));
        assert!(!manifest.is_device_revoked(&[0x99u8; 32]));

        let mut buf = Vec::new();
        ciborium::into_writer(&manifest, &mut buf).unwrap();
        let decoded: SignedDeviceManifest = ciborium::from_reader(buf.as_slice()).unwrap();
        assert_eq!(decoded, manifest);
        assert!(decoded.verify());

        // Maximum capacity (`MAX_CONSTELLATION_DEVICES`) succeeds; `+ 1` fails.
        let mut max_devs = Vec::with_capacity(MAX_CONSTELLATION_DEVICES);
        for i in 0..MAX_CONSTELLATION_DEVICES {
            let a = make_actor(10 + i as u8);
            max_devs.push(device_entry(&a, &root.id, &seed, &format!("dev-{i}"), 1_700_000_001_000 + i as u64));
        }
        let max_manifest = SignedDeviceManifest::sign(
            root.id,
            root.vk.clone(),
            &root.sk,
            2,
            1_700_000_002_000,
            max_devs.clone(),
            vec![],
        )
        .unwrap();
        assert!(max_manifest.verify());

        let extra = make_actor(99);
        max_devs.push(device_entry(&extra, &root.id, &seed, "overflow", 1_700_000_003_000));
        assert!(SignedDeviceManifest::sign(root.id, root.vk, &root.sk, 3, 1_700_000_003_000, max_devs, vec![]).is_err());
    }

    #[test]
    fn signed_manifest_rejects_root_key_mismatch_and_field_tampering() {
        let root = make_actor(11);
        let impostor = make_actor(12);
        let d1 = make_actor(13);
        let d2 = make_actor(14);
        let rev = make_actor(15);
        let seed = [0x33u8; 32];
        let e1 = device_entry(&d1, &root.id, &seed, "Alpha", 1_700_000_100_000);
        let e2 = device_entry(&d2, &root.id, &seed, "Beta", 1_700_000_100_001);

        // Epoch == 0, empty devices, and mismatched root_id rejected at sign time.
        assert!(SignedDeviceManifest::sign(root.id, root.vk.clone(), &root.sk, 0, 100, vec![e1.clone()], vec![]).is_err());
        assert!(SignedDeviceManifest::sign(root.id, root.vk.clone(), &root.sk, 1, 100, vec![], vec![]).is_err());
        assert!(SignedDeviceManifest::sign(impostor.id, root.vk.clone(), &root.sk, 1, 100, vec![e1.clone()], vec![]).is_err());

        let valid = SignedDeviceManifest::sign(
            root.id,
            root.vk.clone(),
            &root.sk,
            5,
            1_700_000_200_000,
            vec![e1, e2],
            vec![rev.id],
        )
        .unwrap();
        assert!(valid.verify());

        // Tamper epoch
        let mut m = valid.clone();
        m.epoch = 6;
        assert!(!m.verify());
        m.epoch = 0;
        assert!(!m.verify());

        // Tamper updated_hlc_ms
        let mut m = valid.clone();
        m.updated_hlc_ms ^= 1;
        assert!(!m.verify());

        // Tamper device list (drop, swap, or mutate label / preimage_anchor_24 / kem_ek / added_hlc_ms)
        let mut m = valid.clone();
        m.devices.pop();
        assert!(!m.verify());

        let mut m = valid.clone();
        m.devices.swap(0, 1);
        assert!(!m.verify());

        let mut m = valid.clone();
        m.devices[0].label.push('!');
        assert!(!m.verify());

        let mut m = valid.clone();
        m.devices[0].preimage_anchor_24[23] ^= 0x01;
        assert!(!m.verify());

        let mut m = valid.clone();
        m.devices[0].static_kem_ek[0] ^= 0x80;
        assert!(!m.verify());

        let mut m = valid.clone();
        m.devices[0].added_hlc_ms += 1;
        assert!(!m.verify());

        // Tamper revoked_device_ids
        let mut m = valid.clone();
        m.revoked_device_ids.push([0xAAu8; 32]);
        assert!(!m.verify());

        let mut m = valid.clone();
        m.revoked_device_ids.clear();
        assert!(!m.verify());

        // Tamper root_id / root_sig_vk / signature bytes
        let mut m = valid.clone();
        m.root_id[0] ^= 0x01;
        assert!(!m.verify());

        let mut m = valid.clone();
        m.root_sig_vk = impostor.vk;
        assert!(!m.verify());

        let mut m = valid.clone();
        m.root_sig[0] ^= 0x01;
        assert!(!m.verify());

        let mut m = valid.clone();
        m.root_sig.clear();
        assert!(!m.verify());
    }

    #[test]
    fn signed_manifest_rejects_duplicate_revoked_and_unbound_devices() {
        let root = make_actor(21);
        let d1 = make_actor(22);
        let d2 = make_actor(23);
        let seed = [0x44u8; 32];
        let e1 = device_entry(&d1, &root.id, &seed, "One", 1_000);
        let e2 = device_entry(&d2, &root.id, &seed, "Two", 1_001);

        // Duplicate device_id even if signed by root must fail verify().
        let dup_manifest = SignedDeviceManifest::sign(
            root.id,
            root.vk.clone(),
            &root.sk,
            1,
            2_000,
            vec![e1.clone(), e1.clone()],
            vec![],
        )
        .unwrap();
        assert!(!dup_manifest.verify());

        // Device listed in both active devices and revoked_device_ids must fail verify().
        let rev_overlap = SignedDeviceManifest::sign(
            root.id,
            root.vk.clone(),
            &root.sk,
            1,
            2_000,
            vec![e1.clone(), e2.clone()],
            vec![d2.id],
        )
        .unwrap();
        assert!(!rev_overlap.verify());
        assert!(!rev_overlap.is_device_active(&d2.id));
        assert!(rev_overlap.is_device_revoked(&d2.id));

        // Empty device_sig_vk or mismatched device_id != BLAKE3(device_sig_vk) must fail verify().
        let mut bad_vk_entry = e1.clone();
        bad_vk_entry.device_sig_vk.clear();
        let bad_vk_manifest = SignedDeviceManifest::sign(
            root.id,
            root.vk.clone(),
            &root.sk,
            1,
            2_000,
            vec![bad_vk_entry],
            vec![],
        )
        .unwrap();
        assert!(!bad_vk_manifest.verify());

        let mut mismatch_entry = e1;
        mismatch_entry.device_id = d2.id;
        let mismatch_manifest = SignedDeviceManifest::sign(
            root.id,
            root.vk,
            &root.sk,
            1,
            2_000,
            vec![mismatch_entry],
            vec![],
        )
        .unwrap();
        assert!(!mismatch_manifest.verify());
    }

    #[test]
    fn recovery_code_encode_decode_aliases_formatting_and_error_cases() {
        let s_rand = generate_recovery_secret().unwrap();
        let s_rand2 = generate_recovery_secret().unwrap();
        assert_ne!(&*s_rand, &*s_rand2);
        assert_ne!(&*s_rand, &[0u8; 32]);

        for secret in [[0u8; 32], [0xFFu8; 32], [0xAAu8; 32], *s_rand] {
            let code = encode_recovery_code(&secret);
            assert!(code.starts_with("MYC-"));
            let groups: Vec<&str> = code.split('-').collect();
            assert_eq!(groups.len(), 12);
            assert_eq!(groups[0], "MYC");
            assert!(groups[1..].iter().all(|g| g.len() == 5));
            assert_eq!(&*decode_recovery_code(&code).unwrap(), &secret);

            // Case-insensitivity + arbitrary whitespace + stripped hyphens.
            let lower_ws = format!("  {} \n\t", code.to_ascii_lowercase().replace('-', " "));
            assert_eq!(&*decode_recovery_code(&lower_ws).unwrap(), &secret);
            let compact = code.replace('-', "");
            assert_eq!(&*decode_recovery_code(&compact).unwrap(), &secret);
        }

        // Crockford aliases: O->0, I/L->1.
        let zero_code = encode_recovery_code(&[0u8; 32]);
        let aliased = zero_code.replace('0', "o").replace('1', "l").replacen('1', "I", 1);
        assert_eq!(&*decode_recovery_code(&aliased).unwrap(), &[0u8; 32]);

        // Single-character mutations across every position in the 55-char body must fail checksum/tail checks.
        let valid_code = encode_recovery_code(&s_rand);
        let raw_chars: Vec<char> = valid_code.chars().collect();
        for (idx, &ch) in raw_chars.iter().enumerate() {
            if idx < 4 || ch == '-' {
                continue;
            }
            let replacement = if ch == '0' { '1' } else { '0' };
            let mut mutated = raw_chars.clone();
            mutated[idx] = replacement;
            let s: String = mutated.into_iter().collect();
            assert!(decode_recovery_code(&s).is_err(), "mutated index {idx} unexpectedly decoded");
        }

        // Length, prefix, trailing-bits, and invalid-alphabet errors.
        assert!(decode_recovery_code("").is_err());
        assert!(decode_recovery_code(&valid_code.replacen("MYC", "XYZ", 1)).is_err());
        assert!(decode_recovery_code(&valid_code[..valid_code.len() - 1]).is_err());
        assert!(decode_recovery_code(&format!("{valid_code}0")).is_err());
        let with_invalid_u = valid_code.replacen(raw_chars[4], "U", 1);
        assert!(decode_recovery_code(&with_invalid_u).is_err());
    }

    #[test]
    fn device_preimage_anchor_derivation_determinism_and_domain_separation() {
        let seed_a = [0x11u8; 32];
        let seed_b = [0x22u8; 32];
        let root = [0x33u8; 32];
        let dev1 = [0x44u8; 32];
        let dev2 = [0x55u8; 32];

        let p1 = derive_device_preimage_anchor_24(&seed_a, &root, &dev1, 1);
        let p1_again = derive_device_preimage_anchor_24(&seed_a, &root, &dev1, 1);
        assert_eq!(p1, p1_again);
        assert_ne!(p1, [0u8; 24]);
        assert_ne!(p1, derive_device_preimage_anchor_24(&seed_b, &root, &dev1, 1));
        assert_ne!(p1, derive_device_preimage_anchor_24(&seed_a, &root, &dev2, 1));
        assert_ne!(p1, derive_device_preimage_anchor_24(&seed_a, &root, &dev1, 2));
    }

    #[test]
    fn label_truncation_and_myz9_wire_compression_gates() {
        assert_eq!(default_device_label(), "Mycelium Device");
        assert_eq!(truncate_device_label("  Pixel 9 Pro  "), "Pixel 9 Pro");
        let long_ascii = "A".repeat(80);
        assert_eq!(truncate_device_label(&long_ascii).chars().count(), MAX_DEVICE_LABEL_CHARS);
        let utf8_emoji = "🍄".repeat(60);
        let truncated_utf8 = truncate_device_label(&utf8_emoji);
        assert_eq!(truncated_utf8.chars().count(), MAX_DEVICE_LABEL_CHARS);
        assert!(truncated_utf8.is_char_boundary(truncated_utf8.len()));

        for payload in [
            Vec::new(),
            b"hello constellation".to_vec(),
            vec![0x5Au8; 32 * 1024],
            (0..4096u16).flat_map(|i| i.to_le_bytes()).collect(),
        ] {
            let wire = compress_myz9_zeroizing(&payload, 64 * 1024).unwrap();
            assert!(wire.starts_with(COMPRESSED_WIRE_MAGIC));
            let dec = decompress_myz9_zeroizing(&wire, 64 * 1024).unwrap();
            assert_eq!(&*dec, &payload);
        }

        // Over raw limit at compression.
        assert!(compress_myz9_zeroizing(&[1u8; 100], 99).is_err());

        // Missing magic or corrupted zlib payload.
        assert!(decompress_myz9_zeroizing(b"BAD9xxxx", 1024).is_err());
        assert!(decompress_myz9_zeroizing(b"MYZ9not-valid-zlib", 1024).is_err());

        // Decompression bomb ceiling (decompressed > max_decompressed).
        let bomb_wire = compress_myz9_zeroizing(&vec![0u8; 8192], 16384).unwrap();
        assert!(decompress_myz9_zeroizing(&bomb_wire, 1024).is_err());
        assert!(decompress_myz9_zeroizing(&bomb_wire, 8191).is_err());
        assert_eq!(decompress_myz9_zeroizing(&bomb_wire, 8192).unwrap().len(), 8192);

        // Pre-decompression wire ceiling exceeded.
        let oversized_wire = vec![0u8; MAX_PRE_DECOMP_WIRE_FRAME_BYTES as usize + 1];
        assert!(decompress_myz9_zeroizing(&oversized_wire, MAX_MYZ9_UNCOMPRESSED_FRAME_BYTES as usize).is_err());
    }

    #[test]
    fn multi_epoch_constellation_rotation_revokes_old_device_and_rejects_cross_root_sig() {
        let root_a = make_actor(31);
        let root_b = make_actor(32);
        let d1 = make_actor(33);
        let d2 = make_actor(34);
        let d3 = make_actor(35);
        let seed = [0x6Bu8; 32];

        let e1 = device_entry(&d1, &root_a.id, &seed, "Phone", 10_000);
        let e2 = device_entry(&d2, &root_a.id, &seed, "Tablet", 10_001);
        let e3 = device_entry(&d3, &root_a.id, &seed, "Desktop", 20_000);

        let ep1 = SignedDeviceManifest::sign(
            root_a.id,
            root_a.vk.clone(),
            &root_a.sk,
            1,
            10_005,
            vec![e1.clone(), e2.clone()],
            vec![],
        )
        .unwrap();
        assert!(ep1.verify());
        assert!(ep1.is_device_active(&d1.id));
        assert!(ep1.is_device_active(&d2.id));
        assert!(!ep1.is_device_revoked(&d2.id));

        // Rotate to epoch 2: revoke d2, add d3.
        let ep2 = SignedDeviceManifest::sign(
            root_a.id,
            root_a.vk.clone(),
            &root_a.sk,
            2,
            20_005,
            vec![e1.clone(), e3.clone()],
            vec![d2.id],
        )
        .unwrap();
        assert!(ep2.verify());
        assert!(ep2.is_device_active(&d1.id));
        assert!(ep2.is_device_active(&d3.id));
        assert!(!ep2.is_device_active(&d2.id));
        assert!(ep2.is_device_revoked(&d2.id));

        // Manifest signed by root_b's secret key under root_a's verifying key must fail verify().
        let mut forged = SignedDeviceManifest::sign(
            root_b.id,
            root_b.vk.clone(),
            &root_b.sk,
            2,
            20_005,
            vec![e1, e3],
            vec![d2.id],
        )
        .unwrap();
        forged.root_id = root_a.id;
        forged.root_sig_vk = root_a.vk;
        assert!(!forged.verify());
    }

    #[test]
    fn myz9_2mib_frame_boundary_and_large_ceiling_paths() {
        let exact_2mib = vec![0x42u8; MAX_MYZ9_UNCOMPRESSED_FRAME_BYTES as usize];
        let wire_2mib = compress_myz9_zeroizing(&exact_2mib, exact_2mib.len()).unwrap();
        let dec_2mib = decompress_myz9_zeroizing(&wire_2mib, exact_2mib.len()).unwrap();
        assert_eq!(dec_2mib.len(), exact_2mib.len());

        // Exceeding 2 MiB ceiling when max_decompressed == MAX_MYZ9_UNCOMPRESSED_FRAME_BYTES fails.
        let over_2mib = vec![0x42u8; MAX_MYZ9_UNCOMPRESSED_FRAME_BYTES as usize + 1];
        let wire_over = compress_myz9_zeroizing(&over_2mib, over_2mib.len()).unwrap();
        assert!(decompress_myz9_zeroizing(&wire_over, MAX_MYZ9_UNCOMPRESSED_FRAME_BYTES as usize).is_err());

        // Explicit higher ceiling (> MAX_MYZ9_UNCOMPRESSED_FRAME_BYTES) allows larger payloads up to ceiling.
        let dec_over = decompress_myz9_zeroizing(&wire_over, over_2mib.len()).unwrap();
        assert_eq!(dec_over.len(), over_2mib.len());
    }

    #[test]
    fn recovery_code_crockford_alias_matrix_and_constellation_entry_cbor() {
        // Every Crockford alias (`o`/`O` -> `0`, `i`/`I`/`l`/`L` -> `1`) must decode losslessly.
        let mut s_with_zeros_ones = [0u8; 32];
        s_with_zeros_ones[0] = 0x00;
        s_with_zeros_ones[1] = 0x08;
        s_with_zeros_ones[31] = 0xFF;
        let base_code = encode_recovery_code(&s_with_zeros_ones);
        let mut swapped_aliases = String::with_capacity(base_code.len());
        for (idx, ch) in base_code.chars().enumerate() {
            let mapped = match ch {
                '0' if idx % 2 == 0 => 'o',
                '0' => 'O',
                '1' if idx % 3 == 0 => 'i',
                '1' if idx % 3 == 1 => 'I',
                '1' => 'l',
                other => other,
            };
            swapped_aliases.push(mapped);
        }
        assert_eq!(&*decode_recovery_code(&swapped_aliases).unwrap(), &s_with_zeros_ones);

        // `ConstellationDeviceEntry` CBOR roundtrip preserves every field verbatim.
        let actor = make_actor(41);
        let entry = device_entry(&actor, &[0x77u8; 32], &[0x88u8; 32], "Field Check", 9_999_999);
        let mut cbor = Vec::new();
        ciborium::into_writer(&entry, &mut cbor).unwrap();
        let decoded: ConstellationDeviceEntry = ciborium::from_reader(cbor.as_slice()).unwrap();
        assert_eq!(decoded, entry);
    }

    #[test]
    fn manifest_verify_digest_cache_hits_and_rejects_any_tampering() {
        let root = make_actor(51);
        let d1 = make_actor(52);
        let other = make_actor(53);
        let seed = [0x99u8; 32];
        let e1 = device_entry(&d1, &root.id, &seed, "Laptop", 42_000);
        let manifest = SignedDeviceManifest::sign(
            root.id,
            root.vk.clone(),
            &root.sk,
            1,
            42_005,
            vec![e1],
            vec![],
        )
        .unwrap();

        assert!(manifest.verify());
        let msg = manifest.canonical_sign_bytes().unwrap();
        let digest = manifest_verify_digest(&msg, &manifest.root_sig_vk, &manifest.root_sig);
        assert!(verified_manifest_shard(&digest).lock().unwrap().contains(&digest));
        // Second call hits the verified-digest cache and still succeeds.
        assert!(manifest.verify());

        // Tampering any manifest field, root_sig_vk, or root_sig must fail immediately.
        let mut bad_epoch = manifest.clone();
        bad_epoch.epoch = 2;
        assert!(!bad_epoch.verify());

        let mut bad_hlc = manifest.clone();
        bad_hlc.updated_hlc_ms ^= 1;
        assert!(!bad_hlc.verify());

        let mut bad_label = manifest.clone();
        bad_label.devices[0].label = "Tampered".into();
        assert!(!bad_label.verify());

        let mut bad_sig = manifest.clone();
        bad_sig.root_sig[0] ^= 0x01;
        assert!(!bad_sig.verify());

        let mut bad_vk = manifest.clone();
        bad_vk.root_sig_vk = other.vk;
        assert!(!bad_vk.verify());
    }

    #[test]
    fn signed_manifest_plane1_capabilities_posture_and_tamper_resistance() {
        use mycelium_caps::{
            CAP_ADMIN_ROTATE, CAP_AUTHOR_CONTENT, CAP_BLIND_CUSTODY, CAP_CAS_PIN,
            CAP_PRESET_BLIND_INFRA_BOX, CAP_PRESET_PRIMARY_DEVICE, CAP_PRESET_RESTRICTED_DEVICE,
            CAP_READ_DECRYPT, CAP_RELAY_TRANSIT,
        };

        assert_eq!(DEVICE_MANIFEST_SIG_CTX, b"mycelium-principal-speaks-for-manifest");
        assert_eq!(SignedDeviceManifest::role_label(CAP_PRESET_PRIMARY_DEVICE), "primary");
        assert_eq!(SignedDeviceManifest::role_label(CAP_PRESET_RESTRICTED_DEVICE), "restricted");
        assert_eq!(SignedDeviceManifest::role_label(CAP_PRESET_BLIND_INFRA_BOX), "relay_box");
        assert_eq!(SignedDeviceManifest::role_label(0), "relay_box");

        let root = make_actor(61);
        let phone = make_actor(62);
        let laptop = make_actor(63);
        let home_box = make_actor(64);
        let revoked_dev = make_actor(65);
        let seed = [0xABu8; 32];

        let e_phone = device_entry_with_caps(
            &phone,
            &root.id,
            &seed,
            "Primary Phone",
            1_700_000_000_001,
            CAP_PRESET_PRIMARY_DEVICE,
            HardwarePostureTier::DedicatedHsm,
        );
        let e_laptop = device_entry_with_caps(
            &laptop,
            &root.id,
            &seed,
            "Travel Laptop",
            1_700_000_000_002,
            CAP_PRESET_RESTRICTED_DEVICE,
            HardwarePostureTier::UnattestedSoftware,
        );
        let e_box = device_entry_with_caps(
            &home_box,
            &root.id,
            &seed,
            "Home Relay Box",
            1_700_000_000_003,
            CAP_PRESET_BLIND_INFRA_BOX,
            HardwarePostureTier::HardwareTee,
        );

        let manifest = SignedDeviceManifest::sign(
            root.id,
            root.vk.clone(),
            &root.sk,
            1,
            1_700_000_000_100,
            vec![e_phone, e_laptop, e_box],
            vec![revoked_dev.id],
        )
        .unwrap();
        assert!(manifest.verify());

        // Phone (Primary + DedicatedHsm): holds everything.
        assert_eq!(manifest.effective_rights_for_device(&phone.id), CAP_PRESET_PRIMARY_DEVICE);
        assert_eq!(manifest.posture_for_device(&phone.id), Some(HardwarePostureTier::DedicatedHsm));
        assert!(manifest.device_entry(&phone.id).is_some());
        assert!(manifest.device_holds_rights(&phone.id, CAP_ADMIN_ROTATE, HardwarePostureTier::DedicatedHsm));
        assert!(manifest.is_device_authorized_for_read_decrypt(&phone.id, HardwarePostureTier::DedicatedHsm));
        assert!(manifest.is_device_authorized_for_author_content(&phone.id));
        assert!(manifest.is_device_authorized_for_infra(&phone.id, CAP_RELAY_TRANSIT | CAP_BLIND_CUSTODY));

        // Laptop (Restricted + UnattestedSoftware): can decrypt at software floor, NOT at HardwareTee floor.
        assert_eq!(manifest.effective_rights_for_device(&laptop.id), CAP_PRESET_RESTRICTED_DEVICE);
        assert_eq!(manifest.posture_for_device(&laptop.id), Some(HardwarePostureTier::UnattestedSoftware));
        assert!(manifest.is_device_authorized_for_read_decrypt(&laptop.id, HardwarePostureTier::UnattestedSoftware));
        assert!(!manifest.is_device_authorized_for_read_decrypt(&laptop.id, HardwarePostureTier::HardwareTee));
        assert!(manifest.is_device_authorized_for_author_content(&laptop.id));
        assert!(!manifest.device_holds_rights(&laptop.id, CAP_ADMIN_ROTATE, HardwarePostureTier::UnattestedSoftware));
        assert!(!manifest.is_device_authorized_for_infra(&laptop.id, CAP_RELAY_TRANSIT));

        // Home Box (Blind Infra + HardwareTee): holds infra rights, ZERO decrypt or author rights!
        assert_eq!(manifest.effective_rights_for_device(&home_box.id), CAP_PRESET_BLIND_INFRA_BOX);
        assert_eq!(manifest.posture_for_device(&home_box.id), Some(HardwarePostureTier::HardwareTee));
        assert!(!manifest.is_device_authorized_for_read_decrypt(&home_box.id, HardwarePostureTier::UnattestedSoftware));
        assert!(!manifest.is_device_authorized_for_author_content(&home_box.id));
        assert!(!manifest.device_holds_rights(&home_box.id, CAP_READ_DECRYPT, HardwarePostureTier::UnattestedSoftware));
        assert!(!manifest.device_holds_rights(&home_box.id, CAP_AUTHOR_CONTENT, HardwarePostureTier::UnattestedSoftware));
        assert!(manifest.is_device_authorized_for_infra(&home_box.id, CAP_RELAY_TRANSIT | CAP_BLIND_CUSTODY | CAP_CAS_PIN));

        // Revoked & unknown devices return 0 rights and fail all gates.
        assert_eq!(manifest.effective_rights_for_device(&revoked_dev.id), 0);
        assert_eq!(manifest.posture_for_device(&revoked_dev.id), None);
        assert!(manifest.device_entry(&revoked_dev.id).is_none());
        assert!(!manifest.is_device_authorized_for_read_decrypt(&revoked_dev.id, HardwarePostureTier::UnattestedSoftware));
        assert!(!manifest.is_device_authorized_for_author_content(&revoked_dev.id));
        assert!(!manifest.is_device_authorized_for_infra(&revoked_dev.id, CAP_RELAY_TRANSIT));

        let unknown = [0xEEu8; 32];
        assert_eq!(manifest.effective_rights_for_device(&unknown), 0);
        assert_eq!(manifest.posture_for_device(&unknown), None);
        assert!(!manifest.is_device_authorized_for_read_decrypt(&unknown, HardwarePostureTier::UnattestedSoftware));
        assert!(!manifest.is_device_authorized_for_author_content(&unknown));
        assert!(!manifest.is_device_authorized_for_infra(&unknown, CAP_RELAY_TRANSIT));

        // Tampering with cap_rights or posture_tier breaks cryptographic verification!
        let mut tampered_caps = manifest.clone();
        tampered_caps.devices[2].cap_rights |= CAP_READ_DECRYPT;
        assert!(!tampered_caps.verify());

        let mut tampered_posture = manifest.clone();
        tampered_posture.devices[1].posture_tier = HardwarePostureTier::DedicatedHsm;
        assert!(!tampered_posture.verify());
    }

    #[test]
    fn platform_cred_external_posture_verification_signed_ext_tail_and_2gen_cache() {
        let root = make_actor(71);
        let d_hw = make_actor(72);
        let d_spoof = make_actor(73);
        let seed = [0xCDu8; 32];
        let now_s = 1_760_500_000u64;

        // 1. HardwareTee WITH valid PlatformCredAttestation verifies externally;
        //    HardwareTee WITHOUT cred (or wrong peer/root/expired) clamps to UnattestedSoftware.
        let cred = mycelium_keystore::mint_device_platform_cred(
            d_hw.id,
            mycelium_keystore::PlatformKind::AndroidStrongBoxTee,
            true,
            now_s,
            root.id,
            &[0x77u8; 32],
        )
        .unwrap();
        let mut e_hw = device_entry_with_caps(
            &d_hw,
            &root.id,
            &seed,
            "Attested Phone",
            now_s * 1000,
            mycelium_caps::CAP_PRESET_PRIMARY_DEVICE,
            HardwarePostureTier::HardwareTee,
        );
        e_hw.platform_cred_cbor = Some(cred.to_cbor_bytes().unwrap());

        let e_spoof = device_entry_with_caps(
            &d_spoof,
            &root.id,
            &seed,
            "Unattested Spoof",
            now_s * 1000,
            mycelium_caps::CAP_PRESET_PRIMARY_DEVICE,
            HardwarePostureTier::DedicatedHsm,
        );

        let manifest = SignedDeviceManifest::sign(
            root.id,
            root.vk.clone(),
            &root.sk,
            1,
            now_s * 1000,
            vec![e_hw.clone(), e_spoof.clone()],
            vec![],
        )
        .unwrap();
        assert!(manifest.verify());
        assert_eq!(
            manifest.verified_external_posture_for_device(&d_hw.id, now_s),
            HardwarePostureTier::HardwareTee
        );
        assert_eq!(
            manifest.verified_external_posture_for_device(&d_spoof.id, now_s),
            HardwarePostureTier::UnattestedSoftware
        );
        assert_eq!(manifest.max_verified_external_posture(now_s), HardwarePostureTier::HardwareTee);

        // Expired Platform-CRED clamps external posture without breaking manifest signature verification.
        let far_future = now_s + 3 * mycelium_keystore::CRED_EPOCH_SECONDS;
        assert!(manifest.verify());
        assert_eq!(
            manifest.verified_external_posture_for_device(&d_hw.id, far_future),
            HardwarePostureTier::UnattestedSoftware
        );
        assert_eq!(
            manifest.max_verified_external_posture(far_future),
            HardwarePostureTier::UnattestedSoftware
        );

        // Tampering platform_cred_cbor breaks manifest signature verification.
        let mut tampered_cred = manifest.clone();
        tampered_cred.devices[0].platform_cred_cbor = None;
        assert!(!tampered_cred.verify());

        // 2. signed_ext_tail <= 16 KiB bound & signature binding.
        let mut with_ext = SignedDeviceManifest {
            root_id: root.id,
            root_sig_vk: root.vk.clone(),
            epoch: 2,
            updated_hlc_ms: now_s * 1000,
            devices: vec![e_spoof],
            revoked_device_ids: Vec::new(),
            root_sig: Vec::new(),
            signed_ext_tail: vec![0xA5; 512],
        };
        let ext_msg = with_ext.canonical_sign_bytes().unwrap();
        with_ext.root_sig = Suite03MlKem1024MlDsa87
            .sig_sign(&root.sk, &ext_msg, DEVICE_MANIFEST_SIG_CTX)
            .unwrap();
        assert!(with_ext.verify());
        let mut tampered_ext = with_ext.clone();
        tampered_ext.signed_ext_tail[0] ^= 0x01;
        assert!(!tampered_ext.verify());

        let mut oversized_ext = with_ext;
        oversized_ext.signed_ext_tail = vec![0x11; MAX_MANIFEST_SIGNED_EXT_TAIL_BYTES + 1];
        let over_msg = oversized_ext.canonical_sign_bytes().unwrap();
        oversized_ext.root_sig = Suite03MlKem1024MlDsa87
            .sig_sign(&root.sk, &over_msg, DEVICE_MANIFEST_SIG_CTX)
            .unwrap();
        assert!(!oversized_ext.verify());

        // 3. 2-generation shard rollover promotes warm -> hot without full clear() storm.
        let mut shard = ManifestCacheShard::new();
        for i in 0..(MANIFEST_CACHE_PER_GEN as u32) {
            let mut d = [0u8; 32];
            d[..4].copy_from_slice(&i.to_le_bytes());
            shard.insert(d);
        }
        let mut overflow = [0u8; 32];
        overflow[..4].copy_from_slice(&(999u32).to_le_bytes());
        shard.insert(overflow);
        let first = [0u8; 32];
        assert!(shard.contains(&first), "warm generation must retain recent entries across rollover");
        assert!(shard.contains(&overflow));
    }

    #[test]
    fn myz9_streaming_decompression_aborts_zip_bombs_and_manifest_rejects_root_mismatch_or_excess_devices() {
        // 1. `compress_myz9_zeroizing` / `decompress_myz9_zeroizing` streaming zip-bomb defense:
        //    A highly compressible 256 KiB all-zero buffer compresses down to < 200 B with MYZ9,
        //    and attempting to decompress it under a 16 KiB `max_decompressed_bytes` budget MUST
        //    abort mid-stream without allocating or returning the 256 KiB bomb!
        let bomb_plain = vec![0x00u8; 256 * 1024];
        let compressed_bomb =
            compress_myz9_zeroizing(&bomb_plain, 512 * 1024).expect("compress 256 KiB zeros");
        assert!(
            compressed_bomb.len() < 2_048,
            "256 KiB zero run should compress under 2 KiB (>128x ratio), got {} B",
            compressed_bomb.len()
        );
        assert!(
            decompress_myz9_zeroizing(&compressed_bomb, 16 * 1024).is_err(),
            "decompress_myz9_zeroizing must abort streaming bomb exceeding 16 KiB cap"
        );
        assert!(
            compress_myz9_zeroizing(&bomb_plain, 64 * 1024).is_err(),
            "compress_myz9_zeroizing must reject input exceeding max_bytes"
        );
        let recovered =
            decompress_myz9_zeroizing(&compressed_bomb, 256 * 1024).expect("exact 256 KiB cap succeeds");
        assert_eq!(recovered.as_slice(), bomb_plain.as_slice());

        // Non-MYZ9 magic or truncated header fails closed.
        assert!(decompress_myz9_zeroizing(b"MYZ8bad", 1_024).is_err());
        assert!(decompress_myz9_zeroizing(b"MYZ", 1_024).is_err());

        // 2. `SignedDeviceManifest` structural verification invariants:
        //    - `root_id != BLAKE3(root_sig_vk)` MUST fail verification even with a valid signature!
        //    - Empty `devices` list or `devices.len() > MAX_CONSTELLATION_DEVICES` MUST fail verification!
        let root = make_actor(81);
        let fake_root_id = [0xFEu8; 32];
        let d1 = make_actor(82);
        let seed = [0x55u8; 32];
        let entry1 = device_entry(&d1, &root.id, &seed, "Primary", 1_000);

        // Signing directly with mismatched `root_id != BLAKE3(root_sig_vk)` fails closed at `sign()`...
        assert!(
            SignedDeviceManifest::sign(
                fake_root_id,
                root.vk.clone(),
                &root.sk,
                1,
                1_000,
                vec![entry1.clone()],
                Vec::new(),
            )
            .is_err(),
            "SignedDeviceManifest::sign must reject root_id != BLAKE3(root_sig_vk)"
        );
        // ...and tampering `root_id` on an already-signed manifest fails `verify()`!
        let mut forged_root_manifest = SignedDeviceManifest::sign(
            root.id,
            root.vk.clone(),
            &root.sk,
            1,
            1_000,
            vec![entry1.clone()],
            Vec::new(),
        )
        .unwrap();
        forged_root_manifest.root_id = fake_root_id;
        assert!(
            !forged_root_manifest.verify(),
            "manifest whose root_id != BLAKE3(root_sig_vk) must fail verify()"
        );

        let empty_devs_manifest = SignedDeviceManifest::sign(
            root.id,
            root.vk.clone(),
            &root.sk,
            1,
            1_000,
            Vec::new(),
            Vec::new(),
        );
        assert!(
            empty_devs_manifest.is_err() || !empty_devs_manifest.unwrap().verify(),
            "manifest with 0 devices must be rejected"
        );

        let mut too_many = Vec::with_capacity(MAX_CONSTELLATION_DEVICES + 1);
        for idx in 0..=(MAX_CONSTELLATION_DEVICES as u8) {
            let mut e = entry1.clone();
            e.device_id = [idx.wrapping_add(1); 32];
            too_many.push(e);
        }
        let oversized_devs = SignedDeviceManifest::sign(
            root.id,
            root.vk,
            &root.sk,
            1,
            1_000,
            too_many,
            Vec::new(),
        );
        assert!(
            oversized_devs.is_err() || !oversized_devs.unwrap().verify(),
            "manifest exceeding MAX_CONSTELLATION_DEVICES must be rejected"
        );
    }
}
