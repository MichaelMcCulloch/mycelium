// SPDX-License-Identifier: AGPL-3.0-or-later
//! Zero-FCM Mobile Circadian Lifecycle (Section 6.3).

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes128Gcm, Nonce as GcmNonce};
use hkdf::Hkdf;
use mycelium_crypto::{
    CryptoSubstrate, Suite03MlKem1024MlDsa87, derive_key, xchacha20_poly1305_decrypt,
    xchacha20_poly1305_encrypt,
};
use p256::elliptic_curve::Generate;
use p256::elliptic_curve::group::Group;
use p256::elliptic_curve::point::AffineCoordinates;
use p256::elliptic_curve::sec1::ToSec1Point;
use p256::{PublicKey as P256PublicKey, SecretKey as P256SecretKey};
use rand::rngs::SysRng;
use rand_core::TryRng;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use crate::error::DhtError;
use crate::skademlia::NodeId;
use crate::verified_dht;

/// Fixed plaintext byte length inside the Suite `0x03` wake payload (`112 B`).
pub const WAKE_INNER_PLAINTEXT_LEN: usize = 112;

/// Fixed `XChaCha20-Poly1305` sealed inner wake envelope length (`112 B + 16 B tag = 128 B`).
pub const WAKE_INNER_ENVELOPE_LEN: usize = 128;

/// Suite `0x03` hybrid KEM ciphertext length (`1,568 B ML-KEM-1024 + 32 B Elligator2-X25519`).
pub const SUITE03_KEM_CT_LEN: usize = 1_600;

/// Total fixed wire size of the inner Suite `0x03` sealed wake (`1,600 + 128 = 1,728 B`).
pub const SUITE03_SEALED_WAKE_LEN: usize = verified_dht::SUITE03_SEALED_WAKE_LEN;

/// RFC 8291 `auth` secret length (`16 B`).
pub const RFC8291_AUTH_SECRET_LEN: usize = 16;

/// RFC 8291/8188 `salt` length (`16 B`).
pub const RFC8291_SALT_LEN: usize = 16;

/// Uncompressed NIST P-256 public key length (`0x04 || X(32) || Y(32) = 65 B`).
pub const RFC8291_P256_UNCOMPRESSED_LEN: usize = 65;

/// Fixed RFC 8188 / RFC 8291 `aes128gcm` header length (`16 + 4 + 1 + 65 = 86 B`).
pub const RFC8291_AES128GCM_HEADER_LEN: usize = 86;

/// Default RFC 8291 record size (`rs = 4,096`).
pub const RFC8291_DEFAULT_RS: u32 = 4_096;

/// Zero-knowledge random wake nonce size for the iOS Dual-Friend Blind APNS Bridge (`128 B`).
pub const IOS_BLIND_WAKE_NONCE_LEN: usize = 128;

const DEFAULT_WAKE_DEDUP_CAPACITY: usize = 1_024;
const DEFAULT_WAKE_DEDUP_TTL_SECS: u64 = 600;

/// Caller's wake metadata carried inside the fixed `128 B` inner Suite `0x03` AEAD envelope.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WakeInnerPayload {
    pub caller_node_id: NodeId,
    pub wake_nonce: [u8; 16],
    pub timestamp_secs: u64,
    pub caller_reflexive_endpoint: SocketAddr,
}

impl WakeInnerPayload {
    /// Encode into an exact `112 B` zero-padded plaintext slab.
    #[must_use]
    pub fn to_padded_112b(&self) -> [u8; WAKE_INNER_PLAINTEXT_LEN] {
        let mut pt = [0u8; WAKE_INNER_PLAINTEXT_LEN];
        pt[0..32].copy_from_slice(&self.caller_node_id.0);
        pt[32..48].copy_from_slice(&self.wake_nonce);
        pt[48..56].copy_from_slice(&self.timestamp_secs.to_be_bytes());
        match self.caller_reflexive_endpoint {
            SocketAddr::V4(v4) => {
                pt[56] = 4;
                pt[57..59].copy_from_slice(&v4.port().to_be_bytes());
                pt[59..63].copy_from_slice(&v4.ip().octets());
            }
            SocketAddr::V6(v6) => {
                pt[56] = 6;
                pt[57..59].copy_from_slice(&v6.port().to_be_bytes());
                pt[59..75].copy_from_slice(&v6.ip().octets());
            }
        }
        pt
    }
    /// Decode a `112 B` zero-padded plaintext slab.
    pub fn from_padded_112b(pt: &[u8]) -> Result<Self, DhtError> {
        if pt.len() != WAKE_INNER_PLAINTEXT_LEN {
            return Err(DhtError::UnifiedPushInvalid(
                "inner wake plaintext must be exactly 112 bytes",
            ));
        }
        let mut caller_id = [0u8; 32];
        caller_id.copy_from_slice(&pt[0..32]);
        let mut wake_nonce = [0u8; 16];
        wake_nonce.copy_from_slice(&pt[32..48]);
        let timestamp_secs = u64::from_be_bytes(pt[48..56].try_into().expect("8 B"));
        let port = u16::from_be_bytes(pt[57..59].try_into().expect("2 B"));
        let endpoint = match pt[56] {
            4 => {
                let ip = Ipv4Addr::new(pt[59], pt[60], pt[61], pt[62]);
                SocketAddr::new(IpAddr::V4(ip), port)
            }
            6 => {
                let oct: [u8; 16] = pt[59..75].try_into().expect("16 B");
                SocketAddr::new(IpAddr::V6(Ipv6Addr::from(oct)), port)
            }
            _ => {
                return Err(DhtError::UnifiedPushInvalid(
                    "invalid address family inside inner wake payload",
                ));
            }
        };
        Ok(Self { caller_node_id: NodeId(caller_id), wake_nonce, timestamp_secs,
            caller_reflexive_endpoint: endpoint, }) }
}

/// Inner Suite `0x03` sealed wake envelope (`1,600 B` KEM ciphertext + `128 B` AEAD slab).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Suite03SealedWake;

impl Suite03SealedWake {
    /// Encapsulate against `receiver_suite03_ek` using fresh OS entropy and seal `payload`
    pub fn seal(receiver_suite03_ek: &[u8], payload: &WakeInnerPayload) -> Result<Vec<u8>, DhtError> {
        let mut encaps_seed = Zeroizing::new([0u8; 64]);
        SysRng.try_fill_bytes(&mut *encaps_seed).map_err(|_| DhtError::UnifiedPushInvalid("OS CSPRNG failure"))?;
        Self::seal_deterministic(receiver_suite03_ek, payload, &encaps_seed)
    }
    /// Deterministically seal `payload` for testing using `encaps_seed_64b`.
    pub fn seal_deterministic(
        receiver_suite03_ek: &[u8],
        payload: &WakeInnerPayload,
        encaps_seed_64b: &[u8; 64],
    ) -> Result<Vec<u8>, DhtError> {
        let (kem_ct, ss) = Suite03MlKem1024MlDsa87.kem_encaps_deterministic(receiver_suite03_ek, encaps_seed_64b)?;
        if kem_ct.len() != SUITE03_KEM_CT_LEN {
            return Err(DhtError::UnifiedPushInvalid(
                "unexpected Suite 0x03 KEM ciphertext length",
            ));
        }
        let k_wake = Zeroizing::new(derive_key("mycelium-v1-unifiedpush-inner-key", &ss.0));
        let nonce_full = Zeroizing::new(derive_key("mycelium-v1-unifiedpush-inner-nonce", &ss.0));
        let mut nonce_24b = [0u8; 24];
        nonce_24b.copy_from_slice(&nonce_full[..24]);
        let pt_112b = payload.to_padded_112b();
        let sealed_128b = xchacha20_poly1305_encrypt(&k_wake, &nonce_24b, &kem_ct, &pt_112b)?;
        if sealed_128b.len() != WAKE_INNER_ENVELOPE_LEN {
            return Err(DhtError::UnifiedPushInvalid(
                "inner sealed wake payload did not equal 128 B",
            ));
        }
        let mut out = Vec::with_capacity(SUITE03_SEALED_WAKE_LEN);
        out.extend_from_slice(&kem_ct);
        out.extend_from_slice(&sealed_128b);
        Ok(out)
    }
    /// Decapsulate and authenticate a `1,728 B` inner Suite `0x03` wake envelope.
    pub fn unseal(receiver_suite03_dk: &[u8], receiver_suite03_ek: &[u8],
        envelope_bytes: &[u8]) -> Result<WakeInnerPayload, DhtError> {
        if !verified_dht::wake_envelope_len_valid(envelope_bytes.len()) {
            return Err(DhtError::UnifiedPushInvalid(
                "Suite 0x03 sealed wake envelope must be 1,728 bytes",
            ));
        }
        let (kem_ct, sealed_128b) = envelope_bytes.split_at(SUITE03_KEM_CT_LEN);
        let ss = Suite03MlKem1024MlDsa87.kem_decaps(receiver_suite03_dk, receiver_suite03_ek, kem_ct)?;
        let k_wake = Zeroizing::new(derive_key("mycelium-v1-unifiedpush-inner-key", &ss.0));
        let nonce_full = Zeroizing::new(derive_key("mycelium-v1-unifiedpush-inner-nonce", &ss.0));
        let mut nonce_24b = [0u8; 24];
        nonce_24b.copy_from_slice(&nonce_full[..24]);
        let pt = xchacha20_poly1305_decrypt(&k_wake, &nonce_24b, kem_ct, sealed_128b)?;
        WakeInnerPayload::from_padded_112b(&pt)
    }
}

/// Receiver (User-Agent) Web Push NIST P-256 subscription credentials.
#[derive(Clone)]
pub struct Rfc8291Subscription {
    ua_secret: P256SecretKey,
    ua_public_65b: [u8; RFC8291_P256_UNCOMPRESSED_LEN],
    auth_secret: [u8; RFC8291_AUTH_SECRET_LEN],
}

impl core::fmt::Debug for Rfc8291Subscription {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Rfc8291Subscription").field("ua_public_65b", &self.ua_public_65b)
            .field("ua_secret", &"[REDACTED]").field("auth_secret", &"[REDACTED]").finish()
    }
}

impl Drop for Rfc8291Subscription {
    fn drop(&mut self) {
        self.auth_secret.zeroize();
    }
}

impl Rfc8291Subscription {
    /// Generate a fresh P-256 subscription keypair and 16-byte `auth` secret using OS CSPRNG.
    pub fn generate() -> Result<Self, DhtError> {
        let mut rng = SysRng;
        let ua_secret = P256SecretKey::try_generate_from_rng(&mut rng)
            .map_err(|_| DhtError::WebPushCryptoError("P-256 key generation failed"))?;
        let mut auth_secret = [0u8; RFC8291_AUTH_SECRET_LEN];
        rng.try_fill_bytes(&mut auth_secret).map_err(|_| DhtError::WebPushCryptoError("OS CSPRNG auth_secret failed"))?;
        Self::from_secret_key(ua_secret, auth_secret)
    }
    /// Construct from a raw 32-byte P-256 scalar and 16-byte `auth_secret`.
    pub fn from_raw_bytes(
        ua_secret_32b: &[u8; 32],
        auth_secret: [u8; RFC8291_AUTH_SECRET_LEN],
    ) -> Result<Self, DhtError> {
        let ua_secret = P256SecretKey::from_bytes(ua_secret_32b.into())
            .map_err(|_| DhtError::WebPushCryptoError("invalid P-256 secret scalar"))?;
        Self::from_secret_key(ua_secret, auth_secret)
    }
    fn from_secret_key(
        ua_secret: P256SecretKey,
        auth_secret: [u8; RFC8291_AUTH_SECRET_LEN],
    ) -> Result<Self, DhtError> {
        let ua_public = ua_secret.public_key();
        let encoded = ua_public.to_sec1_point(false);
        let bytes = encoded.as_bytes();
        if bytes.len() != RFC8291_P256_UNCOMPRESSED_LEN {
            return Err(DhtError::WebPushCryptoError(
                "unexpected P-256 uncompressed public key length",
            ));
        }
        let mut ua_public_65b = [0u8; RFC8291_P256_UNCOMPRESSED_LEN];
        ua_public_65b.copy_from_slice(bytes);
        Ok(Self { ua_secret, ua_public_65b, auth_secret }) }
    /// Uncompressed 65-byte NIST P-256 receiver public key (`0x04 || X || Y`).
    #[must_use]
    pub const fn ua_public_65b(&self) -> &[u8; RFC8291_P256_UNCOMPRESSED_LEN] { &self.ua_public_65b }
    /// 16-byte shared Web Push authentication secret.
    #[must_use]
    pub const fn auth_secret(&self) -> &[u8; RFC8291_AUTH_SECRET_LEN] { &self.auth_secret }
    /// Decrypt an RFC 8291 `aes128gcm` HTTP body using this subscription's private key.
    pub fn decrypt(&self, body: &[u8]) -> Result<Vec<u8>, DhtError> {
        rfc8291_decrypt(&self.ua_secret, &self.ua_public_65b, &self.auth_secret, body)
    }
}

fn p256_ecdh_raw_x(secret: &P256SecretKey,
    peer_public: &P256PublicKey) -> Result<Zeroizing<[u8; 32]>, DhtError> {
    let shared_proj = peer_public.to_projective() * *secret.to_nonzero_scalar();
    if bool::from(shared_proj.is_identity()) {
        return Err(DhtError::WebPushCryptoError(
            "P-256 ECDH produced point at infinity",
        ));
    }
    let shared_affine = shared_proj.to_affine();
    let x_bytes = shared_affine.x();
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(x_bytes.as_slice());
    Ok(out)
}

struct Rfc8291KeyMaterial {
    cek: Zeroizing<[u8; 16]>,
    nonce: Zeroizing<[u8; 12]>,
}

fn derive_rfc8291_cek_and_nonce(
    ecdh_secret: &[u8],
    auth_secret: &[u8; RFC8291_AUTH_SECRET_LEN],
    ua_public_65b: &[u8; RFC8291_P256_UNCOMPRESSED_LEN],
    as_public_65b: &[u8; RFC8291_P256_UNCOMPRESSED_LEN],
    salt: &[u8; RFC8291_SALT_LEN],
) -> Result<Rfc8291KeyMaterial, DhtError> {
    let hk_key = Hkdf::<Sha256>::new(Some(auth_secret), ecdh_secret);
    let mut key_info = Vec::with_capacity(14 + 65 + 65);
    key_info.extend_from_slice(b"WebPush: info\0");
    key_info.extend_from_slice(ua_public_65b);
    key_info.extend_from_slice(as_public_65b);
    let mut ikm = Zeroizing::new([0u8; 32]);
    hk_key.expand(&key_info, &mut *ikm).map_err(|_| DhtError::WebPushCryptoError("HKDF expand WebPush info failed"))?;
    let hk_msg = Hkdf::<Sha256>::new(Some(salt), &*ikm);
    let mut cek = Zeroizing::new([0u8; 16]);
    hk_msg.expand(b"Content-Encoding: aes128gcm\0", &mut *cek)
        .map_err(|_| DhtError::WebPushCryptoError("HKDF expand aes128gcm CEK failed"))?;
    let mut nonce = Zeroizing::new([0u8; 12]);
    hk_msg.expand(b"Content-Encoding: nonce\0", &mut *nonce)
        .map_err(|_| DhtError::WebPushCryptoError("HKDF expand aes128gcm nonce failed"))?;
    Ok(Rfc8291KeyMaterial { cek, nonce })
}

/// Encrypt `plaintext` under authentic **RFC 8291 Web Push (`aes128gcm`)** with
pub fn rfc8291_encrypt(
    ua_public_65b: &[u8; RFC8291_P256_UNCOMPRESSED_LEN],
    auth_secret: &[u8; RFC8291_AUTH_SECRET_LEN],
    plaintext: &[u8],
) -> Result<Vec<u8>, DhtError> {
    let mut rng = SysRng;
    let as_secret = P256SecretKey::try_generate_from_rng(&mut rng)
        .map_err(|_| DhtError::WebPushCryptoError("ephemeral P-256 keygen failed"))?;
    let mut salt = [0u8; RFC8291_SALT_LEN];
    rng.try_fill_bytes(&mut salt).map_err(|_| DhtError::WebPushCryptoError("OS CSPRNG salt failed"))?;
    rfc8291_encrypt_with_ephemeral(ua_public_65b, auth_secret, &as_secret, &salt, RFC8291_DEFAULT_RS, plaintext)
}

/// Deterministic RFC 8291 `aes128gcm` encryption given caller-supplied `as_secret`, `salt`, and `rs`.
pub fn rfc8291_encrypt_with_ephemeral(
    ua_public_65b: &[u8; RFC8291_P256_UNCOMPRESSED_LEN],
    auth_secret: &[u8; RFC8291_AUTH_SECRET_LEN],
    as_secret: &P256SecretKey,
    salt: &[u8; RFC8291_SALT_LEN],
    rs: u32,
    plaintext: &[u8],
) -> Result<Vec<u8>, DhtError> {
    if ua_public_65b[0] != 0x04 {
        return Err(DhtError::WebPushCryptoError(
            "ua_public must be uncompressed 0x04 SEC1 point",
        ));
    }
    let ua_pub = P256PublicKey::from_sec1_bytes(ua_public_65b)
        .map_err(|_| DhtError::WebPushCryptoError("invalid receiver P-256 public key"))?;
    let as_pub_encoded = as_secret.public_key().to_sec1_point(false);
    let as_pub_bytes = as_pub_encoded.as_bytes();
    if as_pub_bytes.len() != RFC8291_P256_UNCOMPRESSED_LEN {
        return Err(DhtError::WebPushCryptoError(
            "ephemeral P-256 public key not 65 bytes",
        ));
    }
    let mut as_public_65b = [0u8; RFC8291_P256_UNCOMPRESSED_LEN];
    as_public_65b.copy_from_slice(as_pub_bytes);
    let min_rs = plaintext.len().checked_add(17).and_then(|v| u32::try_from(v).ok())
        .ok_or(DhtError::WebPushCryptoError("plaintext overflows rs"))?;
    if rs < 18 || rs < min_rs {
        return Err(DhtError::WebPushCryptoError(
            "RFC 8188 record size rs too small for single-record plaintext",
        ));
    }
    let shared = p256_ecdh_raw_x(as_secret, &ua_pub)?;
    let km = derive_rfc8291_cek_and_nonce(shared.as_slice(),
        auth_secret,
        ua_public_65b,
        &as_public_65b,
        salt,
    )?;
    let mut padded = Zeroizing::new(Vec::with_capacity(plaintext.len() + 1));
    padded.extend_from_slice(plaintext);
    padded.push(0x02);
    let cipher = Aes128Gcm::new((&*km.cek).into());
    let gcm_nonce = GcmNonce::from(*km.nonce);
    let ciphertext = cipher.encrypt(&gcm_nonce, padded.as_slice())
        .map_err(|_| DhtError::WebPushCryptoError("AES-128-GCM encryption failed"))?;
    let mut out = Vec::with_capacity(RFC8291_AES128GCM_HEADER_LEN + ciphertext.len());
    out.extend_from_slice(salt);
    out.extend_from_slice(&rs.to_be_bytes());
    out.push(RFC8291_P256_UNCOMPRESSED_LEN as u8);
    out.extend_from_slice(&as_public_65b);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Decrypt an RFC 8291 `aes128gcm` payload given the receiver's `ua_secret`, `ua_public_65b`,
pub fn rfc8291_decrypt(
    ua_secret: &P256SecretKey,
    ua_public_65b: &[u8; RFC8291_P256_UNCOMPRESSED_LEN],
    auth_secret: &[u8; RFC8291_AUTH_SECRET_LEN],
    body: &[u8],
) -> Result<Vec<u8>, DhtError> {
    if body.len() < RFC8291_AES128GCM_HEADER_LEN + 17 {
        return Err(DhtError::WebPushCryptoError(
            "RFC 8291 body shorter than minimum 86 B header + 17 B record",
        ));
    }
    let mut salt = [0u8; RFC8291_SALT_LEN];
    salt.copy_from_slice(&body[0..16]);
    let rs = u32::from_be_bytes(body[16..20].try_into().expect("4 B"));
    if rs < 18 { return Err(DhtError::WebPushCryptoError("RFC 8188 rs < 18")); }
    let idlen = body[20] as usize;
    if idlen != RFC8291_P256_UNCOMPRESSED_LEN {
        return Err(DhtError::WebPushCryptoError(
            "RFC 8291 idlen must be 65 for uncompressed P-256 AS public key",
        ));
    }
    let mut as_public_65b = [0u8; RFC8291_P256_UNCOMPRESSED_LEN];
    as_public_65b.copy_from_slice(&body[21..86]);
    if as_public_65b[0] != 0x04 {
        return Err(DhtError::WebPushCryptoError(
            "AS public key in header is not uncompressed 0x04 SEC1 point",
        ));
    }
    let as_pub = P256PublicKey::from_sec1_bytes(&as_public_65b)
        .map_err(|_| DhtError::WebPushCryptoError("invalid AS P-256 public key in header"))?;
    let ciphertext = &body[RFC8291_AES128GCM_HEADER_LEN..];
    if ciphertext.len() > rs as usize {
        return Err(DhtError::WebPushCryptoError(
            "single-record ciphertext exceeds rs",
        ));
    }
    let shared = p256_ecdh_raw_x(ua_secret, &as_pub)?;
    let km = derive_rfc8291_cek_and_nonce(shared.as_slice(),
        auth_secret,
        ua_public_65b,
        &as_public_65b,
        &salt,
    )?;
    let cipher = Aes128Gcm::new((&*km.cek).into());
    let gcm_nonce = GcmNonce::from(*km.nonce);
    let mut padded = Zeroizing::new(cipher .decrypt(&gcm_nonce, ciphertext)
            .map_err(|_| DhtError::WebPushCryptoError("AES-128-GCM authentication failed"))?,
    );
    while padded.last() == Some(&0x00) {
        padded.pop();
    }
    if padded.pop() != Some(0x02) {
        return Err(DhtError::WebPushCryptoError(
            "missing RFC 8188 final record delimiter 0x02",
        ));
    }
    Ok(padded.to_vec())
}

/// Complete Android UnifiedPush double-encrypted wake helper (RFC 8291 outer +
pub struct UnifiedPushWake;

impl UnifiedPushWake {
    /// Seal `payload` under `receiver_suite03_ek` (`1,728 B`), then encrypt under
    pub fn seal_and_encrypt(
        receiver_suite03_ek: &[u8],
        ua_public_65b: &[u8; RFC8291_P256_UNCOMPRESSED_LEN],
        auth_secret: &[u8; RFC8291_AUTH_SECRET_LEN],
        payload: &WakeInnerPayload,
    ) -> Result<Vec<u8>, DhtError> {
        let inner = Suite03SealedWake::seal(receiver_suite03_ek, payload)?;
        rfc8291_encrypt(ua_public_65b, auth_secret, &inner)
    }
    /// Decrypt outer RFC 8291 `aes128gcm` body and unseal the inner Suite `0x03`
    pub fn decrypt_and_unseal(subscription: &Rfc8291Subscription, receiver_suite03_dk: &[u8],
        receiver_suite03_ek: &[u8], webpush_body: &[u8]) -> Result<WakeInnerPayload, DhtError> {
        let inner = subscription.decrypt(webpush_body)?;
        Suite03SealedWake::unseal(receiver_suite03_dk, receiver_suite03_ek, &inner)
    }
}

/// Zero-knowledge wake dispatch sent to one of two consented 1-hop homelab/desktop
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApnsWakeDispatch {
    pub relay_friend_id: NodeId,
    #[serde(with = "serde_bytes")]
    pub wake_nonce: [u8; IOS_BLIND_WAKE_NONCE_LEN],
}

/// Dual-Friend Blind APNS wake coordinator for an iOS mobile target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DualFriendApnsWakeBridge {
    relay_a: NodeId,
    relay_b: NodeId,
}

impl DualFriendApnsWakeBridge {
    /// Construct a bridge across two distinct consented 1-hop desktop/homelab relays.
    pub fn new(relay_a: NodeId, relay_b: NodeId) -> Result<Self, DhtError> {
        if relay_a == relay_b {
            return Err(DhtError::InvalidWakeBridge(
                "dual-friend APNS relays must be distinct 1-hop friends",
            ));
        }
        Ok(Self { relay_a, relay_b })
    }
    /// Mint and pair a fresh OS-CSPRNG `128 B` random wake nonce for redundant
    pub fn mint_blind_wake(&self) -> Result<[ApnsWakeDispatch; 2], DhtError> {
        let mut wake_nonce = [0u8; IOS_BLIND_WAKE_NONCE_LEN];
        SysRng.try_fill_bytes(&mut wake_nonce).map_err(|_| DhtError::InvalidWakeBridge("OS CSPRNG failure"))?;
        Ok(self.dispatch_with_nonce(wake_nonce))
    }
    /// Construct twin [`ApnsWakeDispatch`] frames carrying an explicit `128 B` nonce.
    #[must_use]
    pub const fn dispatch_with_nonce(
        &self,
        wake_nonce: [u8; IOS_BLIND_WAKE_NONCE_LEN],
    ) -> [ApnsWakeDispatch; 2] { [ ApnsWakeDispatch { relay_friend_id: self.relay_a, wake_nonce },
            ApnsWakeDispatch { relay_friend_id: self.relay_b, wake_nonce },
        ]
    }
}

/// Outcome of ingesting a `128 B` blind APNS wake nonce on the waking iOS client.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum WakeArrivalOutcome {
    WakeTriggered,
    DuplicateSuppressed,
}

const WAKE_DECAY_Q16_ONE: u64 = 1 << 16;
const WAKE_DECAY_Q16_MAX_AMPLITUDE: u64 = 4 << 16;

#[derive(Copy, Clone, Debug)]
struct WakeDigestEntry {
    first_seen_secs: u64,
    last_seen_secs: u64,
    amplitude_q16: u64,
    arrival_seq: u64,
}

impl WakeDigestEntry {
    #[inline]
    fn decay_weight_q16(&self, now_secs: u64, ttl_secs: u64) -> u64 {
        if !verified_dht::wake_ttl_not_expired(self.first_seen_secs, now_secs, ttl_secs) {
            return 0;
        }
        let half_life_secs = (ttl_secs / 4).max(1);
        let dt = now_secs.saturating_sub(self.last_seen_secs);
        let q = dt / half_life_secs;
        let r = dt % half_life_secs;
        let x_q16 = ((u128::from(r) << 16) / u128::from(half_life_secs)) as u64;
        let frac_q16 = WAKE_DECAY_Q16_ONE - ((5 * x_q16) >> 3) + (((x_q16 * x_q16) >> 16) >> 3);
        let scaled = ((u128::from(self.amplitude_q16) * u128::from(frac_q16)) >> 16) as u64;
        if q >= 63 {
            1
        } else { (scaled >> q).max(1) }
    }
}

/// Bounded deduplication tracker on the waking iOS client suppressing twin
#[derive(Clone, Debug)]
pub struct IosWakeDeduplicator {
    max_entries: usize,
    ttl_secs: u64,
    seen_hashes: BTreeMap<[u8; 32], WakeDigestEntry>,
    next_arrival_seq: u64,
}

impl Default for IosWakeDeduplicator {
    fn default() -> Self { Self::new(DEFAULT_WAKE_DEDUP_CAPACITY, DEFAULT_WAKE_DEDUP_TTL_SECS) }
}

impl IosWakeDeduplicator {
    /// Create a bounded deduplicator holding up to `max_entries` wake digests for `ttl_secs`.
    #[must_use]
    pub fn new(max_entries: usize, ttl_secs: u64) -> Self {
        Self {
            max_entries: verified_dht::wake_dedup_capacity_clamp(max_entries),
            ttl_secs,
            seen_hashes: BTreeMap::new(),
            next_arrival_seq: 0,
        }
    }
    /// Number of currently tracked wake nonce digests.
    #[must_use]
    pub fn len(&self) -> usize { self.seen_hashes.len() }
    /// Whether the tracker is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool { self.seen_hashes.is_empty() }
    /// Ingest a `128 B` blind wake nonce received via APNS.
    pub fn ingest_wake_nonce(
        &mut self,
        wake_nonce: &[u8; IOS_BLIND_WAKE_NONCE_LEN],
        now_secs: u64,
    ) -> WakeArrivalOutcome {
        self.ingest_wake_digest(*blake3::hash(wake_nonce).as_bytes(), now_secs)
    }

    fn ingest_wake_digest(&mut self, digest: [u8; 32], now_secs: u64) -> WakeArrivalOutcome {
        self.prune_expired(now_secs);
        if let Some(entry) = self.seen_hashes.get_mut(&digest) {
            if verified_dht::wake_ttl_not_expired(entry.first_seen_secs, now_secs, self.ttl_secs) {
                let cur_weight = entry.decay_weight_q16(now_secs, self.ttl_secs);
                if now_secs >= entry.last_seen_secs {
                    entry.amplitude_q16 = cur_weight.saturating_add(WAKE_DECAY_Q16_ONE >> 1)
                        .min(WAKE_DECAY_Q16_MAX_AMPLITUDE);
                    entry.last_seen_secs = now_secs;
                }
                return WakeArrivalOutcome::DuplicateSuppressed;
            }
            self.seen_hashes.remove(&digest);
        }
        while self.seen_hashes.len() >= self.max_entries {
            let victim = self.seen_hashes.iter().min_by_key(|(_, entry)| {
                    (entry.decay_weight_q16(now_secs, self.ttl_secs),
                        entry.last_seen_secs,
                        entry.arrival_seq,
                    )
                }).map(|(digest_key, _)| *digest_key);
            if let Some(victim_digest) = victim {
                self.seen_hashes.remove(&victim_digest);
            } else {
                break;
            }
        }
        let seq = self.next_arrival_seq;
        self.next_arrival_seq = self.next_arrival_seq.wrapping_add(1);
        self.seen_hashes.insert(
            digest,
            WakeDigestEntry { first_seen_secs: now_secs, last_seen_secs: now_secs,
                amplitude_q16: WAKE_DECAY_Q16_ONE, arrival_seq: seq, },
        );
        WakeArrivalOutcome::WakeTriggered
    }
    fn prune_expired(&mut self, now_secs: u64) {
        let ttl = self.ttl_secs;
        self.seen_hashes.retain(|_, entry| {
            verified_dht::wake_ttl_not_expired(entry.first_seen_secs, now_secs, ttl)
        });
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;
    #[kani::proof]
    fn prove_ios_wake_deduplicator_capacity_and_dedup() {
        let cap: usize = kani::any();
        let ttl: u64 = kani::any();
        let dedup = IosWakeDeduplicator::new(cap, ttl);
        assert!(dedup.max_entries >= 1 && dedup.is_empty() && dedup.len() == 0);
        let first_seen: u64 = kani::any();
        let last_seen: u64 = kani::any();
        let now: u64 = kani::any();
        let amp: u64 = kani::any();
        kani::assume(last_seen >= first_seen && amp <= WAKE_DECAY_Q16_MAX_AMPLITUDE);
        let entry = WakeDigestEntry { first_seen_secs: first_seen, last_seen_secs: last_seen, amplitude_q16: amp, arrival_seq: 0 };
        let w = entry.decay_weight_q16(now, ttl);
        assert!(w <= WAKE_DECAY_Q16_MAX_AMPLITUDE);
        if now.saturating_sub(first_seen) > ttl {
            assert!(w == 0);
        }
        let next_amp = w.saturating_add(WAKE_DECAY_Q16_ONE >> 1).min(WAKE_DECAY_Q16_MAX_AMPLITUDE);
        assert!(next_amp <= WAKE_DECAY_Q16_MAX_AMPLITUDE);
    }
}
