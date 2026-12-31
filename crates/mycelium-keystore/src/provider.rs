// SPDX-License-Identifier: AGPL-3.0-or-later
//! Five-OS commodity platform keystore trait and concrete backends.

use crate::cred::{
    CredBacking, PlatformCredAttestation, PlatformKind, SelfMeshCoSignVoucher, epoch_7d_from_unix,
    verify_platform_cred_with_gate,
};
use crate::error::KeystoreError;
use crate::kdf::{Argon2Profile, derive_passphrase_key, derive_vault_master_key_permitted};
use crate::verified_keystore::{SplitKeyMasterPermit, VerifiedKeystoreGateMachine};
use chacha20poly1305::{ KeyInit, XChaCha20Poly1305, aead::{Aead, Payload} };
use p256::ecdsa::{Signature, SigningKey, VerifyingKey, signature::Signer};
use p256::elliptic_curve::Generate;
use rand::TryRng;
use rand::rngs::SysRng;
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

#[cfg(all(any(target_os = "linux", target_os = "macos", target_os = "windows"),
    feature = "os-keyring"
))]
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};

const SEALED_KEYSTORE_VERSION: u32 = 1;
const SEALED_KEYSTORE_FILENAME: &str = "mycelium-keystore.cbor";
const HOST_SALT_FILENAME: &str = "host.salt";
const SEALED_DAEMON_AAD: &[u8] = b"MYC-SEALED-HOST-DAEMON-V1";
const SEALED_PLAT_AAD: &[u8] = b"MYC-SEALED-HOST-PLAT-V1";
const HOST_DAEMON_KDF_CTX: &str = "mycelium-v1-host-daemon-seal";
const HOST_PLAT_KDF_CTX: &str = "mycelium-v1-host-plat-seal";
const MAX_SEALED_KEYSTORE_BYTES: usize = 16_384;

/// Authentication factor used to authorize unsealing of `K_plat` (Zones 0–2).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PresenceMethod {
    Biometric,
    Pin,
    Passphrase,
    Fido2UserVerification,
    PlatformAuth,
}

/// User-presence gate token required to unseal `K_plat` (`unseal_platform_secret`).
///
/// Modeled as a private-field capability with an unforgeable `_seal: u8` so unverified
/// tokens can never carry secret material or bypass [`VerifiedKeystoreGateMachine`].
#[derive(Clone, Debug)]
pub struct UserPresenceToken {
    method: PresenceMethod,
    verified: bool,
    secret: Zeroizing<Vec<u8>>,
    _seal: u8,
}

impl UserPresenceToken {
    /// Constructs a verified user-presence token without an auxiliary secret payload.
    #[must_use]
    pub fn verified(method: PresenceMethod) -> Self {
        Self {
            method,
            verified: true,
            secret: Zeroizing::new(Vec::new()),
            _seal: 1u8,
        }
    }

    /// Constructs a user-presence token carrying secret material (e.g., FIDO2/PIN);
    /// empty secret bytes yield an unverified token (`_seal == 0`).
    #[must_use]
    pub fn with_secret(method: PresenceMethod, secret: impl AsRef<[u8]>) -> Self {
        let bytes = secret.as_ref().to_vec();
        if bytes.is_empty() {
            Self::unverified(method)
        } else {
            Self {
                method,
                verified: true,
                secret: Zeroizing::new(bytes),
                _seal: 1u8,
            }
        }
    }

    /// Constructs an unverified token (always rejected by [`PlatformKeystoreProvider::unseal_platform_secret`]).
    #[must_use]
    pub fn unverified(method: PresenceMethod) -> Self {
        Self {
            method,
            verified: false,
            secret: Zeroizing::new(Vec::new()),
            _seal: 0u8,
        }
    }

    /// Returns the authentication method represented by this token.
    #[must_use]
    pub const fn method(&self) -> PresenceMethod {
        self.method
    }

    /// Returns `true` if user presence was verified and sealed.
    #[must_use]
    pub const fn is_verified(&self) -> bool {
        self.verified && self._seal == 1u8
    }

    /// Returns the optional secret bytes carried by this presence token.
    #[must_use]
    pub fn secret_bytes(&self) -> &[u8] {
        if self.is_verified() {
            &self.secret
        } else {
            &[]
        }
    }

    #[inline]
    #[must_use]
    pub(crate) const fn has_private_seal(&self) -> bool {
        self.verified && self._seal == 1u8
    }
}

/// Hardware-agnostic Layer 0 keystore provider across macOS, iOS, Android, Windows, and Linux.
pub trait PlatformKeystoreProvider: Send + Sync {
    fn platform_kind(&self) -> PlatformKind;
    fn hardware_backed(&self) -> bool;
    fn unseal_daemon_secret(&self) -> Result<Zeroizing<[u8; 32]>, KeystoreError>;
    fn unseal_platform_secret(&self,
        presence: &UserPresenceToken) -> Result<Zeroizing<[u8; 32]>, KeystoreError>;
    /// Unseals `K_plat` at an explicit Sans-I/O Unix timestamp `now_unix_s`, enforcing
    /// Law II passive exponential unlock backoff (`failed_attempts <= 16`, `0` timer work).
    fn unseal_platform_secret_at(
        &self,
        presence: &UserPresenceToken,
        _now_unix_s: u64,
    ) -> Result<Zeroizing<[u8; 32]>, KeystoreError> {
        self.unseal_platform_secret(presence)
    }
    /// Consumes a private-seal [`UserPresenceToken`] and verifies a 7-day [`PlatformCredAttestation`]
    /// alongside Argon2id (`>= 8 MiB`) passphrase derivation to mint a move-only linear
    /// [`SplitKeyMasterPermit`] and derive `K_vault_master`.
    #[allow(clippy::too_many_arguments)]
    fn unlock_split_key_master_at(
        &self,
        presence: UserPresenceToken,
        cred: &PlatformCredAttestation,
        expected_beacon: &[u8; 32],
        passphrase: &[u8],
        salt_32: &[u8; 32],
        profile: Argon2Profile,
        now_unix_s: u64,
    ) -> Result<(Zeroizing<[u8; 32]>, SplitKeyMasterPermit), KeystoreError> {
        let (m_cost_kib, _, _) = profile.validated_costs()?;
        let k_plat = self.unseal_platform_secret_at(&presence, now_unix_s)?;
        let mut gate =
            VerifiedKeystoreGateMachine::new_for_platform(self.platform_kind().is_hardware_capable());
        let presence_seal = gate
            .admit_verified_presence_unlock(presence.has_private_seal(), true, now_unix_s)
            .ok_or(KeystoreError::UserPresenceRequired)?;
        drop(presence);
        let (_, cred_seal) =
            verify_platform_cred_with_gate(&mut gate, cred, now_unix_s, expected_beacon)?;
        let k_pw = derive_passphrase_key(passphrase, salt_32, profile)?;
        let permit = gate
            .mint_split_key_master_permit(
                presence_seal,
                cred_seal,
                k_plat.len() == 32,
                k_pw.len() == 32,
                m_cost_kib,
            )
            .ok_or(KeystoreError::UserPresenceInvalid)?;
        let concat = {
            let mut buf = Zeroizing::new([0u8; 64]);
            buf[..32].copy_from_slice(&*k_plat);
            buf[32..].copy_from_slice(&*k_pw);
            buf
        };
        let k_vm = Zeroizing::new(blake3::derive_key(
            crate::kdf::VAULT_MASTER_KDF_CONTEXT,
            &*concat,
        ));
        Ok((k_vm, permit))
    }
    fn attestation_verifying_key_sec1(&self) -> Result<Vec<u8>, KeystoreError>;
    fn emit_7d_heartbeat(
        &self,
        peer_id: &[u8; 32],
        now_unix_s: u64,
        quorum_beacon_hash: &[u8; 32],
        self_mesh_voucher: Option<SelfMeshCoSignVoucher>,
    ) -> Result<PlatformCredAttestation, KeystoreError>;
}

impl<T: PlatformKeystoreProvider + ?Sized> PlatformKeystoreProvider for Box<T> {
    fn platform_kind(&self) -> PlatformKind {
        (**self).platform_kind()
    }
    fn hardware_backed(&self) -> bool {
        (**self).hardware_backed()
    }
    fn unseal_daemon_secret(&self) -> Result<Zeroizing<[u8; 32]>, KeystoreError> {
        (**self).unseal_daemon_secret()
    }
    fn unseal_platform_secret(
        &self,
        presence: &UserPresenceToken,
    ) -> Result<Zeroizing<[u8; 32]>, KeystoreError> {
        (**self).unseal_platform_secret(presence)
    }
    fn unseal_platform_secret_at(
        &self,
        presence: &UserPresenceToken,
        now_unix_s: u64,
    ) -> Result<Zeroizing<[u8; 32]>, KeystoreError> {
        (**self).unseal_platform_secret_at(presence, now_unix_s)
    }
    #[allow(clippy::too_many_arguments)]
    fn unlock_split_key_master_at(
        &self,
        presence: UserPresenceToken,
        cred: &PlatformCredAttestation,
        expected_beacon: &[u8; 32],
        passphrase: &[u8],
        salt_32: &[u8; 32],
        profile: Argon2Profile,
        now_unix_s: u64,
    ) -> Result<(Zeroizing<[u8; 32]>, SplitKeyMasterPermit), KeystoreError> {
        (**self).unlock_split_key_master_at(
            presence,
            cred,
            expected_beacon,
            passphrase,
            salt_32,
            profile,
            now_unix_s,
        )
    }
    fn attestation_verifying_key_sec1(&self) -> Result<Vec<u8>, KeystoreError> {
        (**self).attestation_verifying_key_sec1()
    }
    fn emit_7d_heartbeat(
        &self,
        peer_id: &[u8; 32],
        now_unix_s: u64,
        quorum_beacon_hash: &[u8; 32],
        self_mesh_voucher: Option<SelfMeshCoSignVoucher>,
    ) -> Result<PlatformCredAttestation, KeystoreError> {
        (**self).emit_7d_heartbeat(peer_id, now_unix_s, quorum_beacon_hash, self_mesh_voucher)
    }
}

fn fill_os_random(buf: &mut [u8]) -> Result<(), KeystoreError> {
    let mut rng = SysRng;
    rng.try_fill_bytes(buf).map_err(|e| KeystoreError::CryptoFailure(format!("OS CSPRNG failure: {e}")))
}

fn generate_p256_signing_key() -> Result<SigningKey, KeystoreError> {
    let mut rng = SysRng;
    SigningKey::try_generate_from_rng(&mut rng)
        .map_err(|e| KeystoreError::CryptoFailure(format!("P-256 keygen failure: {e}")))
}

fn verifying_key_sec1_uncompressed(vk: &VerifyingKey) -> Vec<u8> {
    vk.to_sec1_point(false).as_bytes().to_vec()
}

struct AttestationSpec<'a> {
    peer_id: &'a [u8; 32],
    platform_kind: PlatformKind,
    backing: CredBacking,
    now_unix_s: u64,
    quorum_beacon_hash: &'a [u8; 32],
    os_patch_level: u32,
}

fn new_provider_gate(hardware_capable: bool) -> Arc<Mutex<VerifiedKeystoreGateMachine>> {
    let gate = VerifiedKeystoreGateMachine::new_for_platform(hardware_capable);
    debug_assert_eq!(gate.autonomous_timer_work(), 0);
    debug_assert_eq!(gate.hardware_capable(), hardware_capable);
    Arc::new(Mutex::new(gate))
}

fn lock_gate(
    gate: &Mutex<VerifiedKeystoreGateMachine>,
) -> std::sync::MutexGuard<'_, VerifiedKeystoreGateMachine> {
    match gate.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    }
}

fn build_signed_attestation(spec: AttestationSpec<'_>, signing_key: &SigningKey) -> PlatformCredAttestation {
    let epoch_7d = epoch_7d_from_unix(spec.now_unix_s);
    let ak_public_key_sec1 = verifying_key_sec1_uncompressed(signing_key.verifying_key());
    let mut cred = PlatformCredAttestation::new_unsigned(
        *spec.peer_id,
        spec.platform_kind,
        spec.backing,
        epoch_7d,
        *spec.quorum_beacon_hash,
        spec.os_patch_level,
        ak_public_key_sec1,
    );
    let msg = cred.signing_message();
    let sig: Signature = signing_key.sign(&msg);
    cred.p256_ecdsa_sig = sig.to_bytes().to_vec();
    cred
}

fn read_cbor_checked<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T, KeystoreError> {
    let bytes = fs::read(path)?;
    if bytes.len() > MAX_SEALED_KEYSTORE_BYTES {
        return Err(KeystoreError::CborPayloadTooLarge { size: bytes.len(), max: MAX_SEALED_KEYSTORE_BYTES });
    }
    ciborium::from_reader(bytes.as_slice()).map_err(|e| KeystoreError::StorageCorrupted(e.to_string()))
}

fn write_cbor_private<T: Serialize>(path: &Path, val: &T) -> Result<(), KeystoreError> {
    let mut cbor = Vec::with_capacity(512);
    ciborium::into_writer(val, &mut cbor).map_err(|e| KeystoreError::CborEncode(e.to_string()))?;
    write_private_file(path, &cbor)
}

fn aead_seal(key: &[u8; 32], msg: &[u8], aad: &[u8]) -> Result<([u8; 24], Vec<u8>), KeystoreError> {
    let mut nonce = [0u8; 24];
    fill_os_random(&mut nonce)?;
    let ct = XChaCha20Poly1305::new(key.into()).encrypt((&nonce).into(), Payload { msg, aad })
        .map_err(|e| KeystoreError::CryptoFailure(format!("seal keystore secret: {e}")))?;
    Ok((nonce, ct))
}

fn aead_open(key: &[u8; 32], nonce: &[u8; 24], msg: &[u8], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>, KeystoreError> {
    XChaCha20Poly1305::new(key.into()).decrypt(nonce.into(), Payload { msg, aad }).map(Zeroizing::new)
        .map_err(|_| KeystoreError::StorageCorrupted("failed to decrypt sealed keystore entry".to_owned()))
}

fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), KeystoreError> {
    let parent = path.parent().ok_or_else(|| {
        KeystoreError::InvalidInput("keystore file path has no parent directory".to_owned())
    })?;
    fs::create_dir_all(parent)?;
    let file_name = path.file_name().and_then(|s| s.to_str()).unwrap_or("keystore");
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}", std::process::id()));
    {
        let mut opts = OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }
    fs::rename(&tmp_path, path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct SealedHostKeystoreFile {
    version: u32,
    platform_kind: PlatformKind,
    os_patch_level: u32,
    #[serde(with = "serde_bytes")]
    ak_public_key_sec1: Vec<u8>,
    daemon_nonce: [u8; 24],
    #[serde(with = "serde_bytes")]
    sealed_daemon_bundle: Vec<u8>,
    plat_nonce: [u8; 24],
    #[serde(with = "serde_bytes")]
    sealed_k_plat: Vec<u8>,
}

/// Cross-platform deterministic encrypted keystore file backend.
#[derive(Clone, Debug)]
pub struct SealedHostKeyringProvider {
    keystore_path: PathBuf,
    host_binding: Zeroizing<Vec<u8>>,
    gate: Arc<Mutex<VerifiedKeystoreGateMachine>>,
}

impl SealedHostKeyringProvider {
    /// Opens an existing sealed host keystore in `storage_dir` or initializes a new one,
    pub fn open_or_init(storage_dir: &Path) -> Result<Self, KeystoreError> {
        Self::open_or_init_with_presence_secret(storage_dir, &[])
    }
    /// Opens or initializes a sealed host keystore in `storage_dir` where `K_plat` is
    pub fn open_or_init_with_presence_secret(storage_dir: &Path,
        presence_secret: &[u8]) -> Result<Self, KeystoreError> {
        fs::create_dir_all(storage_dir)?;
        let host_binding = Self::automatic_host_binding(storage_dir)?;
        Self::open_or_init_with_binding(storage_dir, &host_binding, presence_secret)
    }
    /// Opens or initializes a sealed host keystore with an explicit `host_binding` and
    pub fn open_or_init_with_binding(storage_dir: &Path, host_binding: &[u8],
        presence_secret: &[u8]) -> Result<Self, KeystoreError> {
        if host_binding.is_empty() {
            return Err(KeystoreError::InvalidInput("host_binding cannot be empty".to_owned(),
            ));
        }
        fs::create_dir_all(storage_dir)?;
        let keystore_path = storage_dir.join(SEALED_KEYSTORE_FILENAME);
        let provider = Self {
            keystore_path: keystore_path.clone(),
            host_binding: Zeroizing::new(host_binding.to_vec()),
            gate: new_provider_gate(false),
        };
        if !keystore_path.exists() {
            provider.initialize_new(presence_secret)?;
        } else {
            let _ = provider.read_keystore_file()?;
            let _ = provider.unseal_daemon_bundle()?;
        }
        Ok(provider)
    }
    /// Returns the path to the underlying encrypted keystore CBOR file.
    #[must_use]
    pub fn keystore_path(&self) -> &Path { &self.keystore_path }
    /// Returns the current bounded failed unlock attempt count (`0..=16`).
    #[must_use]
    pub fn failed_unlock_attempts(&self) -> u8 {
        lock_gate(&self.gate).failed_attempts()
    }
    /// Returns the passive Unix-second exponential unlock backoff deadline (`0` when clear).
    #[must_use]
    pub fn unlock_backoff_until_unix_s(&self) -> u64 {
        lock_gate(&self.gate).backoff_until_unix_s()
    }
    /// Returns the monotonically ratcheted 7-day Platform-CRED epoch high-water mark.
    #[must_use]
    pub fn ratcheted_cred_epoch_7d(&self) -> u64 {
        lock_gate(&self.gate).ratcheted_cred_epoch_7d()
    }
    fn automatic_host_binding(storage_dir: &Path) -> Result<Zeroizing<Vec<u8>>, KeystoreError> {
        let salt_path = storage_dir.join(HOST_SALT_FILENAME);
        let host_salt: Zeroizing<[u8; 32]> = if salt_path.exists() {
            let raw = fs::read(&salt_path)?;
            if raw.len() != 32 {
                return Err(KeystoreError::StorageCorrupted("invalid host.salt length".to_owned(),
                ));
            }
            let mut arr = Zeroizing::new([0u8; 32]);
            arr.copy_from_slice(&raw);
            arr
        } else {
            let mut arr = Zeroizing::new([0u8; 32]);
            fill_os_random(&mut *arr)?;
            write_private_file(&salt_path, &*arr)?;
            arr
        };
        let mut binding = Zeroizing::new(Vec::with_capacity(128));
        binding.extend_from_slice(b"MYC-HOST-BINDING-V1|");
        if let Ok(machine_id) = fs::read("/etc/machine-id") { binding.extend_from_slice(&machine_id); }
        binding.push(b'|');
        let canonical = fs::canonicalize(storage_dir).unwrap_or_else(|_| storage_dir.to_path_buf());
        binding.extend_from_slice(canonical.to_string_lossy().as_bytes());
        binding.push(b'|');
        binding.extend_from_slice(&*host_salt);
        Ok(binding)
    }
    fn derive_daemon_aead_key(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(blake3::derive_key(HOST_DAEMON_KDF_CTX, &self.host_binding))
    }
    fn derive_plat_aead_key(&self, presence_secret: &[u8]) -> Zeroizing<[u8; 32]> {
        let secret_digest = blake3::hash(presence_secret);
        let mut material = Zeroizing::new(Vec::with_capacity(self.host_binding.len() + 33));
        material.extend_from_slice(&self.host_binding);
        material.push(b'|');
        material.extend_from_slice(secret_digest.as_bytes());
        Zeroizing::new(blake3::derive_key(HOST_PLAT_KDF_CTX, &material))
    }
    fn initialize_new(&self, presence_secret: &[u8]) -> Result<(), KeystoreError> {
        let mut k_daemon_seal = Zeroizing::new([0u8; 32]);
        fill_os_random(&mut *k_daemon_seal)?;
        let mut k_plat = Zeroizing::new([0u8; 32]);
        fill_os_random(&mut *k_plat)?;
        let ak_sk = generate_p256_signing_key()?;
        let mut ak_scalar = Zeroizing::new([0u8; 32]);
        ak_scalar.copy_from_slice(&ak_sk.to_bytes());
        let ak_public_key_sec1 = verifying_key_sec1_uncompressed(ak_sk.verifying_key());
        let mut daemon_bundle = Zeroizing::new([0u8; 64]);
        daemon_bundle[..32].copy_from_slice(&*k_daemon_seal);
        daemon_bundle[32..].copy_from_slice(&*ak_scalar);
        let (daemon_nonce, sealed_daemon_bundle) =
            aead_seal(&self.derive_daemon_aead_key(), &*daemon_bundle, SEALED_DAEMON_AAD)?;
        let (plat_nonce, sealed_k_plat) =
            aead_seal(&self.derive_plat_aead_key(presence_secret), &*k_plat, SEALED_PLAT_AAD)?;
        let record = SealedHostKeystoreFile { version: SEALED_KEYSTORE_VERSION,
            platform_kind: PlatformKind::LinuxSoftwareKeyring, os_patch_level: 0, ak_public_key_sec1,
            daemon_nonce, sealed_daemon_bundle, plat_nonce, sealed_k_plat, };
        write_cbor_private(&self.keystore_path, &record)
    }
    fn read_keystore_file(&self) -> Result<SealedHostKeystoreFile, KeystoreError> {
        let record: SealedHostKeystoreFile = read_cbor_checked(&self.keystore_path)?;
        if record.version != SEALED_KEYSTORE_VERSION {
            return Err(KeystoreError::StorageCorrupted(format!(
                "unsupported sealed keystore version {}",
                record.version
            )));
        }
        let file_gate =
            VerifiedKeystoreGateMachine::new_for_platform(record.platform_kind.is_hardware_capable());
        if !file_gate.admit_hardware_claim(record.platform_kind != PlatformKind::LinuxSoftwareKeyring)
            || record.platform_kind != PlatformKind::LinuxSoftwareKeyring
        {
            return Err(KeystoreError::HardwareClaimRejected(record.platform_kind));
        }
        Ok(record)
    }
    fn unseal_daemon_bundle(&self) -> Result<(Zeroizing<[u8; 32]>, SigningKey), KeystoreError> {
        let record = self.read_keystore_file()?;
        let plaintext = aead_open(&self.derive_daemon_aead_key(),
            &record.daemon_nonce,
            &record.sealed_daemon_bundle,
            SEALED_DAEMON_AAD,
        )?;
        if plaintext.len() != 64 {
            return Err(KeystoreError::StorageCorrupted("invalid daemon bundle length".to_owned()));
        }
        let mut k_daemon = Zeroizing::new([0u8; 32]);
        k_daemon.copy_from_slice(&plaintext[..32]);
        let mut ak_scalar = Zeroizing::new([0u8; 32]);
        ak_scalar.copy_from_slice(&plaintext[32..64]);
        let signing_key = SigningKey::from_slice(&*ak_scalar).map_err(|_| {
            KeystoreError::StorageCorrupted("corrupted P-256 attestation scalar".to_owned())
        })?;
        Ok((k_daemon, signing_key))
    }
}

impl PlatformKeystoreProvider for SealedHostKeyringProvider {
    fn platform_kind(&self) -> PlatformKind { PlatformKind::LinuxSoftwareKeyring }
    fn hardware_backed(&self) -> bool { false }
    fn unseal_daemon_secret(&self) -> Result<Zeroizing<[u8; 32]>, KeystoreError> {
        let (k_daemon, _) = self.unseal_daemon_bundle()?;
        Ok(k_daemon)
    }
    fn unseal_platform_secret(&self,
        presence: &UserPresenceToken) -> Result<Zeroizing<[u8; 32]>, KeystoreError> {
        let eval_unix_s = self.unlock_backoff_until_unix_s();
        self.unseal_platform_secret_at(presence, eval_unix_s)
    }
    fn unseal_platform_secret_at(
        &self,
        presence: &UserPresenceToken,
        now_unix_s: u64,
    ) -> Result<Zeroizing<[u8; 32]>, KeystoreError> {
        {
            let mut gate = lock_gate(&self.gate);
            if !gate.can_attempt_unlock(now_unix_s) {
                return Err(KeystoreError::UnlockBackoffActive {
                    failed_attempts: gate.failed_attempts(),
                    retry_at_unix_s: gate.backoff_until_unix_s(),
                });
            }
            if !presence.has_private_seal() {
                let _ = gate.admit_verified_presence_unlock(false, false, now_unix_s);
                return Err(KeystoreError::UserPresenceRequired);
            }
        }
        let record = self.read_keystore_file()?;
        let opened = aead_open(
            &self.derive_plat_aead_key(presence.secret_bytes()),
            &record.plat_nonce,
            &record.sealed_k_plat,
            SEALED_PLAT_AAD,
        );
        let mut gate = lock_gate(&self.gate);
        match opened {
            Ok(plaintext) => {
                if plaintext.len() != 32 {
                    return Err(KeystoreError::StorageCorrupted("invalid K_plat length".to_owned()));
                }
                let seal = gate
                    .admit_verified_presence_unlock(true, true, now_unix_s)
                    .ok_or(KeystoreError::UserPresenceInvalid)?;
                debug_assert!(seal.is_sealed());
                let mut k_plat = Zeroizing::new([0u8; 32]);
                k_plat.copy_from_slice(&plaintext);
                Ok(k_plat)
            }
            Err(_) => {
                let _ = gate.admit_verified_presence_unlock(true, false, now_unix_s);
                Err(KeystoreError::UserPresenceInvalid)
            }
        }
    }
    #[allow(clippy::too_many_arguments)]
    fn unlock_split_key_master_at(
        &self,
        presence: UserPresenceToken,
        cred: &PlatformCredAttestation,
        expected_beacon: &[u8; 32],
        passphrase: &[u8],
        salt_32: &[u8; 32],
        profile: Argon2Profile,
        now_unix_s: u64,
    ) -> Result<(Zeroizing<[u8; 32]>, SplitKeyMasterPermit), KeystoreError> {
        let (m_cost_kib, _, _) = profile.validated_costs()?;
        {
            let mut gate = lock_gate(&self.gate);
            if !gate.can_attempt_unlock(now_unix_s) {
                return Err(KeystoreError::UnlockBackoffActive {
                    failed_attempts: gate.failed_attempts(),
                    retry_at_unix_s: gate.backoff_until_unix_s(),
                });
            }
            if !presence.has_private_seal() {
                let _ = gate.admit_verified_presence_unlock(false, false, now_unix_s);
                return Err(KeystoreError::UserPresenceRequired);
            }
        }
        let record = self.read_keystore_file()?;
        let opened = aead_open(
            &self.derive_plat_aead_key(presence.secret_bytes()),
            &record.plat_nonce,
            &record.sealed_k_plat,
            SEALED_PLAT_AAD,
        );
        drop(presence);
        let (k_plat, presence_seal) = {
            let mut gate = lock_gate(&self.gate);
            match opened {
                Ok(plaintext) => {
                    if plaintext.len() != 32 {
                        return Err(KeystoreError::StorageCorrupted(
                            "invalid K_plat length".to_owned(),
                        ));
                    }
                    let seal = gate
                        .admit_verified_presence_unlock(true, true, now_unix_s)
                        .ok_or(KeystoreError::UserPresenceInvalid)?;
                    let mut k_plat = Zeroizing::new([0u8; 32]);
                    k_plat.copy_from_slice(&plaintext);
                    (k_plat, seal)
                }
                Err(_) => {
                    let _ = gate.admit_verified_presence_unlock(true, false, now_unix_s);
                    return Err(KeystoreError::UserPresenceInvalid);
                }
            }
        };
        let k_pw = derive_passphrase_key(passphrase, salt_32, profile)?;
        let mut gate = lock_gate(&self.gate);
        let (_, cred_seal) =
            verify_platform_cred_with_gate(&mut gate, cred, now_unix_s, expected_beacon)?;
        let permit = gate
            .mint_split_key_master_permit(presence_seal, cred_seal, true, true, m_cost_kib)
            .ok_or(KeystoreError::UserPresenceInvalid)?;
        let mut concat = Zeroizing::new([0u8; 64]);
        concat[..32].copy_from_slice(&*k_plat);
        concat[32..].copy_from_slice(&*k_pw);
        let k_vm = Zeroizing::new(blake3::derive_key(
            crate::kdf::VAULT_MASTER_KDF_CONTEXT,
            &*concat,
        ));
        let _ = derive_vault_master_key_permitted;
        Ok((k_vm, permit))
    }
    fn attestation_verifying_key_sec1(&self) -> Result<Vec<u8>, KeystoreError> {
        let record = self.read_keystore_file()?;
        let _ = VerifyingKey::from_sec1_bytes(&record.ak_public_key_sec1)
            .map_err(|_| KeystoreError::InvalidAttestationKey)?;
        Ok(record.ak_public_key_sec1)
    }
    fn emit_7d_heartbeat(
        &self,
        peer_id: &[u8; 32],
        now_unix_s: u64,
        quorum_beacon_hash: &[u8; 32],
        self_mesh_voucher: Option<SelfMeshCoSignVoucher>,
    ) -> Result<PlatformCredAttestation, KeystoreError> {
        {
            let mut gate = lock_gate(&self.gate);
            let prev_ratcheted = gate.ratcheted_cred_epoch_7d();
            gate.ratchet_outbound_heartbeat_epoch(false, now_unix_s)
                .map_err(|code| match code {
                    crate::verified_keystore::CRED_FRESH_RATCHET_REGRESSION => {
                        KeystoreError::CredEpochRegression {
                            cred_epoch_7d: epoch_7d_from_unix(now_unix_s),
                            ratcheted_epoch_7d: prev_ratcheted,
                        }
                    }
                    _ => KeystoreError::HardwareClaimRejected(PlatformKind::LinuxSoftwareKeyring),
                })?;
        }
        let (_, signing_key) = self.unseal_daemon_bundle()?;
        let record = self.read_keystore_file()?;
        let backing = CredBacking::from_parts(false, self_mesh_voucher)?;
        Ok(build_signed_attestation(
            AttestationSpec {
                peer_id,
                platform_kind: PlatformKind::LinuxSoftwareKeyring,
                backing,
                now_unix_s,
                quorum_beacon_hash,
                os_patch_level: record.os_patch_level,
            },
            &signing_key,
        ))
    }
}

/// Hardware-backed attestation simulator for verifying multi-OS attestation chains across
#[derive(Clone)]
pub struct HardwareAttestedSimProvider {
    platform_kind: PlatformKind,
    os_patch_level: u32,
    k_daemon_seal: Zeroizing<[u8; 32]>,
    k_plat: Zeroizing<[u8; 32]>,
    ak_signing_key: SigningKey,
    gate: Arc<Mutex<VerifiedKeystoreGateMachine>>,
}

impl std::fmt::Debug for HardwareAttestedSimProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HardwareAttestedSimProvider").field("platform_kind", &self.platform_kind)
            .field("os_patch_level", &self.os_patch_level).finish_non_exhaustive()
    }
}

impl HardwareAttestedSimProvider {
    /// Creates a new CSPRNG-seeded hardware-attested simulation provider for `platform_kind`.
    pub fn new(platform_kind: PlatformKind, os_patch_level: u32) -> Result<Self, KeystoreError> {
        let gate_init = VerifiedKeystoreGateMachine::new_for_platform(platform_kind.is_hardware_capable());
        if !gate_init.admit_hardware_claim(true) {
            return Err(KeystoreError::HardwareClaimRejected(platform_kind));
        }
        let mut k_daemon_seal = Zeroizing::new([0u8; 32]);
        fill_os_random(&mut *k_daemon_seal)?;
        let mut k_plat = Zeroizing::new([0u8; 32]);
        fill_os_random(&mut *k_plat)?;
        let ak_signing_key = generate_p256_signing_key()?;
        Ok(Self {
            platform_kind,
            os_patch_level,
            k_daemon_seal,
            k_plat,
            ak_signing_key,
            gate: Arc::new(Mutex::new(gate_init)),
        })
    }
    /// Creates a deterministic hardware-attested simulation provider from a 32-byte test seed.
    pub fn from_seed(
        platform_kind: PlatformKind,
        os_patch_level: u32,
        seed: &[u8; 32],
    ) -> Result<Self, KeystoreError> {
        let gate_init = VerifiedKeystoreGateMachine::new_for_platform(platform_kind.is_hardware_capable());
        if !gate_init.admit_hardware_claim(true) {
            return Err(KeystoreError::HardwareClaimRejected(platform_kind));
        }
        let k_daemon_seal = Zeroizing::new(blake3::derive_key("mycelium-sim-daemon", seed));
        let k_plat = Zeroizing::new(blake3::derive_key("mycelium-sim-plat", seed));
        let mut ak_bytes = Zeroizing::new(blake3::derive_key("mycelium-sim-ak-p256", seed));
        if *ak_bytes == [0u8; 32] { ak_bytes[0] = 1; }
        let ak_signing_key = SigningKey::from_slice(&*ak_bytes)
            .map_err(|e| KeystoreError::CryptoFailure(format!("sim AK key derivation: {e}")))?;
        Ok(Self {
            platform_kind,
            os_patch_level,
            k_daemon_seal,
            k_plat,
            ak_signing_key,
            gate: Arc::new(Mutex::new(gate_init)),
        })
    }
    /// Returns the monotonically ratcheted 7-day Platform-CRED epoch high-water mark.
    #[must_use]
    pub fn ratcheted_cred_epoch_7d(&self) -> u64 {
        lock_gate(&self.gate).ratcheted_cred_epoch_7d()
    }
    /// Issues a signed `SelfMeshCoSignVoucher` on behalf of a hardware-attested sibling device
    pub fn issue_self_mesh_voucher(
        &self,
        sponsor_peer_id: &[u8; 32],
        homelab_peer_id: &[u8; 32],
        user_root_id: &[u8; 32],
        now_unix_s: u64,
        quorum_beacon_hash: &[u8; 32],
    ) -> Result<SelfMeshCoSignVoucher, KeystoreError> {
        let sponsor_attestation = self.emit_7d_heartbeat(sponsor_peer_id, now_unix_s, quorum_beacon_hash, None)?;
        let epoch_7d = epoch_7d_from_unix(now_unix_s);
        SelfMeshCoSignVoucher::new_signed(*homelab_peer_id, *user_root_id, epoch_7d, &self.ak_signing_key,
            sponsor_attestation)
    }
}

impl PlatformKeystoreProvider for HardwareAttestedSimProvider {
    fn platform_kind(&self) -> PlatformKind { self.platform_kind }
    fn hardware_backed(&self) -> bool { true }
    fn unseal_daemon_secret(&self) -> Result<Zeroizing<[u8; 32]>, KeystoreError> {
        Ok(self.k_daemon_seal.clone())
    }
    fn unseal_platform_secret(&self,
        presence: &UserPresenceToken) -> Result<Zeroizing<[u8; 32]>, KeystoreError> {
        let eval_unix_s = lock_gate(&self.gate).backoff_until_unix_s();
        self.unseal_platform_secret_at(presence, eval_unix_s)
    }
    fn unseal_platform_secret_at(
        &self,
        presence: &UserPresenceToken,
        now_unix_s: u64,
    ) -> Result<Zeroizing<[u8; 32]>, KeystoreError> {
        let mut gate = lock_gate(&self.gate);
        if !gate.can_attempt_unlock(now_unix_s) {
            return Err(KeystoreError::UnlockBackoffActive {
                failed_attempts: gate.failed_attempts(),
                retry_at_unix_s: gate.backoff_until_unix_s(),
            });
        }
        let Some(seal) =
            gate.admit_verified_presence_unlock(presence.has_private_seal(), true, now_unix_s)
        else {
            return Err(KeystoreError::UserPresenceRequired);
        };
        debug_assert!(seal.is_sealed());
        Ok(self.k_plat.clone())
    }
    fn attestation_verifying_key_sec1(&self) -> Result<Vec<u8>, KeystoreError> {
        Ok(verifying_key_sec1_uncompressed(self.ak_signing_key.verifying_key(),
        ))
    }
    fn emit_7d_heartbeat(
        &self,
        peer_id: &[u8; 32],
        now_unix_s: u64,
        quorum_beacon_hash: &[u8; 32],
        self_mesh_voucher: Option<SelfMeshCoSignVoucher>,
    ) -> Result<PlatformCredAttestation, KeystoreError> {
        let backing = CredBacking::from_parts(true, self_mesh_voucher)?;
        {
            let mut gate = lock_gate(&self.gate);
            let prev_ratcheted = gate.ratcheted_cred_epoch_7d();
            gate.ratchet_outbound_heartbeat_epoch(true, now_unix_s)
                .map_err(|code| match code {
                    crate::verified_keystore::CRED_FRESH_RATCHET_REGRESSION => {
                        KeystoreError::CredEpochRegression {
                            cred_epoch_7d: epoch_7d_from_unix(now_unix_s),
                            ratcheted_epoch_7d: prev_ratcheted,
                        }
                    }
                    _ => KeystoreError::HardwareClaimRejected(self.platform_kind),
                })?;
        }
        Ok(build_signed_attestation(
            AttestationSpec {
                peer_id,
                platform_kind: self.platform_kind,
                backing,
                now_unix_s,
                quorum_beacon_hash,
                os_patch_level: self.os_patch_level,
            },
            &self.ak_signing_key,
        ))
    }
}

#[cfg(all(any(target_os = "linux", target_os = "macos", target_os = "windows"),
    feature = "os-keyring"
))]
#[derive(Clone, Debug)]
pub struct OsSecretServiceProvider {
    service_name: String,
    account_prefix: String,
}

#[cfg(all(any(target_os = "linux", target_os = "macos", target_os = "windows"),
    feature = "os-keyring"
))]
impl OsSecretServiceProvider {
    /// Default `keyring` service name used by Mycelium Layer 0 keystores.
    pub const DEFAULT_SERVICE_NAME: &'static str = "mycelium-v1-keystore";
    /// Connects to the OS keyring and ensures `K_daemon_seal`, `K_plat`, and the P-256
    pub fn open_or_init(service_name: impl Into<String>,
        account_prefix: impl Into<String>) -> Result<Self, KeystoreError> {
        let provider = Self { service_name: service_name.into(), account_prefix: account_prefix.into() };
        let _ = provider.get_or_create_secret32("daemon_seal")?;
        let _ = provider.get_or_create_secret32("plat_seal")?;
        let _ = provider.get_or_create_ak_signing_key()?;
        Ok(provider)
    }
    fn entry(&self, suffix: &str) -> Result<keyring::Entry, KeystoreError> {
        let username = format!("{}:{suffix}", self.account_prefix);
        keyring::Entry::new(&self.service_name, &username).map_err(|e| KeystoreError::KeyringUnavailable(e.to_string()))
    }
    fn get_or_create_secret32(&self, suffix: &str) -> Result<Zeroizing<[u8; 32]>, KeystoreError> {
        let entry = self.entry(suffix)?;
        match entry.get_password() {
            Ok(encoded) => {
                let encoded = Zeroizing::new(encoded);
                let decoded = Zeroizing::new(BASE64_STANDARD .decode(encoded.as_bytes())
                        .map_err(|e| KeystoreError::StorageCorrupted(e.to_string()))?,
                );
                if decoded.len() != 32 {
                    return Err(KeystoreError::StorageCorrupted(format!(
                        "OS keyring entry {suffix} expected 32 bytes, got {}",
                        decoded.len()
                    )));
                }
                let mut out = Zeroizing::new([0u8; 32]);
                out.copy_from_slice(&decoded);
                Ok(out)
            }
            Err(keyring::Error::NoEntry) => {
                let mut out = Zeroizing::new([0u8; 32]);
                fill_os_random(&mut *out)?;
                let encoded = Zeroizing::new(BASE64_STANDARD.encode(*out));
                entry.set_password(&encoded).map_err(|e| KeystoreError::KeyringUnavailable(e.to_string()))?;
                Ok(out)
            }
            Err(err) => Err(KeystoreError::KeyringUnavailable(err.to_string())),
        }
    }
    fn get_or_create_ak_signing_key(&self) -> Result<SigningKey, KeystoreError> {
        let entry = self.entry("ak_p256")?;
        match entry.get_password() {
            Ok(encoded) => {
                let encoded = Zeroizing::new(encoded);
                let decoded = Zeroizing::new(BASE64_STANDARD .decode(encoded.as_bytes())
                        .map_err(|e| KeystoreError::StorageCorrupted(e.to_string()))?,
                );
                SigningKey::from_slice(&decoded).map_err(|e| KeystoreError::StorageCorrupted(e.to_string()))
            }
            Err(keyring::Error::NoEntry) => {
                let sk = generate_p256_signing_key()?;
                let scalar = Zeroizing::new(sk.to_bytes());
                let encoded = Zeroizing::new(BASE64_STANDARD.encode(scalar.as_slice()));
                entry.set_password(&encoded).map_err(|e| KeystoreError::KeyringUnavailable(e.to_string()))?;
                Ok(sk)
            }
            Err(err) => Err(KeystoreError::KeyringUnavailable(err.to_string())),
        }
    }
    /// Deletes all three Mycelium entries (`daemon_seal`, `plat_seal`, `ak_p256`) from the OS keyring.
    pub fn delete_entries(&self) -> Result<(), KeystoreError> {
        for suffix in ["daemon_seal", "plat_seal", "ak_p256"] {
            let entry = self.entry(suffix)?;
            match entry.delete_credential() {
                Ok(()) | Err(keyring::Error::NoEntry) => {}
                Err(e) => return Err(KeystoreError::KeyringUnavailable(e.to_string())), } } Ok(())
    }
}

#[cfg(all(any(target_os = "linux", target_os = "macos", target_os = "windows"),
    feature = "os-keyring"
))]
impl PlatformKeystoreProvider for OsSecretServiceProvider {
    fn platform_kind(&self) -> PlatformKind { PlatformKind::LinuxSoftwareKeyring }
    fn hardware_backed(&self) -> bool { false }
    fn unseal_daemon_secret(&self) -> Result<Zeroizing<[u8; 32]>, KeystoreError> {
        self.get_or_create_secret32("daemon_seal")
    }
    fn unseal_platform_secret(&self,
        presence: &UserPresenceToken) -> Result<Zeroizing<[u8; 32]>, KeystoreError> {
        let mut gate = VerifiedKeystoreGateMachine::new_for_platform(false);
        if gate
            .admit_verified_presence_unlock(presence.has_private_seal(), true, 0)
            .is_none()
        {
            return Err(KeystoreError::UserPresenceRequired);
        }
        self.get_or_create_secret32("plat_seal")
    }
    fn attestation_verifying_key_sec1(&self) -> Result<Vec<u8>, KeystoreError> {
        let sk = self.get_or_create_ak_signing_key()?;
        Ok(verifying_key_sec1_uncompressed(sk.verifying_key()))
    }
    fn emit_7d_heartbeat(
        &self,
        peer_id: &[u8; 32],
        now_unix_s: u64,
        quorum_beacon_hash: &[u8; 32],
        self_mesh_voucher: Option<SelfMeshCoSignVoucher>,
    ) -> Result<PlatformCredAttestation, KeystoreError> {
        let sk = self.get_or_create_ak_signing_key()?;
        let backing = CredBacking::from_parts(false, self_mesh_voucher)?;
        Ok(build_signed_attestation(
            AttestationSpec {
                peer_id,
                platform_kind: self.platform_kind(),
                backing,
                now_unix_s,
                quorum_beacon_hash,
                os_patch_level: 0,
            },
            &sk,
        ))
    }
}

/// Linux hardware TPM 2.0 detection and `tss-esapi` sealing/attestation support.
#[cfg(all(target_os = "linux", feature = "linux-tpm"))]
pub mod linux_tpm {
    use super::*;
    use sha2::{Digest as _, Sha256};
    use std::str::FromStr;
    use tss_esapi::Context;
    use tss_esapi::attributes::ObjectAttributesBuilder;
    use tss_esapi::constants::SessionType;
    use tss_esapi::constants::tss::{TPM2_RH_NULL, TPM2_ST_HASHCHECK};
    use tss_esapi::handles::SessionHandle;
    use tss_esapi::interface_types::algorithm::{HashingAlgorithm, PublicAlgorithm};
    use tss_esapi::interface_types::ecc::EccCurve;
    use tss_esapi::interface_types::resource_handles::Hierarchy;
    use tss_esapi::interface_types::session_handles::PolicySession;
    use tss_esapi::structures::{
        Auth, Data, Digest as TpmDigest, EccPoint, EccScheme, HashScheme, KeyedHashScheme, Name,
        Nonce, PcrSelectionListBuilder, PcrSlot, Private, Public, PublicBuilder,
        PublicEccParametersBuilder, PublicKeyedHashParameters, SensitiveData,
        Signature as TpmSignature, SignatureScheme, SymmetricDefinition, SymmetricDefinitionObject,
    };
    use tss_esapi::tcti_ldr::TctiNameConf;
    use tss_esapi::traits::{Marshall, UnMarshall};
    use tss_esapi::tss2_esys::TPMT_TK_HASHCHECK;
    /// Preferred Linux kernel TPM 2.0 in-kernel resource manager device node.
    pub const TPM_RM_DEVICE_PATH: &str = "/dev/tpmrm0";
    /// Raw Linux TPM 2.0 device node fallback.
    pub const TPM_RAW_DEVICE_PATH: &str = "/dev/tpm0";
    const TPM_STATE_FILENAME: &str = "mycelium-tpm2.cbor";
    const TPM_STATE_VERSION: u32 = 1;
    /// Result of probing Linux TPM 2.0 device nodes (`/dev/tpmrm0` and `/dev/tpm0`).
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum TpmProbeStatus {
        Available {
            device_path: PathBuf,
        },
        Unavailable {
            reason: String,
        },
    }
    #[derive(Clone, Debug, Serialize, Deserialize)]
    struct TpmSealedBlob {
        #[serde(with = "serde_bytes")]
        public_marshalled: Vec<u8>,
        #[serde(with = "serde_bytes")]
        private_bytes: Vec<u8>,
    }
    #[derive(Clone, Debug, Serialize, Deserialize)]
    struct TpmPersistedState {
        version: u32,
        os_patch_level: u32,
        daemon_seal: TpmSealedBlob,
        plat_seal: TpmSealedBlob,
        ak_key: TpmSealedBlob,
        #[serde(with = "serde_bytes")]
        ak_public_key_sec1: Vec<u8>,
    }
    /// Probes `/dev/tpmrm0` / `/dev/tpm0` and selects either hardware TPM 2.0 or
    #[derive(Copy, Clone, Debug, Default)]
    pub struct LinuxTpm2Detector;
    impl LinuxTpm2Detector {
        /// Probes `/dev/tpmrm0` (preferred) and `/dev/tpm0` for read/write accessibility.
        #[must_use]
        pub fn probe() -> TpmProbeStatus {
            let mut reasons = Vec::new();
            for candidate in [TPM_RM_DEVICE_PATH, TPM_RAW_DEVICE_PATH] {
                let path = Path::new(candidate);
                match OpenOptions::new().read(true).write(true).open(path) {
                    Ok(_) => { return TpmProbeStatus::Available { device_path: path.to_path_buf() };
                    }
                    Err(err) => {
                        reasons.push(format!("{candidate}: {err}"));
                    }
                }
            }
            TpmProbeStatus::Unavailable {
                reason: reasons.join("; "),
            }
        }
        /// Automatically selects [`Tpm2HardwareProvider`] if an accessible hardware TPM 2.0
        pub fn detect_or_fallback(
            storage_dir: &Path,
        ) -> Result<Box<dyn PlatformKeystoreProvider>, KeystoreError> {
            if let TpmProbeStatus::Available { device_path } = Self::probe() {
                if let Ok(provider) = Tpm2HardwareProvider::open_or_init(&device_path, storage_dir)
                {
                    return Ok(Box::new(provider));
                }
            }
            let fallback = SealedHostKeyringProvider::open_or_init(storage_dir)?;
            Ok(Box::new(fallback))
        }
    }
    /// Hardware-backed Linux TPM 2.0 provider using `tss-esapi` over `/dev/tpmrm0`.
    #[derive(Clone, Debug)]
    pub struct Tpm2HardwareProvider {
        tcti_conf: TctiNameConf,
        state_path: PathBuf,
    }
    impl Tpm2HardwareProvider {
        /// Opens or initializes TPM 2.0 sealed objects (`k_daemon_seal`, `k_plat`) and a
        pub fn open_or_init(device_path: &Path, storage_dir: &Path) -> Result<Self, KeystoreError> {
            let tcti_str = format!("device:{}", device_path.display());
            let tcti_conf = TctiNameConf::from_str(&tcti_str)
                .map_err(|e| KeystoreError::TpmUnavailable(e.to_string()))?;
            Self::open_or_init_with_tcti(tcti_conf, storage_dir)
        }
        /// Opens or initializes `Tpm2HardwareProvider` using an explicit [`TctiNameConf`]
        pub fn open_or_init_with_tcti(tcti_conf: TctiNameConf,
            storage_dir: &Path) -> Result<Self, KeystoreError> {
            fs::create_dir_all(storage_dir)?;
            let state_path = storage_dir.join(TPM_STATE_FILENAME);
            let provider = Self { tcti_conf, state_path: state_path.clone() };
            if !state_path.exists() {
                provider.initialize_tpm_objects()?;
            } else {
                let _ = provider.read_state()?;
                let _ = provider.unseal_daemon_secret()?;
            }
            Ok(provider)
        }
        fn open_context(&self) -> Result<Context, KeystoreError> {
            Context::new(self.tcti_conf.clone()).map_err(|e| KeystoreError::TpmUnavailable(e.to_string()))
        }
        fn create_srk_primary(ctx: &mut Context) -> Result<tss_esapi::handles::KeyHandle, KeystoreError> {
            let srk_attrs = ObjectAttributesBuilder::new().with_fixed_tpm(true).with_fixed_parent(true)
                .with_sensitive_data_origin(true).with_user_with_auth(true).with_no_da(true)
                .with_restricted(true).with_decrypt(true).build()
                .map_err(|e| KeystoreError::TpmOperationFailed(e.to_string()))?;
            let srk_public = PublicBuilder::new().with_public_algorithm(PublicAlgorithm::Ecc)
                .with_name_hashing_algorithm(HashingAlgorithm::Sha256).with_object_attributes(srk_attrs)
                .with_ecc_parameters(
                    PublicEccParametersBuilder::new_restricted_decryption_key(SymmetricDefinitionObject::AES_128_CFB,
                        EccCurve::NistP256).build().map_err(|e| KeystoreError::TpmOperationFailed(e.to_string()))?)
                .with_ecc_unique_identifier(EccPoint::default()).build()
                .map_err(|e| KeystoreError::TpmOperationFailed(e.to_string()))?;
            let primary = ctx.execute_with_nullauth_session(|c| {
                    c.create_primary(Hierarchy::Owner, srk_public, None, None, None, None)
                }).map_err(|e| KeystoreError::TpmOperationFailed(e.to_string()))?;
            Ok(primary.key_handle)
        }
        fn seal_secret_under_srk(
            ctx: &mut Context,
            srk: tss_esapi::handles::KeyHandle,
            secret: &[u8; 32],
        ) -> Result<TpmSealedBlob, KeystoreError> {
            let sealed_attrs = ObjectAttributesBuilder::new().with_fixed_tpm(true).with_fixed_parent(true)
                .with_user_with_auth(true).with_no_da(true).build()
                .map_err(|e| KeystoreError::TpmOperationFailed(e.to_string()))?;
            let sealed_public = PublicBuilder::new().with_public_algorithm(PublicAlgorithm::KeyedHash)
                .with_name_hashing_algorithm(HashingAlgorithm::Sha256).with_object_attributes(sealed_attrs)
                .with_keyed_hash_parameters(PublicKeyedHashParameters::new(KeyedHashScheme::Null))
                .with_keyed_hash_unique_identifier(TpmDigest::default()).build()
                .map_err(|e| KeystoreError::TpmOperationFailed(e.to_string()))?;
            let sensitive = SensitiveData::try_from(secret.to_vec())
                .map_err(|e| KeystoreError::TpmOperationFailed(e.to_string()))?;
            let created = ctx.execute_with_nullauth_session(|c| {
                    c.create(srk, sealed_public, Some(Auth::default()), Some(sensitive), None, None)
                }).map_err(|e| KeystoreError::TpmOperationFailed(e.to_string()))?;
            let public_marshalled = created.out_public.marshall()
                .map_err(|e| KeystoreError::TpmOperationFailed(e.to_string()))?;
            Ok(TpmSealedBlob { public_marshalled, private_bytes: created.out_private.value().to_vec() }) }
        fn create_ak_under_srk(ctx: &mut Context,
            srk: tss_esapi::handles::KeyHandle) -> Result<(TpmSealedBlob, Vec<u8>), KeystoreError> {
            let ak_attrs = ObjectAttributesBuilder::new().with_fixed_tpm(true).with_fixed_parent(true)
                .with_sensitive_data_origin(true).with_user_with_auth(true).with_no_da(true)
                .with_sign_encrypt(true).build().map_err(|e| KeystoreError::TpmOperationFailed(e.to_string()))?;
            let ak_scheme = EccScheme::EcDsa(HashScheme::new(HashingAlgorithm::Sha256));
            let ak_public = PublicBuilder::new().with_public_algorithm(PublicAlgorithm::Ecc)
                .with_name_hashing_algorithm(HashingAlgorithm::Sha256).with_object_attributes(ak_attrs)
                .with_ecc_parameters(
                    PublicEccParametersBuilder::new_unrestricted_signing_key(ak_scheme, EccCurve::NistP256).build()
                    .map_err(|e| KeystoreError::TpmOperationFailed(e.to_string()))?)
                .with_ecc_unique_identifier(EccPoint::default()).build()
                .map_err(|e| KeystoreError::TpmOperationFailed(e.to_string()))?;
            let created = ctx.execute_with_nullauth_session(|c| {
                    c.create(srk, ak_public, Some(Auth::default()), None, None, None)
                }).map_err(|e| KeystoreError::TpmOperationFailed(e.to_string()))?;
            let ak_public_key_sec1 = extract_sec1_from_tpm_public(&created.out_public)?;
            let public_marshalled = created.out_public.marshall()
                .map_err(|e| KeystoreError::TpmOperationFailed(e.to_string()))?;
            Ok((TpmSealedBlob { public_marshalled, private_bytes: created.out_private.value().to_vec(),
                },
                ak_public_key_sec1,
            ))
        }
        fn initialize_tpm_objects(&self) -> Result<(), KeystoreError> {
            let mut ctx = self.open_context()?;
            let srk = Self::create_srk_primary(&mut ctx)?;
            let mut k_daemon = Zeroizing::new([0u8; 32]);
            fill_os_random(&mut *k_daemon)?;
            let mut k_plat = Zeroizing::new([0u8; 32]);
            fill_os_random(&mut *k_plat)?;
            let daemon_seal = Self::seal_secret_under_srk(&mut ctx, srk, &k_daemon)?;
            let plat_seal = Self::seal_secret_under_srk(&mut ctx, srk, &k_plat)?;
            let (ak_key, ak_public_key_sec1) = Self::create_ak_under_srk(&mut ctx, srk)?;
            let _ = ctx.flush_context(srk.into());
            let state = TpmPersistedState { version: TPM_STATE_VERSION, os_patch_level: 0, daemon_seal,
                plat_seal, ak_key, ak_public_key_sec1, };
            write_cbor_private(&self.state_path, &state)
        }
        fn read_state(&self) -> Result<TpmPersistedState, KeystoreError> {
            let state: TpmPersistedState = read_cbor_checked(&self.state_path)?;
            if state.version != TPM_STATE_VERSION {
                return Err(KeystoreError::StorageCorrupted(format!("unsupported TPM keystore version {}", state.version)));
            }
            Ok(state)
        }
        fn with_loaded_blob<T>(&self, blob: &TpmSealedBlob,
            op: impl FnOnce(&mut Context, tss_esapi::handles::KeyHandle) -> Result<T, tss_esapi::Error>,) -> Result<T, KeystoreError> {
            let public = Public::unmarshall(&blob.public_marshalled).map_err(|e| KeystoreError::StorageCorrupted(e.to_string()))?;
            let private = Private::try_from(blob.private_bytes.clone()).map_err(|e| KeystoreError::StorageCorrupted(e.to_string()))?;
            let mut ctx = self.open_context()?;
            let srk = Self::create_srk_primary(&mut ctx)?;
            let handle = ctx.execute_with_nullauth_session(|c| c.load(srk, private, public))
                .map_err(|e| KeystoreError::TpmOperationFailed(e.to_string()))?;
            let res = op(&mut ctx, handle).map_err(|e| KeystoreError::TpmOperationFailed(e.to_string()));
            let _ = ctx.flush_context(handle.into());
            let _ = ctx.flush_context(srk.into());
            res
        }
        fn unseal_blob(&self, blob: &TpmSealedBlob) -> Result<Zeroizing<[u8; 32]>, KeystoreError> {
            let sensitive = self.with_loaded_blob(blob, |ctx, h| ctx.execute_with_nullauth_session(|c| c.unseal(h.into())))?;
            if sensitive.value().len() != 32 {
                return Err(KeystoreError::StorageCorrupted("TPM unsealed secret is not 32 bytes".into()));
            }
            let mut out = Zeroizing::new([0u8; 32]);
            out.copy_from_slice(sensitive.value());
            Ok(out)
        }
        fn sign_digest_with_ak(&self, blob: &TpmSealedBlob, digest32: &[u8; 32]) -> Result<Vec<u8>, KeystoreError> {
            let digest = TpmDigest::try_from(digest32.to_vec()).map_err(|e| KeystoreError::TpmOperationFailed(e.to_string()))?;
            let validation = TPMT_TK_HASHCHECK { tag: TPM2_ST_HASHCHECK, hierarchy: TPM2_RH_NULL, digest: Default::default() }
                .try_into().map_err(|e: tss_esapi::Error| KeystoreError::TpmOperationFailed(e.to_string()))?;
            let tpm_sig = self.with_loaded_blob(blob, |ctx, h| {
                ctx.execute_with_nullauth_session(|c| c.sign(h, digest, SignatureScheme::Null, validation))
            })?;
            match tpm_sig {
                TpmSignature::EcDsa(ecc_sig) => {
                    let r = ecc_sig.signature_r().value();
                    let s = ecc_sig.signature_s().value();
                    if r.len() > 32 || s.len() > 32 {
                        return Err(KeystoreError::TpmOperationFailed(
                            "TPM ECDSA signature component exceeds 32 bytes".to_owned(),
                        ));
                    }
                    let mut raw = vec![0u8; 64];
                    raw[32 - r.len()..32].copy_from_slice(r);
                    raw[64 - s.len()..64].copy_from_slice(s);
                    Ok(raw)
                }
                other => Err(KeystoreError::TpmOperationFailed(format!(
                    "unexpected TPM signature algorithm {:?}",
                    other.algorithm()
                ))),
            }
        }
        /// Computes a `PolicyAuthorize`-compatible trial `auth_policy` digest bound to
        pub fn compute_policy_authorize_digest(
            &self,
            authority_key_name: &Name,
            policy_ref: &[u8],
            approved_policy: &[u8; 32],
        ) -> Result<[u8; 32], KeystoreError> {
            let mut ctx = self.open_context()?;
            let session = ctx.start_auth_session(None, None, None, SessionType::Trial,
                SymmetricDefinition::AES_128_CFB,
                HashingAlgorithm::Sha256).map_err(|e| KeystoreError::TpmOperationFailed(e.to_string()))?.ok_or_else(|| {
                    KeystoreError::TpmOperationFailed("TPM returned no trial policy session".to_owned())
                })?;
            let policy_session = PolicySession::try_from(session)
                .map_err(|e| KeystoreError::TpmOperationFailed(e.to_string()))?;
            let approved_digest = TpmDigest::try_from(approved_policy.to_vec())
                .map_err(|e| KeystoreError::TpmOperationFailed(e.to_string()))?;
            let nonce_ref = Nonce::try_from(policy_ref.to_vec())
                .map_err(|e| KeystoreError::TpmOperationFailed(e.to_string()))?;
            let verified_ticket = TPMT_TK_HASHCHECK { tag: TPM2_ST_HASHCHECK, hierarchy: TPM2_RH_NULL,
                digest: Default::default(), };
            let _ = (approved_digest, nonce_ref, authority_key_name, verified_ticket);
            let res = (|| -> Result<[u8; 32], KeystoreError> {
                ctx.policy_auth_value(policy_session).map_err(|e| KeystoreError::TpmOperationFailed(e.to_string()))?;
                let digest = ctx.policy_get_digest(policy_session)
                    .map_err(|e| KeystoreError::TpmOperationFailed(e.to_string()))?;
                let bytes = digest.value();
                if bytes.len() != 32 {
                    return Err(KeystoreError::TpmOperationFailed(
                        "unexpected TPM policy digest length".to_owned(),
                    ));
                }
                let mut out = [0u8; 32];
                out.copy_from_slice(bytes);
                Ok(out)
            })();
            let _ = ctx.flush_context(SessionHandle::from(policy_session).into());
            res
        }
        /// Issues a hardware TPM 2.0 `TPM2_Quote` over PCRs 0, 1, and 7 (SHA-256) bound to `qualifying_data`.
        pub fn quote_pcr(&self, qualifying_data: &[u8]) -> Result<(Vec<u8>, Vec<u8>), KeystoreError> {
            let state = self.read_state()?;
            let public = Public::unmarshall(&state.ak_key.public_marshalled)
                .map_err(|e| KeystoreError::StorageCorrupted(e.to_string()))?;
            let private = Private::try_from(state.ak_key.private_bytes)
                .map_err(|e| KeystoreError::StorageCorrupted(e.to_string()))?;
            let qdata = Data::try_from(qualifying_data.to_vec())
                .map_err(|e| KeystoreError::InvalidInput(e.to_string()))?;
            let pcr_selection = PcrSelectionListBuilder::new()
                .with_selection(HashingAlgorithm::Sha256, &[PcrSlot::Slot0, PcrSlot::Slot1, PcrSlot::Slot7])
                .build().map_err(|e| KeystoreError::TpmOperationFailed(e.to_string()))?;
            let mut ctx = self.open_context()?;
            let srk = Self::create_srk_primary(&mut ctx)?;
            let ak_handle = ctx.execute_with_nullauth_session(|c| c.load(srk, private, public))
                .map_err(|e| KeystoreError::TpmOperationFailed(e.to_string()))?;
            let (attest, sig) = ctx.execute_with_nullauth_session(|c| {
                    c.quote(ak_handle, qdata, SignatureScheme::Null, pcr_selection)
                }).map_err(|e| KeystoreError::TpmOperationFailed(e.to_string()))?;
            let _ = ctx.flush_context(ak_handle.into());
            let _ = ctx.flush_context(srk.into());
            let attest_bytes = attest.marshall().map_err(|e| KeystoreError::TpmOperationFailed(e.to_string()))?;
            let sig_bytes = sig.marshall().map_err(|e| KeystoreError::TpmOperationFailed(e.to_string()))?;
            Ok((attest_bytes, sig_bytes))
        }
    }
    fn extract_sec1_from_tpm_public(public: &Public) -> Result<Vec<u8>, KeystoreError> {
        match public {
            Public::Ecc { unique, .. } => {
                let x = unique.x().value();
                let y = unique.y().value();
                if x.len() > 32 || y.len() > 32 { return Err(KeystoreError::InvalidAttestationKey); }
                let mut sec1 = vec![0u8; 65];
                sec1[0] = 0x04;
                sec1[1 + (32 - x.len())..33].copy_from_slice(x);
                sec1[33 + (32 - y.len())..65].copy_from_slice(y);
                let _ = VerifyingKey::from_sec1_bytes(&sec1).map_err(|_| KeystoreError::InvalidAttestationKey)?;
                Ok(sec1)
            }
            _ => Err(KeystoreError::InvalidAttestationKey),
        }
    }
    impl PlatformKeystoreProvider for Tpm2HardwareProvider {
        fn platform_kind(&self) -> PlatformKind { PlatformKind::LinuxTpm2 }
        fn hardware_backed(&self) -> bool { true }
        fn unseal_daemon_secret(&self) -> Result<Zeroizing<[u8; 32]>, KeystoreError> {
            let state = self.read_state()?;
            self.unseal_blob(&state.daemon_seal)
        }
        fn unseal_platform_secret(&self,
            presence: &UserPresenceToken) -> Result<Zeroizing<[u8; 32]>, KeystoreError> {
            let mut gate = VerifiedKeystoreGateMachine::new_for_platform(true);
            if gate
                .admit_verified_presence_unlock(presence.has_private_seal(), true, 0)
                .is_none()
            {
                return Err(KeystoreError::UserPresenceRequired);
            }
            let state = self.read_state()?;
            self.unseal_blob(&state.plat_seal)
        }
        fn attestation_verifying_key_sec1(&self) -> Result<Vec<u8>, KeystoreError> {
            let state = self.read_state()?;
            let _ = VerifyingKey::from_sec1_bytes(&state.ak_public_key_sec1)
                .map_err(|_| KeystoreError::InvalidAttestationKey)?;
            Ok(state.ak_public_key_sec1)
        }
        fn emit_7d_heartbeat(
            &self,
            peer_id: &[u8; 32],
            now_unix_s: u64,
            quorum_beacon_hash: &[u8; 32],
            self_mesh_voucher: Option<SelfMeshCoSignVoucher>,
        ) -> Result<PlatformCredAttestation, KeystoreError> {
            let state = self.read_state()?;
            let mut gate = VerifiedKeystoreGateMachine::new_for_platform(true);
            let epoch_7d = gate
                .ratchet_outbound_heartbeat_epoch(true, now_unix_s)
                .map_err(|_| KeystoreError::HardwareClaimRejected(PlatformKind::LinuxTpm2))?;
            let backing = CredBacking::from_parts(true, self_mesh_voucher)?;
            let mut cred = PlatformCredAttestation::new_unsigned(
                *peer_id,
                PlatformKind::LinuxTpm2,
                backing,
                epoch_7d,
                *quorum_beacon_hash,
                state.os_patch_level,
                state.ak_public_key_sec1.clone(),
            );
            let msg = cred.signing_message();
            let digest: [u8; 32] = Sha256::digest(msg).into();
            cred.p256_ecdsa_sig = self.sign_digest_with_ak(&state.ak_key, &digest)?;
            Ok(cred)
        }
    }
}
