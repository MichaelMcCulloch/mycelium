// SPDX-License-Identifier: AGPL-3.0-or-later
//! `VaultEngine` — Four-Zone Split-Key Vault lifecycle orchestration.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use mycelium_keystore::{
    Argon2Profile, PlatformKeystoreProvider, UserPresenceToken, derive_net_daemon_key,
    derive_passphrase_key, derive_vault_master_key,
};
use mycelium_sys_enclave::LockedBuffer;
use rand::rngs::SysRng;
use rand_core::TryRng;
use zeroize::Zeroize;

use crate::error::VaultError;
use crate::verified_vault::{
    VerifiedFourZoneVaultMachine, VerifiedVaultMountMode,
};
use crate::zone0_enclave::{PublicInboxKey, Zone0Enclave, generate_weekly_inbox_keypair};
use crate::zone1_db::Zone1Db;
use crate::zone2_cas::{CasPutOutcome, Zone2Cas};
use crate::zone3_daemon::{ EcvrfAuditResponse, SealedInboxEnvelope, Zone3DaemonStore };

const ARGON2_SALT_FILENAME: &str = "argon2.salt";
const VAULT_EPOCH_FILENAME: &str = "vault_epoch.bin";

/// Report produced when unlocking Zones 0–2 via [`VaultEngine::unlock`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnlockReport {
    pub drained_messages: Vec<Vec<u8>>,
    pub public_inbox_key: PublicInboxKey,
    pub rotated_inbox_key: bool,
}

fn current_unix_seconds() -> u64 { SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs()) }

fn load_or_init_salt(daemon_dir: &Path) -> Result<[u8; 32], VaultError> {
    let salt_path = daemon_dir.join(ARGON2_SALT_FILENAME);
    if salt_path.exists() {
        let bytes = std::fs::read(&salt_path)?;
        if bytes.len() != 32 {
            return Err(VaultError::CorruptedMetadata("argon2.salt length != 32".into(),
            ));
        }
        let mut salt = [0u8; 32];
        salt.copy_from_slice(&bytes);
        return Ok(salt);
    }
    let mut salt = [0u8; 32];
    SysRng.try_fill_bytes(&mut salt).map_err(|_| VaultError::Crypto(mycelium_crypto::CryptoError::RngFailure))?;
    let mut file = OpenOptions::new().create(true).write(true).truncate(true).open(&salt_path)?;
    file.write_all(&salt)?;
    file.sync_data()?;
    Ok(salt)
}

fn load_or_init_epoch(daemon_dir: &Path) -> Result<u64, VaultError> {
    let epoch_path = daemon_dir.join(VAULT_EPOCH_FILENAME);
    if epoch_path.exists() {
        let bytes = std::fs::read(&epoch_path)?;
        if bytes.len() != 8 {
            return Err(VaultError::CorruptedMetadata("vault_epoch.bin length != 8".into(),
            ));
        }
        let arr: [u8; 8] = bytes
            .try_into().map_err(|_| VaultError::CorruptedMetadata("vault_epoch slice".into()))?;
        return Ok(u64::from_le_bytes(arr));
    }
    let epoch = 1u64;
    let mut file = OpenOptions::new().create(true).write(true).truncate(true).open(&epoch_path)?;
    file.write_all(&epoch.to_le_bytes())?;
    file.sync_data()?;
    Ok(epoch)
}

enum VaultMountState {
    BootDaemonOnly,
    LockedScreenOff,
    InteractiveUnlocked {
        zone1: Zone1Db,
        zone2: Zone2Cas,
    },
}

impl VaultMountState {
    const fn is_unlocked(&self) -> bool {
        matches!(self, Self::InteractiveUnlocked { .. })
    }
}

/// Cross-Layer Four-Zone Sovereign Vault Engine.
pub struct VaultEngine<K: PlatformKeystoreProvider> {
    vault_dir: PathBuf,
    keystore: K,
    machine: VerifiedFourZoneVaultMachine,
    argon2_salt: [u8; 32],
    mount_state: VaultMountState,
    zone0: Zone0Enclave,
    zone3: Zone3DaemonStore,
}

impl<K: PlatformKeystoreProvider> std::fmt::Debug for VaultEngine<K> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultEngine").field("vault_dir", &self.vault_dir)
            .field("vault_epoch", &self.machine.vault_epoch())
            .field("mount_mode", &self.machine.mode())
            .field("is_unlocked", &self.is_unlocked()).finish_non_exhaustive()
    }
}

impl<K: PlatformKeystoreProvider> VaultEngine<K> {
    /// Boot the vault in locked daemon-only mode:
    pub fn boot_daemon_only(vault_dir: impl AsRef<Path>, keystore: K) -> Result<Self, VaultError> {
        let vault_dir = vault_dir.as_ref().to_path_buf();
        let daemon_dir = vault_dir.join("daemon");
        std::fs::create_dir_all(&daemon_dir)?;
        let argon2_salt = load_or_init_salt(&daemon_dir)?;
        let vault_epoch = load_or_init_epoch(&daemon_dir)?;
        let machine = VerifiedFourZoneVaultMachine::boot_daemon_only(vault_epoch).ok_or_else(|| {
            VaultError::CorruptedMetadata("vault_epoch.bin cannot contain epoch 0".into())
        })?;
        let k_daemon_seal = keystore.unseal_daemon_secret()?;
        let k_net_daemon = derive_net_daemon_key(&k_daemon_seal);
        let zone3 = Zone3DaemonStore::open(&daemon_dir, k_net_daemon)?;
        let zone0 = Zone0Enclave::new_locked(zone3.public_inbox_key().cloned());
        Ok(Self {
            vault_dir,
            keystore,
            machine,
            argon2_salt,
            mount_state: VaultMountState::BootDaemonOnly,
            zone0,
            zone3,
        })
    }
    /// Return `true` when Zones 0–2 are mounted and unlocked.
    #[must_use]
    pub fn is_unlocked(&self) -> bool {
        self.machine.is_unlocked() && self.mount_state.is_unlocked() && self.zone0.is_unlocked()
    }
    /// Return the current verified Four-Zone mount mode (`BootDaemonOnly`, `LockedScreenOff`, `InteractiveUnlocked`).
    #[must_use]
    pub const fn mount_mode(&self) -> VerifiedVaultMountMode {
        self.machine.mode()
    }
    /// Return the tracked monotone transaction generation counter (`tx_gen`).
    #[must_use]
    pub const fn tracked_tx_gen(&self) -> u64 {
        self.machine.tx_gen()
    }
    /// Law II Quiescence probe: strictly `0` autonomous background I/O operations while idle.
    #[must_use]
    pub const fn poll_idle_background_io(&self) -> u64 {
        self.machine.poll_idle()
    }
    /// Return the vault root directory.
    #[must_use]
    pub fn vault_dir(&self) -> &Path { &self.vault_dir }
    /// Return the active vault epoch.
    #[must_use]
    pub const fn vault_epoch(&self) -> u64 { self.machine.vault_epoch() }
    /// Unlock Zones 0–2 using `presence` (`K_plat`) + `passphrase` (`K_pw` via `Argon2Profile`),
    pub fn unlock(&mut self, presence: &UserPresenceToken, passphrase: &[u8],
        profile: Argon2Profile) -> Result<UnlockReport, VaultError> {
        self.unlock_at(presence, passphrase, profile, current_unix_seconds())
    }
    /// Unlock Zones 0–2 at an explicit Unix timestamp `now_unix_s` (useful for deterministic
    /// testing); commits unlocked RAM secrets transactionally only after sealed inbox drain
    /// and Zone-1/Zone-3 metadata persistence succeed.
    pub fn unlock_at(&mut self, presence: &UserPresenceToken, passphrase: &[u8], profile: Argon2Profile,
        now_unix_s: u64) -> Result<UnlockReport, VaultError> {
        if self.is_unlocked() { return Err(VaultError::VaultAlreadyUnlocked); }
        let k_pw = derive_passphrase_key(passphrase, &self.argon2_salt, profile)?;
        let k_plat = self.keystore.unseal_platform_secret(presence)?;
        let mut k_vault_master = derive_vault_master_key(&k_plat, &k_pw);
        let zone1 = Zone1Db::open_or_create(
            self.vault_dir.join("vault.redb"),
            &k_vault_master,
            self.machine.vault_epoch(),
        )?;
        let zone2 = Zone2Cas::open(self.vault_dir.join("cas"), &k_vault_master)?;
        let mut staged_zone0 = Zone0Enclave::new_locked(self.zone0.public_inbox_key().cloned());
        let mut rotated_inbox_key = false;
        let mut pending_persisted = None;
        let target_public_inbox_key =
            if let Some(mut persisted) = zone1.get_persisted_inbox_keypair()? {
                let dk_buf = LockedBuffer::from_slice_zeroizing(&mut persisted.dk_inbox)?;
                let prev = match (&persisted.prev_public, &mut persisted.prev_dk_inbox) {
                    (Some(prev_pub), Some(prev_dk)) => {
                        let prev_buf = LockedBuffer::from_slice_zeroizing(prev_dk)?;
                        Some((prev_pub.clone(), prev_buf))
                    }
                    _ => None,
                };
                let base_pub = persisted.public.clone();
                staged_zone0.unlock(&mut k_vault_master, base_pub.clone(), dk_buf, prev)?;
                if let Some(new_pub) = staged_zone0.rotate_inbox_key_if_needed(now_unix_s)? {
                    pending_persisted = Some(staged_zone0.export_inbox_keypair_for_zone1()?);
                    rotated_inbox_key = true;
                    new_pub
                } else {
                    base_pub
                }
            } else {
                let (pub_key, dk_buf) = generate_weekly_inbox_keypair(now_unix_s)?;
                staged_zone0.unlock(&mut k_vault_master, pub_key.clone(), dk_buf, None)?;
                pending_persisted = Some(staged_zone0.export_inbox_keypair_for_zone1()?);
                rotated_inbox_key = true;
                pub_key
            };
        k_vault_master.zeroize();
        let drained_messages = self.zone3.drain_sealed_inbox(&staged_zone0)?;
        if let Some(ref updated) = pending_persisted {
            zone1.put_persisted_inbox_keypair(updated)?;
        }
        if rotated_inbox_key || self.zone3.public_inbox_key().is_none() {
            self.zone3
                .set_public_inbox_key(target_public_inbox_key.clone())?;
        }
        let witness = VerifiedFourZoneVaultMachine::mint_unlock_witness(
            staged_zone0.is_unlocked(),
            true,
        )
        .ok_or(VaultError::VaultLocked)?;
        let next_tx_hint = self.machine.tx_gen().saturating_add(1);
        if !self.machine.transition_unlock(witness, next_tx_hint) {
            return Err(VaultError::VaultAlreadyUnlocked);
        }
        self.zone0 = staged_zone0;
        self.mount_state = VaultMountState::InteractiveUnlocked { zone1, zone2 };
        Ok(UnlockReport {
            drained_messages,
            public_inbox_key: target_public_inbox_key,
            rotated_inbox_key,
        })
    }
    /// Lock the vault on OS screen-off / idle / sleep:
    pub fn lock_on_screen_off(&mut self) -> Result<(), VaultError> {
        let bg_io = self.machine.transition_lock_screen_off();
        debug_assert_eq!(bg_io, 0);
        self.mount_state = VaultMountState::LockedScreenOff;
        self.zone0.lock();
        Ok(())
    }
    /// Manually rotate the weekly `ek_inbox` / `dk_inbox` pair while unlocked, persisting the
    pub fn rotate_inbox_key_now(&mut self, now_unix_s: u64) -> Result<PublicInboxKey, VaultError> {
        let permit = self
            .machine
            .issue_zone012_permit()
            .ok_or(VaultError::VaultLocked)?;
        let tx_permit = self
            .machine
            .issue_zone012_permit()
            .ok_or(VaultError::VaultLocked)?;
        let _ = self
            .machine
            .advance_tx_gen(tx_permit)
            .ok_or_else(|| VaultError::InvalidArgument("tx_gen exhausted".into()))?;
        let VaultMountState::InteractiveUnlocked { zone1, .. } = &self.mount_state else {
            return Err(VaultError::VaultLocked);
        };
        zone1.verify_access_permit(permit)?;
        let new_pub = self.zone0.force_rotate_inbox_key(now_unix_s)?;
        let persisted = self.zone0.export_inbox_keypair_for_zone1()?;
        zone1.put_persisted_inbox_keypair(&persisted)?;
        self.zone3.set_public_inbox_key(new_pub.clone())?;
        Ok(new_pub)
    }
    /// Borrow Zone 0 enclave (available for status/public key checks even while locked;
    #[must_use]
    pub fn zone0(&self) -> &Zone0Enclave { &self.zone0 }
    /// Mutably borrow Zone 0 enclave.
    pub fn zone0_mut(&mut self) -> Result<&mut Zone0Enclave, VaultError> {
        let permit = self
            .machine
            .issue_zone012_permit()
            .ok_or(VaultError::VaultLocked)?;
        self.zone0.verify_external_permit(permit)?;
        let tx_permit = self
            .machine
            .issue_zone012_permit()
            .ok_or(VaultError::VaultLocked)?;
        let _ = self
            .machine
            .advance_tx_gen(tx_permit)
            .ok_or_else(|| VaultError::InvalidArgument("tx_gen exhausted".into()))?;
        Ok(&mut self.zone0)
    }
    /// Borrow Zone 1 encrypted `redb` store (fails with [`VaultError::VaultLocked`] when locked).
    pub fn zone1(&self) -> Result<&Zone1Db, VaultError> {
        let permit = self
            .machine
            .issue_zone012_permit()
            .ok_or(VaultError::VaultLocked)?;
        match &self.mount_state {
            VaultMountState::InteractiveUnlocked { zone1, .. } => {
                zone1.verify_access_permit(permit)?;
                Ok(zone1)
            }
            VaultMountState::BootDaemonOnly | VaultMountState::LockedScreenOff => {
                Err(VaultError::VaultLocked)
            }
        }
    }
    /// Borrow Zone 2 CAS store (fails with [`VaultError::VaultLocked`] when locked).
    pub fn zone2(&self) -> Result<&Zone2Cas, VaultError> {
        let permit = self
            .machine
            .issue_zone012_permit()
            .ok_or(VaultError::VaultLocked)?;
        match &self.mount_state {
            VaultMountState::InteractiveUnlocked { zone1, zone2 } => {
                zone1.verify_access_permit(permit)?;
                Ok(zone2)
            }
            VaultMountState::BootDaemonOnly | VaultMountState::LockedScreenOff => {
                Err(VaultError::VaultLocked)
            }
        }
    }
    /// Borrow Zone 3 always-on daemon store (available both locked and unlocked).
    #[must_use]
    pub fn zone3(&self) -> &Zone3DaemonStore {
        &self.zone3
    }
    /// Mutably borrow Zone 3 always-on daemon store (available both locked and unlocked).
    #[must_use]
    pub fn zone3_mut(&mut self) -> &mut Zone3DaemonStore {
        &mut self.zone3
    }
    /// Borrow the underlying [`PlatformKeystoreProvider`].
    #[must_use]
    pub fn keystore(&self) -> &K { &self.keystore }
    /// Expose Zone 3's `1,600 B` Suite `0x03` `ek_inbox` public key while locked or unlocked.
    #[must_use]
    pub fn public_inbox_kem_ek(&self) -> Option<&[u8]> { self.zone3.public_inbox_kem_ek() }
    /// Spool a sealed inbound message in Zone 3 while Zones 0–2 are locked.
    pub fn spool_inbound_while_locked(&mut self, envelope: &SealedInboxEnvelope) -> Result<u64, VaultError> {
        self.zone3.spool_inbound_while_locked(envelope)
    }
    /// Answer an RFC 9381 ECVRF Symbiosome storage audit via Zone 3 even while locked.
    pub fn answer_ecvrf_audit(
        &self,
        vrf_vk: &[u8; 32],
        epoch_h: u64,
        contract_id: &[u8; 32],
        vrf_proof_pi: &[u8; 80],
    ) -> Result<EcvrfAuditResponse, VaultError> {
        self.zone3.answer_ecvrf_audit(vrf_vk, epoch_h, contract_id, vrf_proof_pi)
    }
    /// Convenience helper: store a Zone-2 CAS object (inline in Zone 1 if `< 64 KiB`,
    pub fn put_cas_object(
        &self,
        k_obj: &[u8; 32],
        plaintext: &[u8],
    ) -> Result<CasPutOutcome, VaultError> {
        let permit = self
            .machine
            .issue_zone012_permit()
            .ok_or(VaultError::VaultLocked)?;
        let VaultMountState::InteractiveUnlocked { zone1, zone2 } = &self.mount_state else {
            return Err(VaultError::VaultLocked);
        };
        zone2.put_object_with_permit(permit, zone1, k_obj, plaintext)
    }
    /// Convenience helper: read and Bao-verify a plaintext range from a Zone-2 CAS object.
    pub fn read_cas_verified_range(
        &self,
        bao_root: &[u8; 32],
        k_obj: &[u8; 32],
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>, VaultError> {
        let permit = self
            .machine
            .issue_zone012_permit()
            .ok_or(VaultError::VaultLocked)?;
        let VaultMountState::InteractiveUnlocked { zone1, zone2 } = &self.mount_state else {
            return Err(VaultError::VaultLocked);
        };
        zone2.read_verified_range_with_permit(permit, zone1, bao_root, k_obj, offset, len)
    }
    /// Convenience helper: remove a Zone-2 CAS object from inline or external storage.
    pub fn delete_cas_object(&self, bao_root: &[u8; 32]) -> Result<bool, VaultError> {
        let permit = self
            .machine
            .issue_zone012_permit()
            .ok_or(VaultError::VaultLocked)?;
        let VaultMountState::InteractiveUnlocked { zone1, zone2 } = &self.mount_state else {
            return Err(VaultError::VaultLocked);
        };
        zone2.delete_object_with_permit(permit, zone1, bao_root)
    }
}
