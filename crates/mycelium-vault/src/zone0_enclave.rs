// SPDX-License-Identifier: AGPL-3.0-or-later
//! Zone 0 — Non-swappable RAM-only Keyring Enclave & weekly `ek_inbox` rotation.

use std::collections::{BTreeMap, VecDeque};

use mycelium_crypto::{
    CryptoSubstrate, PeerId, SharedSecret, Suite03MlKem1024MlDsa87, SuiteId, substrate_for_suite,
};
use mycelium_sys_enclave::{LockedBuffer, harden_process_dumpable};
use rand::rngs::SysRng;
use rand_core::TryRng;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::error::VaultError;
use crate::verified_vault::{
    VerifiedFourZoneVaultMachine, Zone012AccessPermit,
};
pub use crate::verified_vault::{MAX_ZONE0_EDGE_KEYS, MAX_ZONE0_SESSION_KEYS};

/// Suite identifier used for Zone-3 Sealed Ingress Hybrid KEM (`0x03`: ML-KEM-1024 + Elligator2-X25519).
pub const INBOX_KEM_SUITE: SuiteId = SuiteId::MlKem1024MlDsa87;

/// Expected byte length of the Suite `0x03` `ek_inbox` public key (`1,600 B`).
pub const INBOX_KEM_EK_LEN: usize = 1_600;

/// Weekly rotation interval in seconds (`7 * 24 * 60 * 60 = 604,800 s`).
pub const INBOX_ROTATION_PERIOD_SECS: u64 = 7 * 24 * 60 * 60;

/// Compute the weekly inbox key epoch from a Unix timestamp in seconds.
#[must_use]
pub const fn inbox_epoch_week(unix_secs: u64) -> u64 { unix_secs / INBOX_ROTATION_PERIOD_SECS }

/// Public half of the weekly Sealed Ingress Hybrid KEM keypair left in Zone 3 while locked.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicInboxKey {
    pub suite_id: u8,
    pub inbox_epoch_week: u64,
    #[serde(with = "serde_bytes")]
    pub ek_inbox: Vec<u8>,
}

impl PublicInboxKey {
    /// Validate suite ID and public key length.
    pub fn validate(&self) -> Result<(), VaultError> {
        let suite = SuiteId::from_byte(self.suite_id)?;
        if suite != INBOX_KEM_SUITE {
            return Err(VaultError::InvalidArgument(format!(
                "expected Suite 0x03 for inbox KEM, got 0x{:02x}",
                self.suite_id
            )));
        }
        if self.ek_inbox.len() != INBOX_KEM_EK_LEN {
            return Err(VaultError::InvalidArgument(format!(
                "expected {INBOX_KEM_EK_LEN}-byte ek_inbox, got {}",
                self.ek_inbox.len()
            )));
        }
        Ok(())
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct PersistedInboxKeypair {
    pub public: PublicInboxKey,
    #[serde(with = "serde_bytes")]
    pub dk_inbox: Vec<u8>,
    pub prev_public: Option<PublicInboxKey>,
    #[serde(default)]
    pub prev_dk_inbox: Option<Vec<u8>>,
}

impl Drop for PersistedInboxKeypair {
    fn drop(&mut self) {
        self.dk_inbox.zeroize();
        if let Some(prev) = &mut self.prev_dk_inbox { prev.zeroize(); }
    }
}

/// Generate a fresh weekly Suite `0x03` Sealed Ingress Hybrid KEM keypair `(PublicInboxKey, LockedBuffer)`.
pub fn generate_weekly_inbox_keypair(now_unix_s: u64) -> Result<(PublicInboxKey, LockedBuffer), VaultError> {
    let mut seed = Zeroizing::new([0u8; 64]);
    SysRng.try_fill_bytes(&mut *seed).map_err(|_| VaultError::Crypto(mycelium_crypto::CryptoError::RngFailure))?;
    generate_weekly_inbox_keypair_from_seed(now_unix_s, &seed)
}

/// Deterministically generate a Suite `0x03` inbox keypair from a 64-byte seed.
pub fn generate_weekly_inbox_keypair_from_seed(
    now_unix_s: u64,
    seed_64b: &[u8; 64],
) -> Result<(PublicInboxKey, LockedBuffer), VaultError> {
    let sub = Suite03MlKem1024MlDsa87;
    let (ek, mut dk) = sub.kem_keygen(seed_64b)?;
    if ek.len() != INBOX_KEM_EK_LEN {
        return Err(VaultError::CorruptedMetadata(format!(
            "Suite 0x03 kem_keygen returned {} B ek, expected {INBOX_KEM_EK_LEN}",
            ek.len()
        )));
    }
    let dk_buf = LockedBuffer::from_slice_zeroizing(&mut dk)?;
    let pub_key = PublicInboxKey { suite_id: INBOX_KEM_SUITE.as_byte(), inbox_epoch_week: inbox_epoch_week(now_unix_s),
        ek_inbox: ek, };
    Ok((pub_key, dk_buf))
}

struct PreviousInboxKey {
    public: PublicInboxKey,
    dk: LockedBuffer,
}

impl PreviousInboxKey {
    fn zeroize(&mut self) {
        self.dk.zeroize();
    }
}

struct UnlockedSecrets {
    k_vault_master: LockedBuffer,
    root_signing_key: Option<LockedBuffer>,
    device_signing_key: Option<LockedBuffer>,
    edge_keys: BTreeMap<PeerId, LockedBuffer>,
    edge_keys_order: VecDeque<PeerId>,
    session_keys: BTreeMap<[u8; 32], LockedBuffer>,
    session_keys_order: VecDeque<[u8; 32]>,
    dk_inbox: LockedBuffer,
    prev_inbox: Option<PreviousInboxKey>,
}

impl UnlockedSecrets {
    fn zeroize_and_clear(&mut self) {
        self.k_vault_master.zeroize();
        if let Some(sk) = &mut self.root_signing_key { sk.zeroize(); }
        self.root_signing_key = None;
        if let Some(sk) = &mut self.device_signing_key { sk.zeroize(); }
        self.device_signing_key = None;
        for buf in self.edge_keys.values_mut() {
            buf.zeroize();
        }
        self.edge_keys.clear();
        self.edge_keys_order.clear();
        for buf in self.session_keys.values_mut() {
            buf.zeroize();
        }
        self.session_keys.clear();
        self.session_keys_order.clear();
        self.dk_inbox.zeroize();
        if let Some(prev) = &mut self.prev_inbox { prev.zeroize(); }
        self.prev_inbox = None;
    }
}

/// Zone 0: non-swappable keyring enclave holding unlocked root/device signing keys,
/// bounded pairwise friendship edge keys (`<= 4,096`), and bounded session keys (`<= 512`).
pub struct Zone0Enclave {
    machine: VerifiedFourZoneVaultMachine,
    public_inbox: Option<PublicInboxKey>,
    unlocked: Option<UnlockedSecrets>,
}

impl std::fmt::Debug for Zone0Enclave {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Zone0Enclave").field("is_unlocked", &self.is_unlocked())
            .field("inbox_epoch_week", &self.public_inbox.as_ref().map(|p| p.inbox_epoch_week),
            ).finish()
    }
}

impl Drop for Zone0Enclave {
    fn drop(&mut self) {
        self.lock();
    }
}

impl Zone0Enclave {
    /// Construct a locked [`Zone0Enclave`], optionally retaining the public `ek_inbox`
    #[must_use]
    pub fn new_locked(public_inbox: Option<PublicInboxKey>) -> Self {
        Self {
            machine: VerifiedFourZoneVaultMachine::new_locked_enclave(),
            public_inbox,
            unlocked: None,
        }
    }
    /// Returns `true` if Zone 0 holds live unlocked secret buffers.
    #[must_use]
    pub fn is_unlocked(&self) -> bool {
        self.machine.is_unlocked() && self.unlocked.is_some()
    }
    /// Returns the number of cached pairwise friendship edge keys (`<= 4,096`) while unlocked.
    pub fn edge_key_count(&self) -> Result<usize, VaultError> {
        let permit = self.issue_permit()?;
        let _ = permit.consume();
        debug_assert_eq!(
            self.machine.zone0_edge_keys(),
            self.unlocked.as_ref().map_or(0, |s| s.edge_keys.len())
        );
        Ok(self.machine.zone0_edge_keys())
    }
    /// Returns the number of cached unwrapped session keys (`<= 512`) while unlocked.
    pub fn session_key_count(&self) -> Result<usize, VaultError> {
        let permit = self.issue_permit()?;
        let _ = permit.consume();
        debug_assert_eq!(
            self.machine.zone0_session_keys(),
            self.unlocked.as_ref().map_or(0, |s| s.session_keys.len())
        );
        Ok(self.machine.zone0_session_keys())
    }
    /// Returns the public [`PublicInboxKey`] (accessible both while locked and unlocked).
    #[must_use]
    pub fn public_inbox_key(&self) -> Option<&PublicInboxKey> { self.public_inbox.as_ref() }
    /// Returns the `1,600 B` Suite `0x03` `ek_inbox` bytes if initialized.
    #[must_use]
    pub fn public_inbox_ek(&self) -> Option<&[u8]> {
        self.public_inbox.as_ref().map(|p| p.ek_inbox.as_slice())
    }
    /// Unlock Zone 0 with `k_vault_master` (copied into a `LockedBuffer` and zeroized from
    pub fn unlock(
        &mut self,
        k_vault_master: &mut [u8; 32],
        public_inbox: PublicInboxKey,
        dk_inbox: LockedBuffer,
        prev_inbox: Option<(PublicInboxKey, LockedBuffer)>) -> Result<(), VaultError> {
        public_inbox.validate()?;
        if let Some((ref prev_pub, _)) = prev_inbox {
            prev_pub.validate()?;
        }
        let _ = harden_process_dumpable();
        let master_buf = LockedBuffer::from_slice_zeroizing(k_vault_master)?;
        let prev_inbox = prev_inbox.map(|(public, dk)| PreviousInboxKey { public, dk });
        if let Some(existing) = &mut self.unlocked { existing.zeroize_and_clear(); }
        let _ = self.machine.transition_lock_screen_off();
        let witness = VerifiedFourZoneVaultMachine::mint_unlock_witness(true, true)
            .ok_or(VaultError::VaultLocked)?;
        let unlocked_ok = self.machine.transition_unlock(witness, 1);
        debug_assert!(unlocked_ok);
        self.public_inbox = Some(public_inbox);
        self.unlocked = Some(UnlockedSecrets {
            k_vault_master: master_buf,
            root_signing_key: None,
            device_signing_key: None,
            edge_keys: BTreeMap::new(),
            edge_keys_order: VecDeque::new(),
            session_keys: BTreeMap::new(),
            session_keys_order: VecDeque::new(),
            dk_inbox,
            prev_inbox,
        });
        Ok(())
    }
    /// Explicitly zeroize and drop every [`LockedBuffer`] and `dk_inbox`, leaving ONLY
    pub fn lock(&mut self) {
        let _ = self.machine.transition_lock_screen_off();
        if let Some(mut secrets) = self.unlocked.take() {
            secrets.zeroize_and_clear();
            drop(secrets);
        }
    }
    fn issue_permit(&self) -> Result<Zone012AccessPermit, VaultError> {
        self.machine.issue_zone012_permit().ok_or(VaultError::VaultLocked)
    }
    pub(crate) fn verify_external_permit(&self, permit: Zone012AccessPermit) -> Result<(), VaultError> {
        let _ = permit.consume();
        let internal = self.issue_permit()?;
        let _ = internal.consume();
        Ok(())
    }
    fn secrets_ref(&self) -> Result<&UnlockedSecrets, VaultError> {
        let permit = self.issue_permit()?;
        let _ = permit.consume();
        self.unlocked.as_ref().ok_or(VaultError::VaultLocked)
    }
    fn secrets_mut(&mut self) -> Result<&mut UnlockedSecrets, VaultError> {
        let permit = self.issue_permit()?;
        let _ = permit.consume();
        self.unlocked.as_mut().ok_or(VaultError::VaultLocked)
    }
    /// Return the locked `k_vault_master` bytes while Zone 0 is unlocked.
    pub fn master_key(&self) -> Result<&[u8], VaultError> {
        Ok(self.secrets_ref()?.k_vault_master.as_slice())
    }
    /// Store the active sovereign root signing key inside a non-swappable [`LockedBuffer`],
    pub fn set_root_signing_key(&mut self, sk_bytes: &mut [u8]) -> Result<(), VaultError> {
        let buf = LockedBuffer::from_slice_zeroizing(sk_bytes)?;
        let sec = self.secrets_mut()?;
        if let Some(old) = &mut sec.root_signing_key { old.zeroize(); }
        sec.root_signing_key = Some(buf);
        Ok(())
    }
    /// Borrow the active root signing key slice while unlocked.
    pub fn root_signing_key(&self) -> Result<&[u8], VaultError> {
        self.secrets_ref()? .root_signing_key .as_ref().map(LockedBuffer::as_slice)
            .ok_or_else(|| VaultError::KeyNotFound("root signing key".into()))
    }
    /// Store the active device signing key inside a non-swappable [`LockedBuffer`],
    pub fn set_device_signing_key(&mut self, sk_bytes: &mut [u8]) -> Result<(), VaultError> {
        let buf = LockedBuffer::from_slice_zeroizing(sk_bytes)?;
        let sec = self.secrets_mut()?;
        if let Some(old) = &mut sec.device_signing_key { old.zeroize(); }
        sec.device_signing_key = Some(buf);
        Ok(())
    }
    /// Borrow the active device signing key slice while unlocked.
    pub fn device_signing_key(&self) -> Result<&[u8], VaultError> {
        self.secrets_ref()? .device_signing_key .as_ref().map(LockedBuffer::as_slice)
            .ok_or_else(|| VaultError::KeyNotFound("device signing key".into()))
    }
    /// Store a 32-byte pairwise friendship edge key `K_edge(PeerId)` in a [`LockedBuffer`],
    /// enforcing `MAX_ZONE0_EDGE_KEYS = 4,096` with deterministic zeroize-on-evict LRU/FIFO.
    pub fn put_edge_key(&mut self, peer: PeerId, k_edge: &mut [u8; 32]) -> Result<(), VaultError> {
        let buf = LockedBuffer::from_slice_zeroizing(k_edge)?;
        let permit = self.issue_permit()?;
        let already_present = self
            .unlocked
            .as_ref()
            .ok_or(VaultError::VaultLocked)?
            .edge_keys
            .contains_key(&peer);
        let evict_count = self.machine.admit_zone0_edge_key(permit, already_present);
        let sec = self.unlocked.as_mut().ok_or(VaultError::VaultLocked)?;
        if already_present {
            if let Some(old) = sec.edge_keys.get_mut(&peer) {
                old.zeroize();
            }
            sec.edge_keys_order.retain(|p| *p != peer);
        } else if evict_count > 0 {
            while sec.edge_keys.len() >= MAX_ZONE0_EDGE_KEYS {
                if let Some(victim_peer) = sec.edge_keys_order.pop_front() {
                    if let Some(mut victim_buf) = sec.edge_keys.remove(&victim_peer) {
                        victim_buf.zeroize();
                    }
                } else if let Some(first_peer) = sec.edge_keys.keys().next().copied() {
                    if let Some(mut victim_buf) = sec.edge_keys.remove(&first_peer) {
                        victim_buf.zeroize();
                    }
                } else {
                    break;
                }
            }
        }
        sec.edge_keys_order.push_back(peer);
        sec.edge_keys.insert(peer, buf);
        debug_assert!(sec.edge_keys.len() <= MAX_ZONE0_EDGE_KEYS);
        Ok(())
    }
    /// Borrow the 32-byte pairwise friendship edge key `K_edge` for `peer`.
    pub fn get_edge_key(&self, peer: &PeerId) -> Result<&[u8], VaultError> {
        self.secrets_ref()? .edge_keys .get(peer).map(LockedBuffer::as_slice)
            .ok_or_else(|| VaultError::KeyNotFound(format!("edge key for {}", hex::encode(peer.0))))
    }
    /// Store an unwrapped session key in a [`LockedBuffer`], zeroizing `key` and
    /// enforcing `MAX_ZONE0_SESSION_KEYS = 512` with deterministic zeroize-on-evict LRU/FIFO.
    pub fn put_session_key(
        &mut self,
        session_id: [u8; 32],
        key: &mut [u8],
    ) -> Result<(), VaultError> {
        let buf = LockedBuffer::from_slice_zeroizing(key)?;
        let permit = self.issue_permit()?;
        let already_present = self
            .unlocked
            .as_ref()
            .ok_or(VaultError::VaultLocked)?
            .session_keys
            .contains_key(&session_id);
        let evict_count = self.machine.admit_zone0_session_key(permit, already_present);
        let sec = self.unlocked.as_mut().ok_or(VaultError::VaultLocked)?;
        if already_present {
            if let Some(old) = sec.session_keys.get_mut(&session_id) {
                old.zeroize();
            }
            sec.session_keys_order.retain(|id| *id != session_id);
        } else if evict_count > 0 {
            while sec.session_keys.len() >= MAX_ZONE0_SESSION_KEYS {
                if let Some(victim_id) = sec.session_keys_order.pop_front() {
                    if let Some(mut victim_buf) = sec.session_keys.remove(&victim_id) {
                        victim_buf.zeroize();
                    }
                } else if let Some(first_id) = sec.session_keys.keys().next().copied() {
                    if let Some(mut victim_buf) = sec.session_keys.remove(&first_id) {
                        victim_buf.zeroize();
                    }
                } else {
                    break;
                }
            }
        }
        sec.session_keys_order.push_back(session_id);
        sec.session_keys.insert(session_id, buf);
        debug_assert!(sec.session_keys.len() <= MAX_ZONE0_SESSION_KEYS);
        Ok(())
    }
    /// Borrow an unwrapped session key slice while unlocked.
    pub fn get_session_key(&self, session_id: &[u8; 32]) -> Result<&[u8], VaultError> {
        self.secrets_ref()? .session_keys .get(session_id).map(LockedBuffer::as_slice)
            .ok_or_else(|| { VaultError::KeyNotFound(format!("session key {}", hex::encode(session_id))) }) }
    /// Rotate the weekly `ek_inbox` / `dk_inbox` pair if `inbox_epoch_week(now_unix_s)` has
    pub fn rotate_inbox_key_if_needed(&mut self,
        now_unix_s: u64) -> Result<Option<PublicInboxKey>, VaultError> {
        let target_week = inbox_epoch_week(now_unix_s);
        let current_week = self.public_inbox.as_ref().ok_or(VaultError::VaultLocked)?.inbox_epoch_week;
        if target_week <= current_week { return Ok(None); }
        let rotated = self.force_rotate_inbox_key(now_unix_s)?;
        Ok(Some(rotated))
    }
    /// Unconditionally rotate the Sealed Ingress Hybrid KEM keypair to a fresh Suite `0x03` pair.
    pub fn force_rotate_inbox_key(&mut self, now_unix_s: u64) -> Result<PublicInboxKey, VaultError> {
        if !self.is_unlocked() { return Err(VaultError::VaultLocked); }
        let (new_pub, new_dk) = generate_weekly_inbox_keypair(now_unix_s)?;
        let old_pub = self
            .public_inbox
            .replace(new_pub.clone())
            .ok_or(VaultError::VaultLocked)?;
        let sec = self.secrets_mut()?;
        let old_dk = std::mem::replace(&mut sec.dk_inbox, new_dk);
        if let Some(mut discarded_prev) = sec
            .prev_inbox
            .replace(PreviousInboxKey { public: old_pub, dk: old_dk })
        {
            discarded_prev.zeroize();
        }
        Ok(new_pub)
    }
    /// Decapsulate an inbound Sealed Inbox ciphertext `ct_wire` using Zone 0's `dk_inbox`
    pub fn decapsulate_inbox(&self, suite_id: u8, ct_wire: &[u8],
        prefer_previous: bool) -> Result<SharedSecret, VaultError> {
        let sec = self.secrets_ref()?;
        let sub = substrate_for_suite(suite_id)?;
        let cur_pub = self.public_inbox.as_ref().ok_or(VaultError::VaultLocked)?;
        if prefer_previous
            && let Some(prev) = &sec.prev_inbox
        {
            return Ok(sub.kem_decaps(prev.dk.as_slice(), &prev.public.ek_inbox, ct_wire)?);
        }
        Ok(sub.kem_decaps(sec.dk_inbox.as_slice(), &cur_pub.ek_inbox, ct_wire)?)
    }
    pub(crate) fn export_inbox_keypair_for_zone1(&self) -> Result<PersistedInboxKeypair, VaultError> {
        let sec = self.secrets_ref()?;
        let public = self.public_inbox.clone().ok_or(VaultError::VaultLocked)?;
        let (prev_public, prev_dk_inbox) = match &sec.prev_inbox {
            Some(prev) => (Some(prev.public.clone()), Some(prev.dk.as_slice().to_vec())),
            None => (None, None),
        };
        Ok(PersistedInboxKeypair {
            public,
            dk_inbox: sec.dk_inbox.as_slice().to_vec(),
            prev_public,
            prev_dk_inbox,
        })
    }
}

#[cfg(test)]
mod zone0_bounded_enclave_tests {
    use super::*;
    use crate::verified_vault::{VerifiedFourZoneVaultMachine, VerifiedVaultMountMode};

    #[test]
    fn zone0_edge_and_session_keys_enforce_4096_and_512_bounds_with_deterministic_eviction() {
        let (pub_inbox, dk_inbox) =
            generate_weekly_inbox_keypair_from_seed(1_760_000_000, &[0x21u8; 64]).unwrap();
        let mut master = [0x99u8; 32];
        let mut z0 = Zone0Enclave::new_locked(Some(pub_inbox.clone()));
        assert!(!z0.is_unlocked());
        assert!(matches!(z0.edge_key_count(), Err(VaultError::VaultLocked)));
        assert!(matches!(z0.session_key_count(), Err(VaultError::VaultLocked)));

        z0.unlock(&mut master, pub_inbox, dk_inbox, None).unwrap();
        assert_eq!(master, [0u8; 32]);
        assert_eq!(z0.edge_key_count().unwrap(), 0);
        assert_eq!(z0.session_key_count().unwrap(), 0);

        // Fill MAX_ZONE0_SESSION_KEYS (512), refresh key 0 (moving it to MRU tail), then insert 8 more.
        for i in 0..MAX_ZONE0_SESSION_KEYS {
            let mut sid = [0u8; 32];
            sid[..8].copy_from_slice(&(i as u64).to_be_bytes());
            let mut key = [((i & 0xFF) as u8).max(1); 32];
            z0.put_session_key(sid, &mut key).unwrap();
            assert_eq!(key, [0u8; 32]);
        }
        assert_eq!(z0.session_key_count().unwrap(), MAX_ZONE0_SESSION_KEYS);

        let sid0 = [0u8; 32];
        let mut refreshed_s0 = [0xEEu8; 32];
        z0.put_session_key(sid0, &mut refreshed_s0).unwrap();
        assert_eq!(z0.session_key_count().unwrap(), MAX_ZONE0_SESSION_KEYS);

        for extra in 0..8usize {
            let idx = MAX_ZONE0_SESSION_KEYS + extra;
            let mut sid = [0u8; 32];
            sid[..8].copy_from_slice(&(idx as u64).to_be_bytes());
            let mut key = [0xABu8; 32];
            z0.put_session_key(sid, &mut key).unwrap();
        }
        assert_eq!(z0.session_key_count().unwrap(), MAX_ZONE0_SESSION_KEYS);
        // Key 0 was refreshed so it survived; keys 1..=8 were evicted in FIFO/LRU order!
        assert_eq!(z0.get_session_key(&sid0).unwrap(), &[0xEEu8; 32]);
        for evicted_idx in 1..=8usize {
            let mut sid = [0u8; 32];
            sid[..8].copy_from_slice(&(evicted_idx as u64).to_be_bytes());
            assert!(matches!(z0.get_session_key(&sid), Err(VaultError::KeyNotFound(_))));
        }

        // Fill MAX_ZONE0_EDGE_KEYS (4,096) + 5 and verify strict cap & FIFO eviction.
        for i in 0..(MAX_ZONE0_EDGE_KEYS + 5) {
            let mut pid = [0u8; 32];
            pid[..8].copy_from_slice(&(i as u64).to_be_bytes());
            let mut k_edge = [0x5Au8; 32];
            z0.put_edge_key(PeerId(pid), &mut k_edge).unwrap();
            assert_eq!(k_edge, [0u8; 32]);
        }
        assert_eq!(z0.edge_key_count().unwrap(), MAX_ZONE0_EDGE_KEYS);
        for evicted_idx in 0..5usize {
            let mut pid = [0u8; 32];
            pid[..8].copy_from_slice(&(evicted_idx as u64).to_be_bytes());
            assert!(matches!(z0.get_edge_key(&PeerId(pid)), Err(VaultError::KeyNotFound(_))));
        }
        let mut retained_pid = [0u8; 32];
        retained_pid[..8].copy_from_slice(&(5u64).to_be_bytes());
        assert_eq!(z0.get_edge_key(&PeerId(retained_pid)).unwrap(), &[0x5Au8; 32]);

        z0.lock();
        assert!(!z0.is_unlocked());
    }

    #[test]
    fn verified_four_zone_machine_enforces_unlock_witness_and_linear_permit_laws() {
        assert!(VerifiedFourZoneVaultMachine::boot_daemon_only(0).is_none());
        let mut m = VerifiedFourZoneVaultMachine::boot_daemon_only(3).unwrap();
        assert_eq!(m.mode(), VerifiedVaultMountMode::BootDaemonOnly);
        assert_eq!(m.poll_idle(), 0);
        assert!(m.issue_zone012_permit().is_none());
        assert!(VerifiedFourZoneVaultMachine::mint_unlock_witness(false, true).is_none());
        assert!(VerifiedFourZoneVaultMachine::mint_unlock_witness(true, false).is_none());

        let witness = VerifiedFourZoneVaultMachine::mint_unlock_witness(true, true).unwrap();
        assert!(m.transition_unlock(witness, 10));
        assert_eq!(m.mode(), VerifiedVaultMountMode::InteractiveUnlocked);
        let p = m.issue_zone012_permit().expect("unlocked vault mints permit");
        assert_eq!(p.vault_epoch(), 3);
        assert_eq!(m.advance_tx_gen(p), Some(11));

        assert_eq!(m.transition_lock_screen_off(), 0);
        assert_eq!(m.mode(), VerifiedVaultMountMode::LockedScreenOff);
        assert!(m.issue_zone012_permit().is_none());
    }
}
