// SPDX-License-Identifier: AGPL-3.0-or-later
//! Unified Device-AS Node Orchestrator (`MyceliumDeviceAs`).

use std::collections::BTreeMap;
use std::io::Write;
use std::net::{Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rand::rngs::SysRng;
use rand_core::TryRng;
use serde::{Deserialize, Serialize};
use tokio::sync::Notify;
use zeroize::{Zeroize, Zeroizing};

use mycelium_bgp::{FibTable, FlapDamper, peer_id_to_ula_ipv6};
use mycelium_caps::{CapControlLog, ResourceId};
use mycelium_crypto::{
    CryptoSubstrate, EcvrfKeypair, IdentitySigchain, PeerId, Suite01Frodo1344SlhSha2,
    Suite03MlKem1024MlDsa87, SuiteId, UserRootId, derive_key,
};
use mycelium_data::{SymbiosomeLedger, VerifiedBlobStore};
use mycelium_dht::{
    NodeId, RoutingTable, SYBIL_WORK_LEADING_ZEROS, SybilWorkHeartbeat, epoch_from_unix_secs,
    mine_sybil_work_heartbeat,
};
use mycelium_keystore::{
    ARGON2_MIN_M_COST_KIB, ARGON2_MIN_P_COST, ARGON2_MIN_T_COST, Argon2Profile, AttestationTier,
    PlatformKeystoreProvider, PresenceMethod, UserPresenceToken,
};
use mycelium_netstack::SeptalPoreController;
use mycelium_sys_enclave::LockedBuffer;
use mycelium_trust::EigenTrustEngine;
use mycelium_ui::SovereignUiRuntime;
use mycelium_vault::{EcvrfAuditResponse, SealedInboxEnvelope, VaultEngine};
use mycelium_wasm::AppletHost;
use mycelium_wire::{DEFAULT_FRAME_POOL_CAPACITY, SomaticGate, StaticFramePool};

use crate::error::NodeError;
use crate::lifecycle::{
    AutonomicAction, CircadianPhase, HumanCeremonyTrigger, MAX_NODE_CAP_LOGS, PersonalZone,
    VerifiedDeviceAsMachine, Zone3AutonomicDuty, unix_now_secs,
};
use crate::verified_node::{
    DAEMON_TICK_INTERVAL_SECS, admit_daemon_tick_interval_secs, resolve_effective_udp_port,
};
pub use crate::verified_node::DEFAULT_NODE_UDP_PORT;

/// Default Argon2id profile for interactive CLI operations (respects minimum security floor).
pub const DEFAULT_CLI_ARGON2_PROFILE: Argon2Profile = Argon2Profile::BoundedCustom {
    m_cost_kib: ARGON2_MIN_M_COST_KIB,
    t_cost: ARGON2_MIN_T_COST,
    p_cost: ARGON2_MIN_P_COST,
};

const NODE_IDENTITY_FILE: &str = "node_identity.mycenc";
const NODE_IDENTITY_VERSION: u32 = 2;
const IDENTITY_SECRETS_KEY_CTX: &str = "mycelium-node-identity-secrets-cas";

/// Detect Linux TPM 2.0 (`/dev/tpmrm0` / `/dev/tpm0`) or fall back cleanly to
/// `SealedHostKeyringProvider`.
pub fn detect_platform_keystore(
    keystore_dir: &Path,
) -> Result<Box<dyn PlatformKeystoreProvider>, NodeError> {
    #[cfg(target_os = "linux")]
    {
        Ok(mycelium_keystore::LinuxTpm2Detector::detect_or_fallback(keystore_dir)?)
    }
    #[cfg(not(target_os = "linux"))]
    {
        Ok(Box::new(mycelium_keystore::SealedHostKeyringProvider::open_or_init(keystore_dir)?))
    }
}

/// Encrypted persistent identity metadata stored atomically in `<data_dir>/node_identity.mycenc`
/// (sealed via Zone 3's `K_net_daemon`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PersistedNodeIdentity {
    pub version: u32,
    pub created_unix_s: u64,
    pub user_root_id_hex: String,
    pub peer_id_hex: String,
    pub ula_ipv6: String,
    pub ecvrf_vk_hex: String,
    pub attestation_tier: String,
    pub hardware_backed: bool,
    pub root_suite01_vk: Vec<u8>,
    pub device_suite03_vk: Vec<u8>,
    pub device_kem_ek: Vec<u8>,
    pub sigchain_cbor: Vec<u8>,
    pub secrets_bao_root_hex: String,
    pub secrets_plaintext_len: usize,
    pub joined_rooms: Vec<JoinedRoomRecord>,
}

/// Record of a created or joined Cohort room persisted in node metadata.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct JoinedRoomRecord {
    pub resource_id_hex: String,
    pub name: String,
    pub creator_root_hex: String,
    pub shallow_snapshot: Vec<u8>,
    pub joined_unix_s: u64,
}

#[derive(Serialize, Deserialize)]
struct SealedTransportKemIdentity {
    kem_ek: Vec<u8>,
    kem_dk: Vec<u8>,
}

impl Drop for SealedTransportKemIdentity {
    fn drop(&mut self) {
        self.kem_dk.zeroize();
    }
}

#[derive(Serialize, Deserialize)]
struct SealedPrivateIdentitySecrets {
    root_suite01_sk: Vec<u8>,
    device_suite03_sk: Vec<u8>,
    ecvrf_seed: [u8; 32],
}

impl Drop for SealedPrivateIdentitySecrets {
    fn drop(&mut self) {
        self.root_suite01_sk.zeroize();
        self.device_suite03_sk.zeroize();
        self.ecvrf_seed.zeroize();
    }
}

/// Unlocked private identity keys held strictly in RAM (`LockedBuffer`/zeroized on lock).
pub struct UnlockedIdentitySecrets {
    root_suite01_sk: Zeroizing<Vec<u8>>,
    device_suite03_sk: Zeroizing<Vec<u8>>,
    ecvrf_keypair: EcvrfKeypair,
    _enclave_guard: LockedBuffer,
}

impl UnlockedIdentitySecrets {
    /// Borrow the unlocked Suite `0x01` SLH-DSA root signing key.
    #[must_use]
    pub fn root_suite01_sk(&self) -> &[u8] {
        &self.root_suite01_sk
    }

    /// Borrow the unlocked Suite `0x03` ML-DSA-87 device signing key.
    #[must_use]
    pub fn device_suite03_sk(&self) -> &[u8] {
        &self.device_suite03_sk
    }

    /// Borrow the unlocked RFC 9381 ECVRF keypair.
    #[must_use]
    pub fn ecvrf_keypair(&self) -> &EcvrfKeypair {
        &self.ecvrf_keypair
    }
}

/// Human-readable & JSON-serializable Device-AS status report.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NodeStatusReport {
    pub data_dir: String,
    pub user_root_id: String,
    pub peer_id: String,
    pub ula_ipv6: String,
    pub ecvrf_vk: String,
    pub attestation_tier: String,
    pub hardware_backed: bool,
    pub sigchain_links: usize,
    pub circadian_phase: CircadianPhase,
    pub vault_unlocked: bool,
    pub zone3_online: bool,
    pub spooled_inbox_count: usize,
    pub active_fib_routes: usize,
    pub dht_peers: usize,
    pub eigentrust_total_mass_q32: u64,
    pub joined_rooms: usize,
    pub human_ceremony_count: u64,
    pub manual_routing_trust_market_chores: u64,
}

/// Complete Unified Device-AS Node Daemon Orchestrator spanning Layers 0–7.
///
/// All 23 internal state fields are strictly private and governed by [`VerifiedDeviceAsMachine`]
/// so circadian phase, Four-Zone vault mount state, RAM secret zeroization, and bounded
/// `cap_logs` capacity (`<= 256`) can never drift out of invariant.
pub struct MyceliumDeviceAs {
    data_dir: PathBuf,
    identity: PersistedNodeIdentity,
    user_root_id: UserRootId,
    peer_id: PeerId,
    ula_ipv6: Ipv6Addr,
    ecvrf_vk: [u8; 32],
    sigchain: IdentitySigchain,
    machine: VerifiedDeviceAsMachine,
    vault: VaultEngine<Box<dyn PlatformKeystoreProvider>>,
    unlocked_secrets: Option<UnlockedIdentitySecrets>,
    somatic_gate: SomaticGate,
    frame_pool: StaticFramePool,
    routing_table: RoutingTable,
    latest_sybil_heartbeat: Option<SybilWorkHeartbeat>,
    eigentrust: EigenTrustEngine,
    fib: FibTable,
    flap_damper: FlapDamper,
    septum: SeptalPoreController,
    cap_logs: BTreeMap<ResourceId, CapControlLog>,
    blob_store: VerifiedBlobStore,
    symbiosome_ledger: SymbiosomeLedger,
    applet_host: Arc<AppletHost>,
    ui_runtime: Option<Arc<SovereignUiRuntime>>,
}

impl MyceliumDeviceAs {
    /// Initialize a brand-new persistent Device-AS node at `data_dir`, unlock it with
    /// `passphrase`, and transition into [`CircadianPhase::InteractiveUnlocked`] via a
    /// move-only [`crate::lifecycle::DaemonUnlockWitness`].
    pub async fn init(
        data_dir: impl AsRef<Path>,
        passphrase: &[u8],
        profile: Argon2Profile,
    ) -> Result<Self, NodeError> {
        let data_dir = data_dir.as_ref().to_path_buf();
        std::fs::create_dir_all(&data_dir)?;
        let keystore_dir = data_dir.join("keystore");
        let vault_dir = data_dir.join("vault");
        std::fs::create_dir_all(&keystore_dir)?;
        std::fs::create_dir_all(&vault_dir)?;
        let now_s = unix_now_secs();
        let keystore = detect_platform_keystore(&keystore_dir)?;
        let hardware_backed = keystore.hardware_backed();
        let platform_kind = keystore.platform_kind();
        let mut vault = VaultEngine::boot_daemon_only(&vault_dir, keystore)?;
        let mut machine = VerifiedDeviceAsMachine::boot_daemon_only(0);

        let root_seed = Zeroizing::new(random_bytes::<64>()?);
        let (root_vk, root_sk) = Suite01Frodo1344SlhSha2.sig_keygen(&root_seed)?;
        let dev_sig_seed = Zeroizing::new(random_bytes::<64>()?);
        let (device_vk, device_sk) = Suite03MlKem1024MlDsa87.sig_keygen(&dev_sig_seed)?;
        let dev_kem_seed = Zeroizing::new(random_bytes::<64>()?);
        let (kem_ek, kem_dk) = Suite03MlKem1024MlDsa87.kem_keygen(&dev_kem_seed)?;
        let ecvrf_seed = Zeroizing::new(random_bytes::<32>()?);
        let ecvrf_kp = EcvrfKeypair::from_device_master_seed(&ecvrf_seed);
        let ecvrf_vk = *ecvrf_kp.public_key();

        let mut sigchain = IdentitySigchain::new_with_genesis(root_vk.clone(), &root_sk, now_s)?;
        let peer_id = sigchain.enroll_device(
            &root_sk,
            device_vk.clone(),
            &device_sk,
            SuiteId::MlKem1024MlDsa87,
            "device-as-primary",
            now_s,
        )?;
        let eval = sigchain.evaluate(now_s)?;
        let user_root_id = eval.root_id;
        let ula_ipv6 = peer_id_to_ula_ipv6(&peer_id);

        let kem_cbor = Zeroizing::new(cbor_to_vec(&SealedTransportKemIdentity {
            kem_ek: kem_ek.clone(),
            kem_dk: kem_dk.to_vec(),
        })?);
        vault.zone3().save_transport_identity(&kem_cbor)?;

        if !machine.begin_unlock_ceremony() {
            return Err(NodeError::InvalidLifecycleTransition(
                "VaultUnlock ceremony admission rejected".into(),
            ));
        }
        let presence = UserPresenceToken::verified(PresenceMethod::Passphrase);
        if let Err(err) = vault.unlock_at(&presence, passphrase, profile, now_s) {
            let _ = machine.abort_unlock_ceremony();
            return Err(err.into());
        }

        let post_unlock: Result<(PersistedNodeIdentity, UnlockedIdentitySecrets), NodeError> =
            (|| {
                let k_vault_master = vault_master_key_32(&vault)?;
                let k_secrets = derive_secrets_cas_key(&k_vault_master);
                let secrets_cbor = Zeroizing::new(cbor_to_vec(&SealedPrivateIdentitySecrets {
                    root_suite01_sk: root_sk.to_vec(),
                    device_suite03_sk: device_sk.to_vec(),
                    ecvrf_seed: *ecvrf_seed,
                })?);
                let secrets_plaintext_len = secrets_cbor.len();
                let cas_outcome = vault.put_cas_object(&k_secrets, &secrets_cbor)?;
                let cred = vault.keystore().emit_7d_heartbeat(
                    &peer_id.0,
                    now_s,
                    &[0x11u8; 32],
                    None,
                )?;
                let attestation_tier = if cred.is_hardware_backed() {
                    AttestationTier::HardwareBacked
                } else {
                    AttestationTier::SoftwareOnlyUnlinked
                };
                let attestation_label = format!("{attestation_tier:?} ({platform_kind:?})");
                let identity = PersistedNodeIdentity {
                    version: NODE_IDENTITY_VERSION,
                    created_unix_s: now_s,
                    user_root_id_hex: hex::encode(user_root_id.0),
                    peer_id_hex: hex::encode(peer_id.0),
                    ula_ipv6: ula_ipv6.to_string(),
                    ecvrf_vk_hex: hex::encode(ecvrf_vk),
                    attestation_tier: attestation_label,
                    hardware_backed,
                    root_suite01_vk: root_vk,
                    device_suite03_vk: device_vk,
                    device_kem_ek: kem_ek.clone(),
                    sigchain_cbor: sigchain.to_cbor()?,
                    secrets_bao_root_hex: hex::encode(cas_outcome.bao_root),
                    secrets_plaintext_len,
                    joined_rooms: Vec::new(),
                };
                save_identity_file(&data_dir, &vault, &identity)?;
                let mut enclave_guard = LockedBuffer::new(64)?;
                enclave_guard.as_mut_slice()[..32].copy_from_slice(ecvrf_seed.as_slice());
                let secrets = UnlockedIdentitySecrets {
                    root_suite01_sk: Zeroizing::new(root_sk.to_vec()),
                    device_suite03_sk: Zeroizing::new(device_sk.to_vec()),
                    ecvrf_keypair: ecvrf_kp,
                    _enclave_guard: enclave_guard,
                };
                let witness = VerifiedDeviceAsMachine::mint_unlock_witness(
                    vault.is_unlocked(),
                    true,
                )
                .ok_or_else(|| {
                    NodeError::InvalidLifecycleTransition("DaemonUnlockWitness rejected".into())
                })?;
                if !machine.transition_unlock(witness) {
                    return Err(NodeError::InvalidLifecycleTransition(
                        "VaultUnlock transition failed from BootDaemonOnly".into(),
                    ));
                }
                Ok((identity, secrets))
            })();

        let (identity, unlocked) = match post_unlock {
            Ok(parts) => parts,
            Err(err) => {
                let _ = vault.lock_on_screen_off();
                let _ = machine.abort_unlock_ceremony();
                return Err(err);
            }
        };

        Self::assemble_layers(
            data_dir,
            identity,
            user_root_id,
            peer_id,
            ula_ipv6,
            ecvrf_vk,
            sigchain,
            machine,
            vault,
            Some(unlocked),
            kem_ek,
            kem_dk,
            now_s,
            None,
        )
        .await
    }

    /// Boot an existing Device-AS node in locked daemon-only mode (`BootDaemonOnly`).
    pub async fn boot_locked(data_dir: impl AsRef<Path>) -> Result<Self, NodeError> {
        let data_dir = data_dir.as_ref().to_path_buf();
        if !data_dir.join(NODE_IDENTITY_FILE).exists() {
            return Err(NodeError::NotInitialized(data_dir.display().to_string()));
        }
        let keystore = detect_platform_keystore(&data_dir.join("keystore"))?;
        let vault = VaultEngine::boot_daemon_only(data_dir.join("vault"), keystore)?;
        let identity = load_identity_file(&data_dir, &vault)?;
        let kem_blob = Zeroizing::new(
            vault
                .zone3()
                .load_transport_identity()?
                .ok_or_else(|| NodeError::NotInitialized(data_dir.display().to_string()))?,
        );
        let mut kem: SealedTransportKemIdentity = cbor_from_slice(&kem_blob)?;
        let kem_ek = std::mem::take(&mut kem.kem_ek);
        let kem_dk = Zeroizing::new(std::mem::take(&mut kem.kem_dk));

        let sigchain = IdentitySigchain::from_cbor(&identity.sigchain_cbor)?;
        let eval = sigchain.evaluate(identity.created_unix_s)?;
        let user_root_id = eval.root_id;
        let peer_id = PeerId(decode_hex_32_arr(&identity.peer_id_hex)?);
        let ula_ipv6 = peer_id_to_ula_ipv6(&peer_id);
        let ecvrf_vk = decode_hex_32_arr(&identity.ecvrf_vk_hex)?;
        let spooled = vault.zone3().spooled_inbox_count()? as u64;
        let machine = VerifiedDeviceAsMachine::boot_daemon_only(spooled);
        if !machine.check_runtime_coupling(vault.is_unlocked(), false, 0) {
            return Err(NodeError::InvalidLifecycleTransition(
                "boot_locked violated circadian coupling invariant".into(),
            ));
        }
        let now_s = unix_now_secs();
        Self::assemble_layers(
            data_dir,
            identity,
            user_root_id,
            peer_id,
            ula_ipv6,
            ecvrf_vk,
            sigchain,
            machine,
            vault,
            None,
            kem_ek,
            kem_dk,
            now_s,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn assemble_layers(
        data_dir: PathBuf,
        identity: PersistedNodeIdentity,
        user_root_id: UserRootId,
        peer_id: PeerId,
        ula_ipv6: Ipv6Addr,
        ecvrf_vk: [u8; 32],
        sigchain: IdentitySigchain,
        machine: VerifiedDeviceAsMachine,
        mut vault: VaultEngine<Box<dyn PlatformKeystoreProvider>>,
        unlocked_secrets: Option<UnlockedIdentitySecrets>,
        kem_ek: Vec<u8>,
        kem_dk: Zeroizing<Vec<u8>>,
        now_s: u64,
        ui_runtime: Option<Arc<SovereignUiRuntime>>,
    ) -> Result<Self, NodeError> {
        let init_layers = (|| -> Result<_, NodeError> {
            let somatic_gate =
                SomaticGate::new(SuiteId::MlKem1024MlDsa87, kem_ek, kem_dk, None, now_s)?;
            let frame_pool = StaticFramePool::new(DEFAULT_FRAME_POOL_CAPACITY);
            let routing_table = RoutingTable::new(NodeId(peer_id.0));
            let mut eigentrust = EigenTrustEngine::new(peer_id);
            eigentrust.recompute()?;
            let fib = FibTable::new(peer_id);
            let flap_damper = FlapDamper::new();
            let septum = SeptalPoreController::new(peer_id);
            let blob_store = VerifiedBlobStore::new();
            let symbiosome_ledger = SymbiosomeLedger::new(peer_id);
            let applet_host = Arc::new(AppletHost::new()?);
            Ok((
                somatic_gate,
                frame_pool,
                routing_table,
                eigentrust,
                fib,
                flap_damper,
                septum,
                blob_store,
                symbiosome_ledger,
                applet_host,
            ))
        })();

        let (
            somatic_gate,
            frame_pool,
            routing_table,
            eigentrust,
            fib,
            flap_damper,
            septum,
            blob_store,
            symbiosome_ledger,
            applet_host,
        ) = match init_layers {
            Ok(parts) => parts,
            Err(err) => {
                let _ = vault.lock_on_screen_off();
                return Err(err);
            }
        };

        let node = Self {
            data_dir,
            identity,
            user_root_id,
            peer_id,
            ula_ipv6,
            ecvrf_vk,
            sigchain,
            machine,
            vault,
            unlocked_secrets,
            somatic_gate,
            frame_pool,
            routing_table,
            latest_sybil_heartbeat: None,
            eigentrust,
            fib,
            flap_damper,
            septum,
            cap_logs: BTreeMap::new(),
            blob_store,
            symbiosome_ledger,
            applet_host,
            ui_runtime,
        };
        debug_assert!(node.check_invariant());
        Ok(node)
    }

    // -------------------------------------------------------------------------
    // Clean Read-Only Getters (0/23 public fields)
    // -------------------------------------------------------------------------

    /// Path to the persistent Device-AS node directory.
    #[must_use]
    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    /// Persistent public identity metadata decrypted from `node_identity.mycenc`.
    #[must_use]
    pub fn identity(&self) -> &PersistedNodeIdentity {
        &self.identity
    }

    /// Local sovereign root identity (`UserRootId`).
    #[must_use]
    pub fn user_root_id(&self) -> UserRootId {
        self.user_root_id
    }

    /// Local device `PeerId`.
    #[must_use]
    pub fn peer_id(&self) -> PeerId {
        self.peer_id
    }

    /// Local deterministic `fd4d:7963::/48` ULA IPv6 overlay address.
    #[must_use]
    pub fn ula_ipv6(&self) -> Ipv6Addr {
        self.ula_ipv6
    }

    /// Local 32-byte RFC 9381 ECVRF verification key.
    #[must_use]
    pub fn ecvrf_vk(&self) -> &[u8; 32] {
        &self.ecvrf_vk
    }

    /// Borrow the verified `IdentitySigchain`.
    #[must_use]
    pub fn sigchain(&self) -> &IdentitySigchain {
        &self.sigchain
    }

    /// Current circadian lifecycle phase (`BootDaemonOnly`, `ScreenOffLocked`, `InteractiveUnlocked`).
    #[must_use]
    pub fn circadian_phase(&self) -> CircadianPhase {
        self.machine.phase()
    }

    /// Return `true` iff the node is in [`CircadianPhase::InteractiveUnlocked`] with vault & secrets mounted.
    #[must_use]
    pub fn is_unlocked(&self) -> bool {
        self.machine.is_unlocked()
    }

    /// Return `true` iff volatile Zone-0 enclave keys and signing secrets are zeroized.
    #[must_use]
    pub fn is_zone0_zeroized(&self) -> bool {
        self.machine.is_zone0_zeroized()
    }

    /// Return `true` iff Zone-1 `redb` database is mounted.
    #[must_use]
    pub fn is_zone1_mounted(&self) -> bool {
        self.machine.is_zone1_mounted()
    }

    /// Return `true` iff Zone-2 CAS store is mounted.
    #[must_use]
    pub fn is_zone2_mounted(&self) -> bool {
        self.machine.is_zone2_mounted()
    }

    /// Return `true` iff Zone-3 autonomic daemon store is online.
    #[must_use]
    pub fn is_zone3_online(&self) -> bool {
        self.machine.is_zone3_online()
    }

    /// Return `true` iff all five Zone-3 autonomic duties are online.
    #[must_use]
    pub fn all_zone3_duties_online(&self) -> bool {
        self.machine.all_zone3_duties_online()
    }

    /// Return `true` iff `duty` is currently operational.
    #[must_use]
    pub fn is_duty_operational(&self, duty: Zone3AutonomicDuty) -> bool {
        self.machine.is_duty_operational(duty)
    }

    /// Return `true` iff `zone` (`Zone0Enclave`, `Zone1Db`, `Zone2Cas`) is currently accessible.
    #[must_use]
    pub fn is_personal_zone_accessible(&self, zone: PersonalZone) -> bool {
        self.machine.is_personal_zone_accessible(zone)
    }

    /// Tracked Zone-3 spooled sealed-inbox count (`0` whenever `is_unlocked()`).
    #[must_use]
    pub fn tracked_spool_count(&self) -> u64 {
        self.machine.zone3_spool_count()
    }

    /// Cumulative count of human-initiated security ceremonies executed.
    #[must_use]
    pub fn human_ceremony_count(&self) -> u64 {
        self.machine.human_ceremony_count()
    }

    /// Return `true` iff an interactive unlock ceremony is currently pending.
    #[must_use]
    pub fn ceremony_pending(&self) -> bool {
        self.machine.ceremony_pending()
    }

    /// Manual routing, trust, and market settlement chores (`0` by Law II).
    #[must_use]
    pub fn manual_chores(&self) -> u64 {
        self.machine.manual_chores()
    }

    /// Law II quiescent daemon tick evaluation (`0` when `zone3_spool_count == 0 && !ceremony_pending`).
    #[must_use]
    pub fn autonomous_work_units(&self) -> u64 {
        self.machine.poll_daemon_tick_work()
    }

    /// Return the last recorded CLI invocation bounds `(argc, max_arg_len)`.
    #[must_use]
    pub fn last_cli_bounds(&self) -> (usize, usize) {
        (self.machine.cli_argc(), self.machine.cli_max_arg_len())
    }

    /// Verify Law I runtime coupling across `VerifiedDeviceAsMachine`, `vault`, `unlocked_secrets`, and `cap_logs`.
    #[must_use]
    pub fn check_invariant(&self) -> bool {
        self.machine.check_runtime_coupling(
            self.vault.is_unlocked(),
            self.unlocked_secrets.is_some(),
            self.cap_logs.len(),
        )
    }

    /// Borrow unlocked RAM signing secrets (present iff `is_unlocked()`).
    #[must_use]
    pub fn unlocked_secrets(&self) -> Option<&UnlockedIdentitySecrets> {
        self.unlocked_secrets.as_ref()
    }

    /// Expose Zone 3's `1,600 B` Suite `0x03` `ek_inbox` public key (available locked or unlocked).
    #[must_use]
    pub fn public_inbox_kem_ek(&self) -> Option<&[u8]> {
        self.vault.public_inbox_kem_ek()
    }

    /// Return the live disk count of spooled sealed-inbox envelopes in Zone 3.
    pub fn spooled_inbox_count(&self) -> Result<usize, NodeError> {
        Ok(self.vault.zone3().spooled_inbox_count()?)
    }

    /// Store an encrypted Symbiosome custody shard in Zone 3 (available locked or unlocked).
    pub fn store_symbiosome_shard(
        &self,
        shard_id: [u8; 32],
        ciphertext: &[u8],
        expected_bao_root: Option<[u8; 32]>,
    ) -> Result<[u8; 32], NodeError> {
        Ok(self
            .vault
            .zone3()
            .symbiosome()
            .store_shard(shard_id, ciphertext, expected_bao_root)?)
    }

    /// Answer an RFC 9381 ECVRF Symbiosome storage audit via Zone 3 (available locked or unlocked).
    pub fn answer_ecvrf_audit(
        &self,
        vrf_vk: &[u8; 32],
        epoch_h: u64,
        contract_id: &[u8; 32],
        vrf_proof_pi: &[u8; 80],
    ) -> Result<EcvrfAuditResponse, NodeError> {
        Ok(self
            .vault
            .answer_ecvrf_audit(vrf_vk, epoch_h, contract_id, vrf_proof_pi)?)
    }

    /// Read and verify a Bao-authenticated encrypted CAS byte range (requires `is_unlocked()`).
    pub fn read_cas_verified_range(
        &self,
        bao_root: &[u8; 32],
        k_obj: &[u8; 32],
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>, NodeError> {
        if !self.machine.is_unlocked() {
            return Err(NodeError::InvalidLifecycleTransition(
                "CAS read requires InteractiveUnlocked".into(),
            ));
        }
        Ok(self
            .vault
            .read_cas_verified_range(bao_root, k_obj, offset, len)?)
    }

    /// Borrow the Layer-1 `SomaticGate`.
    #[must_use]
    pub fn somatic_gate(&self) -> &SomaticGate {
        &self.somatic_gate
    }

    /// Borrow the Layer-1 `StaticFramePool`.
    #[must_use]
    pub fn frame_pool(&self) -> &StaticFramePool {
        &self.frame_pool
    }

    /// Borrow the Layer-2 S/Kademlia `RoutingTable`.
    #[must_use]
    pub fn routing_table(&self) -> &RoutingTable {
        &self.routing_table
    }

    /// Borrow the most recently mined S/Kademlia Sybil heartbeat, if any.
    #[must_use]
    pub fn latest_sybil_heartbeat(&self) -> Option<&SybilWorkHeartbeat> {
        self.latest_sybil_heartbeat.as_ref()
    }

    /// Borrow the Layer-3 `EigenTrustEngine`.
    #[must_use]
    pub fn eigentrust(&self) -> &EigenTrustEngine {
        &self.eigentrust
    }

    /// Borrow the Layer-3 BGP `FibTable`.
    #[must_use]
    pub fn fib(&self) -> &FibTable {
        &self.fib
    }

    /// Borrow the Layer-3 BGP `FlapDamper`.
    #[must_use]
    pub fn flap_damper(&self) -> &FlapDamper {
        &self.flap_damper
    }

    /// Borrow the Layer-4 Woronin `SeptalPoreController`.
    #[must_use]
    pub fn septum(&self) -> &SeptalPoreController {
        &self.septum
    }

    /// Borrow the bounded map of capability control logs (`len <= MAX_NODE_CAP_LOGS`).
    #[must_use]
    pub fn cap_logs(&self) -> &BTreeMap<ResourceId, CapControlLog> {
        &self.cap_logs
    }

    /// Look up a specific resource's `CapControlLog`.
    #[must_use]
    pub fn cap_log(&self, resource_id: &ResourceId) -> Option<&CapControlLog> {
        self.cap_logs.get(resource_id)
    }

    /// Number of active resource `CapControlLog` entries (`<= 256`).
    #[must_use]
    pub fn cap_logs_len(&self) -> usize {
        self.machine.cap_logs_len()
    }

    /// Borrow the Layer-5 `VerifiedBlobStore`.
    #[must_use]
    pub fn blob_store(&self) -> &VerifiedBlobStore {
        &self.blob_store
    }

    /// Borrow the Layer-5 `SymbiosomeLedger`.
    #[must_use]
    pub fn symbiosome_ledger(&self) -> &SymbiosomeLedger {
        &self.symbiosome_ledger
    }

    /// Borrow the Layer-6 Wasm `AppletHost`.
    #[must_use]
    pub fn applet_host(&self) -> &Arc<AppletHost> {
        &self.applet_host
    }

    /// Borrow the Layer-7 `SovereignUiRuntime`, if started.
    #[must_use]
    pub fn ui_runtime(&self) -> Option<&Arc<SovereignUiRuntime>> {
        self.ui_runtime.as_ref()
    }

    // -------------------------------------------------------------------------
    // Invariant-Preserving Mealy Transitions
    // -------------------------------------------------------------------------

    /// Insert or update a resource `CapControlLog`, failing closed at [`MAX_NODE_CAP_LOGS`] (`256`).
    pub fn insert_cap_log(
        &mut self,
        resource_id: ResourceId,
        log: CapControlLog,
    ) -> Result<(), NodeError> {
        let already_present = self.cap_logs.contains_key(&resource_id);
        if !self.machine.admit_cap_log_insert(already_present) {
            return Err(NodeError::CapLogCapacityExceeded(MAX_NODE_CAP_LOGS));
        }
        self.cap_logs.insert(resource_id, log);
        debug_assert!(self.check_invariant());
        Ok(())
    }

    /// Remove a resource `CapControlLog` and decrement the tracked capacity counter.
    pub fn remove_cap_log(&mut self, resource_id: &ResourceId) -> Option<CapControlLog> {
        let removed = self.cap_logs.remove(resource_id);
        let _ = self.machine.record_cap_log_remove(removed.is_some());
        debug_assert!(self.check_invariant());
        removed
    }

    /// Validate and record CLI invocation argument bounds (`argc <= 32`, `max_arg_len <= 64 KiB`).
    pub fn record_cli_invocation(
        &mut self,
        argc: usize,
        max_arg_len: usize,
    ) -> Result<(), NodeError> {
        if !self.machine.record_cli_invocation(argc, max_arg_len) {
            return Err(NodeError::Cli(format!(
                "CLI invocation exceeds bounds (argc={argc}, max_arg_len={max_arg_len})"
            )));
        }
        debug_assert!(self.check_invariant());
        Ok(())
    }

    /// Record a post-unlock human ceremony (`SocialPairOrRevoke` or `QuarantinedDefectorDialogClick`).
    /// `VaultUnlock` is rejected here and strictly requires [`Self::unlock`].
    pub fn record_human_ceremony(&mut self, trigger: HumanCeremonyTrigger) -> Result<(), NodeError> {
        if !self.machine.record_human_ceremony(trigger) {
            return Err(NodeError::InvalidLifecycleTransition(format!(
                "human ceremony {trigger:?} rejected in phase {:?}",
                self.machine.phase()
            )));
        }
        debug_assert!(self.check_invariant());
        Ok(())
    }

    /// Spool a sealed inbound envelope into Zone 3 while locked (`BootDaemonOnly` or
    /// `ScreenOffLocked`), synchronizing `VerifiedDeviceAsMachine`'s spool count with disk.
    /// Fails closed if called while `InteractiveUnlocked`.
    pub fn spool_inbound_while_locked(
        &mut self,
        envelope: &SealedInboxEnvelope,
    ) -> Result<u64, NodeError> {
        if self.machine.is_unlocked() {
            return Err(NodeError::InvalidLifecycleTransition(
                "cannot spool to locked Zone-3 inbox while InteractiveUnlocked".into(),
            ));
        }
        let seq = self.vault.spool_inbound_while_locked(envelope)?;
        let actual_spooled = self.vault.zone3().spooled_inbox_count()? as u64;
        let _ = self.machine.sync_locked_spool_count(actual_spooled);
        debug_assert!(self.check_invariant());
        Ok(seq)
    }

    /// Law III (`VaultUnlock` via `DaemonUnlockWitness`): transactionally unlock Zones 0–2,
    /// drain Zone 3's `SealedInbox`, stage CAS private keys in `LockedBuffer`, mint a move-only
    /// `DaemonUnlockWitness`, and transition `VerifiedDeviceAsMachine` to `InteractiveUnlocked`.
    ///
    /// If any post-unlock validation or CAS read fails, `self.vault` is immediately re-locked,
    /// `self.unlocked_secrets` is cleared, and `ceremony_pending` is aborted so RAM secrets,
    /// `vault`, and `machine` never split-brain.
    pub fn unlock(
        &mut self,
        passphrase: &[u8],
        profile: Argon2Profile,
    ) -> Result<Vec<Vec<u8>>, NodeError> {
        if self.identity.version != NODE_IDENTITY_VERSION {
            return Err(NodeError::InvalidLifecycleTransition(format!(
                "unsupported node identity version {}",
                self.identity.version
            )));
        }
        let bao_root = decode_hex_32_arr(&self.identity.secrets_bao_root_hex)?;
        if !self.machine.begin_unlock_ceremony() {
            return Err(NodeError::InvalidLifecycleTransition(
                "VaultUnlock admission rejected".into(),
            ));
        }

        let now_s = unix_now_secs();
        let presence = UserPresenceToken::verified(PresenceMethod::Passphrase);
        let report = match self.vault.unlock_at(&presence, passphrase, profile, now_s) {
            Ok(rep) => rep,
            Err(err) => {
                self.unlocked_secrets = None;
                let _ = self.vault.lock_on_screen_off();
                let _ = self.machine.abort_unlock_ceremony();
                debug_assert!(self.check_invariant());
                return Err(err.into());
            }
        };

        let staged_secrets: Result<UnlockedIdentitySecrets, NodeError> = (|| {
            let k_vault_master = vault_master_key_32(&self.vault)?;
            let k_secrets = derive_secrets_cas_key(&k_vault_master);
            let secrets_bytes = Zeroizing::new(self.vault.read_cas_verified_range(
                &bao_root,
                &k_secrets,
                0,
                self.identity.secrets_plaintext_len,
            )?);
            let mut secrets: SealedPrivateIdentitySecrets = cbor_from_slice(&secrets_bytes)?;
            let ecvrf_kp = EcvrfKeypair::from_device_master_seed(&secrets.ecvrf_seed);
            let mut enclave_guard = LockedBuffer::new(64)?;
            enclave_guard.as_mut_slice()[..32].copy_from_slice(&secrets.ecvrf_seed);
            let root_sk = Zeroizing::new(std::mem::take(&mut secrets.root_suite01_sk));
            let dev_sk = Zeroizing::new(std::mem::take(&mut secrets.device_suite03_sk));
            Ok(UnlockedIdentitySecrets {
                root_suite01_sk: root_sk,
                device_suite03_sk: dev_sk,
                ecvrf_keypair: ecvrf_kp,
                _enclave_guard: enclave_guard,
            })
        })();

        match staged_secrets {
            Ok(secrets) => {
                let transitioned = VerifiedDeviceAsMachine::mint_unlock_witness(
                    self.vault.is_unlocked(),
                    true,
                )
                .is_some_and(|w| self.machine.transition_unlock(w));
                if transitioned {
                    self.unlocked_secrets = Some(secrets);
                    debug_assert!(self.check_invariant());
                    Ok(report.drained_messages)
                } else {
                    self.unlocked_secrets = None;
                    let _ = self.vault.lock_on_screen_off();
                    let _ = self.machine.abort_unlock_ceremony();
                    debug_assert!(self.check_invariant());
                    Err(NodeError::InvalidLifecycleTransition(
                        "VaultUnlock transition failed".into(),
                    ))
                }
            }
            Err(err) => {
                self.unlocked_secrets = None;
                let _ = self.vault.lock_on_screen_off();
                let _ = self.machine.abort_unlock_ceremony();
                debug_assert!(self.check_invariant());
                Err(err)
            }
        }
    }

    /// Law III (`ScreenOffLock`): atomically zeroize `unlocked_secrets`, lock `vault` (`Zones 0–2`),
    /// and transition `VerifiedDeviceAsMachine` back to `ScreenOffLocked`.
    pub fn lock_on_screen_off(&mut self) -> Result<(), NodeError> {
        if !self.machine.is_unlocked() {
            return Err(NodeError::InvalidLifecycleTransition(
                "ScreenOffLock requires InteractiveUnlocked".into(),
            ));
        }
        self.unlocked_secrets = None;
        let lock_res = self.vault.lock_on_screen_off();
        let secrets_zeroized = self.unlocked_secrets.is_none();
        let vault_locked = !self.vault.is_unlocked();
        let transitioned = self
            .machine
            .transition_lock_screen_off(secrets_zeroized, vault_locked);
        lock_res?;
        if !transitioned {
            return Err(NodeError::InvalidLifecycleTransition(
                "ScreenOffLock failed post-lock coupling verification".into(),
            ));
        }
        let actual_spooled = self.vault.zone3().spooled_inbox_count().unwrap_or(0) as u64;
        let _ = self.machine.sync_locked_spool_count(actual_spooled);
        debug_assert!(self.check_invariant());
        Ok(())
    }

    /// Run a Zone-3 autonomic duty tick (requires zero human ceremony; valid locked or unlocked).
    pub fn run_zone3_autonomic_tick(
        &mut self,
        duty: Zone3AutonomicDuty,
        now_unix_s: u64,
    ) -> Result<(), NodeError> {
        if !self.machine.is_duty_operational(duty) {
            return Err(NodeError::InvalidLifecycleTransition(
                "Zone3 duty admission rejected".into(),
            ));
        }
        match duty {
            Zone3AutonomicDuty::SybilControlHeartbeat => {
                let epoch_h = epoch_from_unix_secs(now_unix_s);
                let mut challenges = vec![*blake3::hash(&self.peer_id.0).as_bytes()];
                for p in self.routing_table.all_peers() {
                    challenges.push(p.node_id.0);
                }
                let hb = mine_sybil_work_heartbeat(
                    NodeId(self.peer_id.0),
                    epoch_h,
                    &challenges,
                    8.min(SYBIL_WORK_LEADING_ZEROS),
                )?;
                self.latest_sybil_heartbeat = Some(hb);
            }
            Zone3AutonomicDuty::SealedInboxSpooler => {
                if !self.machine.is_unlocked() {
                    let actual_spooled = self.vault.zone3().spooled_inbox_count()? as u64;
                    let _ = self.machine.sync_locked_spool_count(actual_spooled);
                }
            }
            Zone3AutonomicDuty::SomaticHandshakeGate
            | Zone3AutonomicDuty::SymbiosomeEcvrfAuditResponder
            | Zone3AutonomicDuty::SelfMeshRelay => {}
        }
        if !self
            .machine
            .step_autonomic(AutonomicAction::RunZone3Duty(duty))
        {
            return Err(NodeError::InvalidLifecycleTransition(
                "Zone3 duty transition rejected".into(),
            ));
        }
        debug_assert!(self.check_invariant());
        Ok(())
    }

    /// Cohort invites are not supported; use group invites.
    pub fn mint_cohort_invite(
        &mut self,
        _room_name: &str,
        _max_redemptions: u32,
        udp_endpoint: SocketAddr,
    ) -> Result<String, NodeError> {
        let _port = resolve_effective_udp_port(udp_endpoint.port(), DEFAULT_NODE_UDP_PORT);
        Err(NodeError::InvalidLifecycleTransition(
            "cohort invites are not supported; use group invites".into(),
        ))
    }

    /// Cohort invites are not supported; use group invites.
    pub fn join_cohort_invite(&mut self, _uri: &str) -> Result<JoinedRoomRecord, NodeError> {
        Err(NodeError::InvalidLifecycleTransition(
            "cohort invites are not supported; use group invites".into(),
        ))
    }

    /// Return structured node status summary.
    #[must_use]
    pub fn status(&self) -> NodeStatusReport {
        let spooled = self.vault.zone3().spooled_inbox_count().unwrap_or(0);
        NodeStatusReport {
            data_dir: self.data_dir.display().to_string(),
            user_root_id: self.identity.user_root_id_hex.clone(),
            peer_id: self.identity.peer_id_hex.clone(),
            ula_ipv6: self.ula_ipv6.to_string(),
            ecvrf_vk: self.identity.ecvrf_vk_hex.clone(),
            attestation_tier: self.identity.attestation_tier.clone(),
            hardware_backed: self.identity.hardware_backed,
            sigchain_links: self.sigchain.links().len(),
            circadian_phase: self.machine.phase(),
            vault_unlocked: self.machine.is_unlocked(),
            zone3_online: self.machine.all_zone3_duties_online(),
            spooled_inbox_count: spooled,
            active_fib_routes: self
                .fib
                .best_route(&self.peer_id, unix_now_secs())
                .into_iter()
                .count(),
            dht_peers: self.routing_table.total_peers(),
            eigentrust_total_mass_q32: self.eigentrust.total_mass_q32(),
            joined_rooms: self.identity.joined_rooms.len(),
            human_ceremony_count: self.machine.human_ceremony_count(),
            manual_routing_trust_market_chores: self.machine.manual_chores(),
        }
    }

    /// Run the unified `SovereignUiRuntime` + `LiveMeshEngine` UDP daemon loop until `shutdown` is notified.
    pub async fn run_daemon(
        &mut self,
        udp_bind: &str,
        shutdown: Arc<Notify>,
    ) -> Result<SocketAddr, NodeError> {
        let runtime = if let Some(rt) = &self.ui_runtime {
            rt.live_mesh().rebind_socket(udp_bind).await?;
            Arc::clone(rt)
        } else {
            let ui_vault_dir = self.data_dir.join("ui_vault");
            std::fs::create_dir_all(&ui_vault_dir)?;
            let short_id = &self.identity.peer_id_hex[..12.min(self.identity.peer_id_hex.len())];
            let handle = format!("@node-{short_id}.myc");
            let rt = Arc::new(
                SovereignUiRuntime::new_in_dir_with_options(ui_vault_dir, udp_bind, &handle)
                    .await?,
            );
            self.ui_runtime = Some(Arc::clone(&rt));
            rt
        };
        let bound_addr = runtime.udp_listen_addr();
        let min_floor_secs = admit_daemon_tick_interval_secs(DAEMON_TICK_INTERVAL_SECS);
        let _ = self.run_zone3_autonomic_tick(
            Zone3AutonomicDuty::SybilControlHeartbeat,
            unix_now_secs(),
        );
        loop {
            let now_s = unix_now_secs();
            let sleep_secs = (3_600 - (now_s % 3_600)).max(min_floor_secs);
            tokio::select! {
                _ = shutdown.notified() => {
                    break;
                }
                _ = tokio::time::sleep(std::time::Duration::from_secs(sleep_secs)) => {
                    let _ = self.run_zone3_autonomic_tick(
                        Zone3AutonomicDuty::SybilControlHeartbeat,
                        unix_now_secs(),
                    );
                }
            }
        }
        Ok(bound_addr)
    }
}

fn vault_master_key_32(
    vault: &VaultEngine<Box<dyn PlatformKeystoreProvider>>,
) -> Result<Zeroizing<[u8; 32]>, NodeError> {
    let raw = vault.zone0().master_key()?;
    if raw.len() != 32 {
        return Err(NodeError::InvalidLifecycleTransition(
            "vault master key length != 32".into(),
        ));
    }
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(raw);
    Ok(key)
}

fn derive_secrets_cas_key(k_vault_master: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(derive_key(IDENTITY_SECRETS_KEY_CTX, k_vault_master))
}

fn save_identity_file(
    data_dir: &Path,
    vault: &VaultEngine<Box<dyn PlatformKeystoreProvider>>,
    identity: &PersistedNodeIdentity,
) -> Result<(), NodeError> {
    let plaintext = Zeroizing::new(cbor_to_vec(identity)?);
    let sealed = vault.zone3().seal_node_identity_bytes(&plaintext)?;
    let path = data_dir.join(NODE_IDENTITY_FILE);
    let tmp_path = data_dir.join(format!("{NODE_IDENTITY_FILE}.tmp"));
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&tmp_path)?;
    file.write_all(&sealed)?;
    file.sync_data()?;
    drop(file);
    std::fs::rename(&tmp_path, &path)?;
    Ok(())
}

fn load_identity_file(
    data_dir: &Path,
    vault: &VaultEngine<Box<dyn PlatformKeystoreProvider>>,
) -> Result<PersistedNodeIdentity, NodeError> {
    let path = data_dir.join(NODE_IDENTITY_FILE);
    if path.exists() {
        let sealed = std::fs::read(&path)?;
        let plaintext = Zeroizing::new(vault.zone3().open_node_identity_bytes(&sealed)?);
        let identity: PersistedNodeIdentity = cbor_from_slice(&plaintext)?;
        return Ok(identity);
    }
    Err(NodeError::NotInitialized(data_dir.display().to_string()))
}

fn random_bytes<const N: usize>() -> Result<[u8; N], NodeError> {
    let mut out = [0u8; N];
    SysRng
        .try_fill_bytes(&mut out)
        .map_err(|_| mycelium_crypto::CryptoError::RngFailure)?;
    Ok(out)
}

fn cbor_to_vec<T: Serialize>(val: &T) -> Result<Vec<u8>, NodeError> {
    let mut buf = Vec::new();
    ciborium::into_writer(val, &mut buf).map_err(|e| NodeError::Cbor(e.to_string()))?;
    Ok(buf)
}

fn cbor_from_slice<T: for<'de> Deserialize<'de>>(bytes: &[u8]) -> Result<T, NodeError> {
    ciborium::from_reader(bytes).map_err(|e| NodeError::Cbor(e.to_string()))
}

fn decode_hex_32_arr(s: &str) -> Result<[u8; 32], NodeError> {
    let bytes = hex::decode(s).map_err(|e| NodeError::Cbor(format!("invalid hex: {e}")))?;
    bytes
        .try_into()
        .map_err(|_| NodeError::Cbor("expected 32-byte hex digest".into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bench::unique_temp_dir;
    use mycelium_vault::seal_envelope_to_inbox;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn whitebox_unlock_rollback_cap_logs_bound_and_locked_spool_invariants() {
        let dir = unique_temp_dir("node-wb4-invariants");
        let mut node = MyceliumDeviceAs::init(&dir, b"wb4-pw", DEFAULT_CLI_ARGON2_PROFILE)
            .await
            .expect("init node");
        assert!(node.check_invariant());
        assert_eq!(node.circadian_phase(), CircadianPhase::InteractiveUnlocked);
        assert!(node.is_unlocked());
        assert_eq!(node.autonomous_work_units(), 0);
        assert_eq!(node.manual_chores(), 0);

        // Unlocked node MUST reject locked-inbox spooling (prevents disk vs Mealy spool drift).
        let ek_inbox = node.public_inbox_kem_ek().expect("ek_inbox").to_vec();
        let env = seal_envelope_to_inbox(&ek_inbox, b"should-reject-while-unlocked").unwrap();
        assert!(node.spool_inbound_while_locked(&env).is_err());
        assert_eq!(node.spooled_inbox_count().unwrap(), 0);
        assert_eq!(node.tracked_spool_count(), 0);

        // Non-witness VaultUnlock ceremony trigger MUST be rejected; valid ceremonies succeed.
        assert!(
            node.record_human_ceremony(HumanCeremonyTrigger::VaultUnlock)
                .is_err()
        );
        node.record_human_ceremony(HumanCeremonyTrigger::SocialPairOrRevoke)
            .expect("SocialPairOrRevoke while unlocked");
        assert_eq!(node.human_ceremony_count(), 2);

        // Bounded cap_logs hard-cap at MAX_NODE_CAP_LOGS (256) with idempotent update & removal.
        let creator = node.user_root_id().0;
        for idx in 0..MAX_NODE_CAP_LOGS {
            let mut rid = [0u8; 32];
            rid[..2].copy_from_slice(&(idx as u16).to_le_bytes());
            node.insert_cap_log(rid, CapControlLog::new(rid, creator))
                .expect("insert within 256 cap");
        }
        assert_eq!(node.cap_logs_len(), MAX_NODE_CAP_LOGS);
        assert!(node.check_invariant());

        // Updating an existing resource_id at capacity 256 succeeds without exceeding bound.
        let existing_rid = [0u8; 32];
        node.insert_cap_log(existing_rid, CapControlLog::new(existing_rid, creator))
            .expect("idempotent overwrite at capacity");
        assert_eq!(node.cap_logs_len(), MAX_NODE_CAP_LOGS);

        // Inserting a 257th distinct resource_id fails closed with CapLogCapacityExceeded(256).
        let mut overflow_rid = [0xFFu8; 32];
        overflow_rid[0] = 0xEE;
        assert!(matches!(
            node.insert_cap_log(overflow_rid, CapControlLog::new(overflow_rid, creator)),
            Err(NodeError::CapLogCapacityExceeded(MAX_NODE_CAP_LOGS))
        ));
        assert_eq!(node.cap_logs_len(), MAX_NODE_CAP_LOGS);
        assert!(node.check_invariant());

        // Removing one frees exactly 1 slot so insertion succeeds again.
        assert!(node.remove_cap_log(&existing_rid).is_some());
        assert_eq!(node.cap_logs_len(), MAX_NODE_CAP_LOGS - 1);
        node.insert_cap_log(overflow_rid, CapControlLog::new(overflow_rid, creator))
            .expect("insert after freeing slot");
        assert_eq!(node.cap_logs_len(), MAX_NODE_CAP_LOGS);

        // CLI bounds recording admits <= (32, 64 KiB) and rejects overflows.
        node.record_cli_invocation(4, 512).expect("valid CLI bounds");
        assert_eq!(node.last_cli_bounds(), (4, 512));
        assert!(node.record_cli_invocation(33, 16).is_err());
        assert!(node.record_cli_invocation(2, 65_537).is_err());
        assert_eq!(node.last_cli_bounds(), (4, 512));

        // ScreenOffLock atomically zeroes unlocked_secrets, locks vault, and enters ScreenOffLocked.
        node.lock_on_screen_off().expect("lock_on_screen_off");
        assert_eq!(node.circadian_phase(), CircadianPhase::ScreenOffLocked);
        assert!(!node.is_unlocked());
        assert!(!node.vault.is_unlocked());
        assert!(!node.vault.zone0().is_unlocked());
        assert!(node.unlocked_secrets.is_none());
        assert!(node.vault.zone1().is_err());
        assert!(node.vault.zone2().is_err());
        assert!(node.check_invariant());

        // White-box fault injection: corrupt `secrets_bao_root_hex` in RAM after vault unlock
        // succeeds, proving transactional rollback re-locks `vault`, clears `ceremony_pending`,
        // and preserves `ScreenOffLocked` coupling!
        let orig_bao_hex = node.identity.secrets_bao_root_hex.clone();
        node.identity.secrets_bao_root_hex = "ff".repeat(32);
        assert!(node.unlock(b"wb4-pw", DEFAULT_CLI_ARGON2_PROFILE).is_err());
        assert!(!node.vault.is_unlocked());
        assert!(!node.vault.zone0().is_unlocked());
        assert!(node.unlocked_secrets.is_none());
        assert!(!node.ceremony_pending());
        assert_eq!(node.circadian_phase(), CircadianPhase::ScreenOffLocked);
        assert!(node.check_invariant());
        node.identity.secrets_bao_root_hex = orig_bao_hex;

        // Idle SealedInboxSpooler tick while locked with 0 messages preserves quiescence (0 work units).
        node.run_zone3_autonomic_tick(Zone3AutonomicDuty::SealedInboxSpooler, 1_700_100_000)
            .expect("idle spooler tick");
        assert_eq!(node.tracked_spool_count(), 0);
        assert_eq!(node.autonomous_work_units(), 0);

        // Spooling 1 envelope while locked updates tracked_spool_count -> 1 and drains on unlock.
        node.spool_inbound_while_locked(&env).expect("spool while locked");
        assert_eq!(node.tracked_spool_count(), 1);
        assert_eq!(node.autonomous_work_units(), 1);
        let drained = node
            .unlock(b"wb4-pw", DEFAULT_CLI_ARGON2_PROFILE)
            .expect("unlock after rollback");
        assert_eq!(drained, vec![b"should-reject-while-unlocked".to_vec()]);
        assert_eq!(node.circadian_phase(), CircadianPhase::InteractiveUnlocked);
        assert_eq!(node.tracked_spool_count(), 0);
        assert_eq!(node.autonomous_work_units(), 0);
        assert!(node.check_invariant());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
