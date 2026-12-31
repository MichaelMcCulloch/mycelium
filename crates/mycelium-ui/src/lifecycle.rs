// SPDX-License-Identifier: AGPL-3.0-or-later
//! Explicit Runtime Lifecycle Typestate (`NodeLifecycle::Unconfigured` vs. `NodeLifecycle::Active`).
//!
//! Eliminates permanent `OnceLock` runtime handles, `"@signing_in"` / `"@me.myc"` placeholder
//! identities, and post-failure vault rollback deletions:
//! - Boot enters [`NodeLifecycle::Unconfigured`] whenever `local_identity.mycenc` is absent,
//!   writing **zero** identity, WAL, recovery-key, or social vault files to disk.
//! - `mesh_update_endpoints` in `Unconfigured` persists **only** AEAD-encrypted `bridges.mycenc`.
//! - `account_recover` executes RAM-only [`EphemeralRecoveryProber`]; on invalid key or timeout
//!   zero vault/identity/recovery files are touched on disk.
//! - `account_create` and verified `account_recover` atomically persist and transition
//!   `Unconfigured -> Active(Arc<SovereignUiRuntime>)`.
//!
//! Strictly acyclic: imports `crate::runtime`, `crate::fabric`, `crate::transport`,
//! `crate::cap_isolation`, and `crate::error`. Nothing in `domain`, `fabric`, `transport`,
//! `runtime`, or `ipc` imports `lifecycle`.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use mycelium_caps::HardwarePostureTier;
use mycelium_crypto::derive_key;
use mycelium_vault::SealedDaemonBlob;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::{Mutex as AsyncMutex, Notify, RwLock as AsyncRwLock};
use zeroize::Zeroizing;

use crate::apk_updater::write_bytes_atomic_sync;
use crate::cap_isolation::{
    VerifiedTauriManifests, WindowLabel, enforce_window_command_capability,
    verify_embedded_tauri_security_config,
};
use crate::domain::posts::{avatar_color_hex_for_seed, initials_for_name, short_tag_for_root};
use crate::error::{UiError, friendly_recovery_error};
use crate::fabric::mesh::{
    MeshSpacetimeBackend, commit_opened_portable_backup_to_dir_with_bind,
    opened_portable_backup_has_explicit_relays,
};
use crate::fabric::port::SpacetimeBackend;
use crate::fabric::recovery::{
    EphemeralRecoveryProber, RecoveryProbeConfig, open_portable_account_backup_in_ram,
};
use crate::fabric::types::{
    AttestationPosture, BackupPassphrase, DeviceLabel, DurationMs, EndpointSpec, FabricHandle,
    OpaqueRecordPayload, RecoveryCode, RelayClearPolicy, VaultDirPath,
};
use crate::transport::{LivePairTicket, normalize_bridge_spec};
use crate::runtime::SovereignUiRuntime;

const LOCAL_IDENTITY_FILENAME: &str = "local_identity.mycenc";
const BRIDGES_FILENAME: &str = "bridges.mycenc";
const UNCONFIGURED_BRIDGES_AAD: &[u8] = b"mycelium-unconfigured-bridges-aad";

static RUNTIME_ID_SEQ: AtomicU64 = AtomicU64::new(1);
static STAGING_SEQ: AtomicU64 = AtomicU64::new(1);

fn next_runtime_id() -> u64 {
    RUNTIME_ID_SEQ.fetch_add(1, Ordering::Relaxed)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InFlightTransitionKind {
    Create,
    Recover,
    BackupImport,
}

struct InFlightTransitionGuard<'a> {
    slot: &'a StdMutex<Option<InFlightTransitionKind>>,
}

impl<'a> InFlightTransitionGuard<'a> {
    fn try_acquire(
        slot: &'a StdMutex<Option<InFlightTransitionKind>>,
        kind: InFlightTransitionKind,
    ) -> Result<Self, UiError> {
        let mut g = slot.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(existing) = *g {
            return Err(UiError::InvalidIpcRequest(format!(
                "account lifecycle transition ({existing:?}) already in progress"
            )));
        }
        *g = Some(kind);
        Ok(Self { slot })
    }
}

impl Drop for InFlightTransitionGuard<'_> {
    fn drop(&mut self) {
        let mut g = self.slot.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        *g = None;
    }
}

impl SovereignUiRuntime {
    /// Flushes pending persistence, stops any active AirShare receiver, closes WAL/vault
    /// descriptors, and releases any fixed UDP port bound by the runtime's backend.
    pub async fn shutdown(&self) {
        let _ = self
            .dispatch_ipc(WindowLabel::MainShell, "airshare_receive_stop", json!({}))
            .await;
        self.flush_pending_persistence().await;
        self.backend().shutdown().await;
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct PersistedUnconfiguredBridges {
    relay_addrs: Vec<String>,
    explicitly_cleared: bool,
}

fn unconfigured_bridges_seal_key() -> Zeroizing<[u8; 32]> {
    Zeroizing::new(derive_key(
        "mycelium-zone3-unconfigured-bridges-seal",
        UNCONFIGURED_BRIDGES_AAD,
    ))
}

fn default_bootstrap_relay_list() -> Vec<String> {
    crate::transport::endpoints::effective_default_home_relay_spec()
        .into_iter()
        .collect()
}

fn load_unconfigured_bridges(data_dir: &Path) -> Option<PersistedUnconfiguredBridges> {
    let bytes = std::fs::read(data_dir.join(BRIDGES_FILENAME)).ok()?;
    let blob = SealedDaemonBlob::from_cbor(&bytes).ok()?;
    let seal_key = unconfigured_bridges_seal_key();
    let pt = blob.open(&seal_key, UNCONFIGURED_BRIDGES_AAD).ok()?;
    ciborium::from_reader(pt.as_slice()).ok()
}

fn save_unconfigured_bridges(
    data_dir: &Path,
    relays: &[String],
    explicitly_cleared: bool,
) -> Result<(), UiError> {
    std::fs::create_dir_all(data_dir)?;
    let payload = PersistedUnconfiguredBridges {
        relay_addrs: relays.to_vec(),
        explicitly_cleared,
    };
    let mut cbor = Zeroizing::new(Vec::new());
    ciborium::into_writer(&payload, &mut *cbor)
        .map_err(|e| UiError::InvalidIpcRequest(format!("encode bridges.mycenc: {e}")))?;
    let seal_key = unconfigured_bridges_seal_key();
    let sealed = SealedDaemonBlob::seal(&seal_key, UNCONFIGURED_BRIDGES_AAD, &cbor)?
        .to_cbor()?;
    write_bytes_atomic_sync(&data_dir.join(BRIDGES_FILENAME), &sealed)
}

fn validate_and_normalize_relay_specs(raw: &[String]) -> Result<Vec<String>, UiError> {
    let mut out = Vec::with_capacity(raw.len());
    for entry in raw {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        let spec = EndpointSpec::try_from_str(trimmed)?;
        let norm = normalize_bridge_spec(spec.as_str()).ok_or_else(|| {
            UiError::InvalidIpcRequest(format!("invalid relay endpoint `{trimmed}`"))
        })?;
        if !out.contains(&norm) {
            out.push(norm);
        }
    }
    Ok(out)
}

fn parse_relay_array_from_payload(payload: &Value) -> Result<Option<Vec<String>>, UiError> {
    let arr_opt = payload
        .get("relayAddrs")
        .or_else(|| payload.get("relays"))
        .or_else(|| payload.get("bridges"))
        .and_then(Value::as_array);
    let Some(arr) = arr_opt else {
        return Ok(None);
    };
    let mut raw = Vec::with_capacity(arr.len());
    for v in arr {
        let s = v
            .as_str()
            .ok_or_else(|| UiError::InvalidIpcRequest("relayAddrs entries must be strings".into()))?;
        raw.push(s.to_string());
    }
    let clean = validate_and_normalize_relay_specs(&raw)?;
    Ok(Some(clean))
}

fn validate_onboarding_handle(raw: &str) -> Result<FabricHandle, UiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(UiError::InvalidIpcRequest("handle is required".into()));
    }
    let lowered = trimmed.to_ascii_lowercase();
    let stripped = lowered.strip_prefix('@').unwrap_or(&lowered);
    if matches!(stripped, "signing_in" | "signing_in.myc" | "me" | "me.myc") {
        return Err(UiError::InvalidIpcRequest(
            "reserved placeholder handle is not permitted".into(),
        ));
    }
    FabricHandle::normalize(trimmed)
}

fn wipe_vault_dir_contents(dir: &Path) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        if p.is_dir() {
            let _ = std::fs::remove_dir_all(&p);
        } else {
            let _ = std::fs::remove_file(&p);
        }
    }
}

fn rollback_unconfigured_dir(dir: &Path, prior_bridges: Option<&[u8]>) {
    wipe_vault_dir_contents(dir);
    if let Some(bytes) = prior_bridges {
        let _ = write_bytes_atomic_sync(&dir.join(BRIDGES_FILENAME), bytes);
    }
}

fn stash_dir_contents_to_sibling(src_dir: &Path) -> Option<PathBuf> {
    let seq = STAGING_SEQ.fetch_add(1, Ordering::Relaxed);
    let parent = src_dir.parent().unwrap_or_else(|| Path::new("."));
    let stem = src_dir.file_name().and_then(|s| s.to_str()).unwrap_or("vault");
    let backup = parent.join(format!(".{stem}.pre-import-{}-{seq}", std::process::id()));
    let _ = std::fs::remove_dir_all(&backup);
    std::fs::create_dir_all(&backup).ok()?;
    let rd = std::fs::read_dir(src_dir).ok()?;
    for entry in rd.flatten() {
        let from = entry.path();
        let to = backup.join(entry.file_name());
        std::fs::rename(&from, &to).ok()?;
    }
    Some(backup)
}

fn restore_dir_contents_from_sibling(dst_dir: &Path, backup_dir: &Path) {
    wipe_vault_dir_contents(dst_dir);
    let _ = std::fs::create_dir_all(dst_dir);
    if let Ok(rd) = std::fs::read_dir(backup_dir) {
        for entry in rd.flatten() {
            let _ = std::fs::rename(entry.path(), dst_dir.join(entry.file_name()));
        }
    }
    let _ = std::fs::remove_dir_all(backup_dir);
}

/// Closed sum type representing pre-onboarding Home Relay configuration so
/// `explicitly_cleared && !addrs.is_empty()` is structurally unrepresentable.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum RelayConfig {
    /// Use compiled/environment default Home Relay bootstrap list.
    #[default]
    Default,
    /// User explicitly cleared all Home Relays (`[]`).
    ExplicitlyCleared,
    /// Non-empty validated list of user-configured Home Relays.
    Custom(Vec<String>),
}

impl RelayConfig {
    /// Constructs a normalized [`RelayConfig`] from persisted `bridges.mycenc` fields.
    #[must_use]
    pub fn from_persisted(relay_addrs: Vec<String>, explicitly_cleared: bool) -> Self {
        if !relay_addrs.is_empty() {
            Self::Custom(relay_addrs)
        } else if explicitly_cleared {
            Self::ExplicitlyCleared
        } else {
            Self::Default
        }
    }

    /// Constructs a normalized [`RelayConfig`] from a user-supplied list (`[]` -> `ExplicitlyCleared`).
    #[must_use]
    pub fn from_user_list(relay_addrs: Vec<String>) -> Self {
        if relay_addrs.is_empty() {
            Self::ExplicitlyCleared
        } else {
            Self::Custom(relay_addrs)
        }
    }

    /// Returns the effective relay list (`Default` expands to `default_bootstrap_relay_list()`).
    #[must_use]
    pub fn effective_relay_addrs(&self) -> Vec<String> {
        match self {
            Self::Default => default_bootstrap_relay_list(),
            Self::ExplicitlyCleared => Vec::new(),
            Self::Custom(addrs) => addrs.clone(),
        }
    }

    /// Returns `true` iff relays were explicitly cleared (`RelayConfig::ExplicitlyCleared`).
    #[must_use]
    pub const fn is_explicitly_cleared(&self) -> bool {
        matches!(self, Self::ExplicitlyCleared)
    }

    /// Returns the primary Home Relay address, or `""` when explicitly cleared / unconfigured.
    #[must_use]
    pub fn home_relay_addr(&self) -> String {
        self.effective_relay_addrs().into_iter().next().unwrap_or_default()
    }
}

/// Configuration held in RAM while the node is in [`NodeLifecycle::Unconfigured`]
/// (zero identity, WAL, recovery-key, or social vault files exist on disk).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnconfiguredNodeContext {
    pub data_dir: PathBuf,
    pub udp_bind: String,
    pub posture_tier: HardwarePostureTier,
    pub relay_config: RelayConfig,
}

impl UnconfiguredNodeContext {
    /// Returns the primary Home Relay address, or `""` when explicitly cleared / unconfigured.
    #[must_use]
    pub fn home_relay_addr(&self) -> String {
        self.relay_config.home_relay_addr()
    }
}

/// Explicit runtime lifecycle typestate replacing permanent `OnceLock` handles.
pub enum NodeLifecycle {
    /// Fresh install / pre-onboarding state: zero identity or social vault files on disk.
    Unconfigured(UnconfiguredNodeContext),
    /// Configured sovereign node with live [`SovereignUiRuntime`].
    Active(Arc<SovereignUiRuntime>),
}

/// Thread-safe orchestrator over [`NodeLifecycle`] supporting atomic serialized
/// `Unconfigured -> Active` transitions via `account_create` and `account_recover`.
pub struct NodeLifecycleManager {
    state: Arc<AsyncRwLock<NodeLifecycle>>,
    active_runtime_id: AtomicU64,
    transition_lock: Arc<AsyncMutex<()>>,
    in_flight_transition: StdMutex<Option<InFlightTransitionKind>>,
    lifecycle_notify: Arc<Notify>,
    manifests: VerifiedTauriManifests,
    boot_config: Option<(PathBuf, String, HardwarePostureTier)>,
}

impl NodeLifecycleManager {
    /// Opens `data_dir` without creating any identity or social vault files when absent.
    ///
    /// - If `data_dir/local_identity.mycenc` is absent -> enters [`NodeLifecycle::Unconfigured`]
    ///   with zero disk writes (loading existing encrypted `bridges.mycenc` if present, else
    ///   holding `DEFAULT_HOME_RELAY_SPEC` strictly in memory).
    /// - If `data_dir/local_identity.mycenc` is present -> boots [`SovereignUiRuntime`] directly
    ///   into [`NodeLifecycle::Active`].
    pub async fn open_dir(
        data_dir: impl AsRef<Path>,
        udp_bind: impl Into<String>,
        posture_tier: HardwarePostureTier,
    ) -> Result<Self, UiError> {
        let manifests = verify_embedded_tauri_security_config()?;
        let dir = data_dir.as_ref().to_path_buf();
        let bind = udp_bind.into();
        let _ = EndpointSpec::try_from_str(&bind)?;
        let boot_config = Some((dir.clone(), bind.clone(), posture_tier));

        if dir.join(LOCAL_IDENTITY_FILENAME).exists() {
            let runtime = Arc::new(
                SovereignUiRuntime::new_in_dir_with_posture(
                    &dir,
                    &bind,
                    "mycelium",
                    posture_tier,
                )
                .await?,
            );
            Ok(Self {
                state: Arc::new(AsyncRwLock::new(NodeLifecycle::Active(runtime))),
                active_runtime_id: AtomicU64::new(next_runtime_id()),
                transition_lock: Arc::new(AsyncMutex::new(())),
                in_flight_transition: StdMutex::new(None),
                lifecycle_notify: Arc::new(Notify::new()),
                manifests,
                boot_config,
            })
        } else {
            let relay_config = match load_unconfigured_bridges(&dir) {
                Some(saved) => RelayConfig::from_persisted(saved.relay_addrs, saved.explicitly_cleared),
                None => RelayConfig::Default,
            };
            let ctx = UnconfiguredNodeContext {
                data_dir: dir,
                udp_bind: bind,
                posture_tier,
                relay_config,
            };
            Ok(Self {
                state: Arc::new(AsyncRwLock::new(NodeLifecycle::Unconfigured(ctx))),
                active_runtime_id: AtomicU64::new(0),
                transition_lock: Arc::new(AsyncMutex::new(())),
                in_flight_transition: StdMutex::new(None),
                lifecycle_notify: Arc::new(Notify::new()),
                manifests,
                boot_config,
            })
        }
    }

    /// Wraps an already-booted [`SovereignUiRuntime`] as an [`NodeLifecycle::Active`] manager.
    #[must_use]
    pub fn from_active_runtime(runtime: Arc<SovereignUiRuntime>) -> Self {
        let manifests = runtime.manifests().clone();
        Self {
            state: Arc::new(AsyncRwLock::new(NodeLifecycle::Active(runtime))),
            active_runtime_id: AtomicU64::new(next_runtime_id()),
            transition_lock: Arc::new(AsyncMutex::new(())),
            in_flight_transition: StdMutex::new(None),
            lifecycle_notify: Arc::new(Notify::new()),
            manifests,
            boot_config: None,
        }
    }

    /// Returns the monotonic instance ID of the active [`SovereignUiRuntime`], or `0` while [`NodeLifecycle::Unconfigured`].
    #[must_use]
    pub fn active_runtime_id(&self) -> u64 {
        self.active_runtime_id.load(Ordering::Acquire)
    }

    /// Returns `(runtime_id, Arc<SovereignUiRuntime>)` when [`NodeLifecycle::Active`], or `None` when [`NodeLifecycle::Unconfigured`].
    pub async fn active_runtime_with_id(&self) -> Option<(u64, Arc<SovereignUiRuntime>)> {
        match &*self.state.read().await {
            NodeLifecycle::Active(rt) => Some((self.active_runtime_id.load(Ordering::Acquire), Arc::clone(rt))),
            NodeLifecycle::Unconfigured(_) => None,
        }
    }

    /// Event-driven notification handle woken whenever lifecycle state transitions (`Unconfigured <-> Active`).
    #[must_use]
    pub fn lifecycle_changed_notify(&self) -> Arc<Notify> {
        Arc::clone(&self.lifecycle_notify)
    }

    /// Verified Tauri CSP & capability manifests.
    #[must_use]
    pub fn manifests(&self) -> &VerifiedTauriManifests {
        &self.manifests
    }

    /// Returns the inner `Arc<RwLock<NodeLifecycle>>`.
    #[must_use]
    pub fn state_lock(&self) -> &Arc<AsyncRwLock<NodeLifecycle>> {
        &self.state
    }

    /// Returns the active [`SovereignUiRuntime`], or `None` while [`NodeLifecycle::Unconfigured`].
    pub async fn active_runtime(&self) -> Option<Arc<SovereignUiRuntime>> {
        match &*self.state.read().await {
            NodeLifecycle::Active(rt) => Some(Arc::clone(rt)),
            NodeLifecycle::Unconfigured(_) => None,
        }
    }

    /// Returns `true` iff the node has transitioned into [`NodeLifecycle::Active`].
    pub async fn is_active(&self) -> bool {
        matches!(&*self.state.read().await, NodeLifecycle::Active(_))
    }

    /// Unified IPC entry point enforcing window capabilities and lifecycle typestate boundaries.
    pub async fn dispatch_ipc(
        &self,
        window: WindowLabel,
        command: &str,
        payload: Value,
    ) -> Result<Value, UiError> {
        enforce_window_command_capability(window, command)?;
        match command {
            "node_lifecycle_status" => self.cmd_node_lifecycle_status().await,
            "mesh_update_endpoints" => self.cmd_mesh_update_endpoints(window, payload).await,
            "account_create" => self.cmd_account_create(payload).await,
            "account_recover" => self.cmd_account_recover(payload).await,
            "account_backup_import" => self.cmd_account_backup_import(payload).await,
            _ => {
                let rt_opt = self.active_runtime().await;
                let Some(rt) = rt_opt else {
                    return Err(UiError::InvalidIpcRequest("account not configured".into()));
                };
                rt.dispatch_ipc(window, command, payload).await
            }
        }
    }

    async fn cmd_node_lifecycle_status(&self) -> Result<Value, UiError> {
        let snapshot = {
            let guard = self.state.read().await;
            match &*guard {
                NodeLifecycle::Unconfigured(ctx) => Err(ctx.clone()),
                NodeLifecycle::Active(rt) => Ok(Arc::clone(rt)),
            }
        };
        match snapshot {
            Err(ctx) => {
                let relays = ctx.relay_config.effective_relay_addrs();
                let home = ctx.home_relay_addr();
                Ok(json!({
                    "ok": true,
                    "state": "unconfigured",
                    "needsOnboarding": true,
                    "relayAddrs": relays,
                    "homeRelayAddr": home,
                }))
            }
            Ok(rt) => {
                let id = rt.backend().identity_snapshot().await;
                let relays: Vec<String> = id
                    .relay_addrs
                    .iter()
                    .map(|e| e.as_str().to_string())
                    .collect();
                let home = relays.first().cloned().unwrap_or_default();
                Ok(json!({
                    "ok": true,
                    "state": "active",
                    "needsOnboarding": false,
                    "relayAddrs": relays,
                    "homeRelayAddr": home,
                    "rootId": hex::encode(id.local_root_id.as_bytes()),
                    "handle": id.handle.as_str(),
                }))
            }
        }
    }

    async fn cmd_mesh_update_endpoints(
        &self,
        window: WindowLabel,
        payload: Value,
    ) -> Result<Value, UiError> {
        if let Some(rt) = self.active_runtime().await {
            return rt.dispatch_ipc(window, "mesh_update_endpoints", payload).await;
        }
        let _tx_lk = self.transition_lock.lock().await;
        if let Some(rt) = self.active_runtime().await {
            return rt.dispatch_ipc(window, "mesh_update_endpoints", payload).await;
        }
        let parsed_relays = parse_relay_array_from_payload(&payload)?;
        let mut guard = self.state.write().await;
        let NodeLifecycle::Unconfigured(ctx) = &mut *guard else {
            return Err(UiError::InvalidIpcRequest("lifecycle changed concurrently".into()));
        };
        if let Some(relays) = parsed_relays {
            let next_cfg = RelayConfig::from_user_list(relays);
            let addrs = next_cfg.effective_relay_addrs();
            save_unconfigured_bridges(&ctx.data_dir, &addrs, next_cfg.is_explicitly_cleared())?;
            ctx.relay_config = next_cfg;
        }
        let relays = ctx.relay_config.effective_relay_addrs();
        let home = ctx.home_relay_addr();
        Ok(json!({
            "ok": true,
            "state": "unconfigured",
            "relayAddrs": relays,
            "homeRelayAddr": home,
            "relays": relays,
            "bridges": relays,
        }))
    }

    async fn cmd_account_create(&self, payload: Value) -> Result<Value, UiError> {
        let _inflight = InFlightTransitionGuard::try_acquire(
            &self.in_flight_transition,
            InFlightTransitionKind::Create,
        )?;
        let _tx_lk = self.transition_lock.lock().await;
        let ctx = {
            let guard = self.state.read().await;
            match &*guard {
                NodeLifecycle::Unconfigured(ctx) => ctx.clone(),
                NodeLifecycle::Active(_) => {
                    return Err(UiError::InvalidIpcRequest(
                        "account already configured".into(),
                    ));
                }
            }
        };

        let raw_handle = payload
            .get("handle")
            .and_then(Value::as_str)
            .ok_or_else(|| UiError::InvalidIpcRequest("missing `handle`".into()))?;
        let fabric_handle = validate_onboarding_handle(raw_handle)?;

        let display_name = payload
            .get("displayName")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| UiError::InvalidIpcRequest("missing `displayName`".into()))?
            .to_string();
        let bio = payload
            .get("bio")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("")
            .to_string();

        let effective_cfg = match parse_relay_array_from_payload(&payload)? {
            Some(relays) => RelayConfig::from_user_list(relays),
            None => ctx.relay_config.clone(),
        };
        let effective_relay_strs = effective_cfg.effective_relay_addrs();
        let relay_specs: Vec<EndpointSpec> = effective_relay_strs
            .iter()
            .map(|s| EndpointSpec::try_from_str(s))
            .collect::<Result<Vec<_>, _>>()?;
        let clear_policy = if effective_cfg.is_explicitly_cleared() {
            RelayClearPolicy::ClearAll
        } else {
            RelayClearPolicy::PreserveOrReplace
        };
        let initial_relays = (!relay_specs.is_empty() || clear_policy.clears_all())
            .then_some((relay_specs, clear_policy));

        let prior_bridges = std::fs::read(ctx.data_dir.join(BRIDGES_FILENAME)).ok();
        let vault_dir = VaultDirPath::new(ctx.data_dir.clone());
        let bind_spec = EndpointSpec::try_from_str(&ctx.udp_bind)?;
        let backend = match MeshSpacetimeBackend::new_in_dir_with_posture_and_relays(
            &vault_dir,
            &bind_spec,
            &fabric_handle,
            AttestationPosture::from_tier(ctx.posture_tier),
            initial_relays,
        )
        .await
        {
            Ok(b) => b,
            Err(err) => {
                rollback_unconfigured_dir(&ctx.data_dir, prior_bridges.as_deref());
                return Err(err);
            }
        };
        let runtime = match SovereignUiRuntime::with_backend(backend).await {
            Ok(rt) => Arc::new(rt),
            Err(err) => {
                rollback_unconfigured_dir(&ctx.data_dir, prior_bridges.as_deref());
                return Err(err);
            }
        };

        let review_opted_in = payload
            .get("reviewOptIn")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let init_res: Result<(Value, Value), UiError> = async {
            let profile_res = runtime
                .dispatch_ipc(
                    WindowLabel::MainShell,
                    "profile_update",
                    json!({
                        "handle": fabric_handle.as_str(),
                        "displayName": display_name,
                        "bio": bio,
                    }),
                )
                .await?;
            if review_opted_in {
                runtime
                    .dispatch_ipc(
                        WindowLabel::MainShell,
                        "review_opt_in_set",
                        json!({ "enabled": true }),
                    )
                    .await?;
            }
            let recovery_res = runtime
                .dispatch_ipc(WindowLabel::VaultAdmin, "profile_recovery_code_get", json!({}))
                .await?;
            runtime.flush_pending_persistence().await;
            Ok((profile_res, recovery_res))
        }
        .await;
        let (profile_res, recovery_res) = match init_res {
            Ok(pair) => pair,
            Err(err) => {
                runtime.shutdown().await;
                drop(runtime);
                rollback_unconfigured_dir(&ctx.data_dir, prior_bridges.as_deref());
                return Err(err);
            }
        };

        let id = runtime.backend().identity_snapshot().await;
        let root_hex = hex::encode(id.local_root_id.as_bytes());
        let profile = profile_res
            .get("localProfile")
            .cloned()
            .unwrap_or_else(|| {
                json!({
                    "rootId": root_hex,
                    "peerId": hex::encode(id.local_peer_id.as_bytes()),
                    "shortTag": short_tag_for_root(id.local_root_id.as_bytes()),
                    "avatarColorHex": avatar_color_hex_for_seed(&root_hex),
                    "initials": initials_for_name(id.display_name.as_str(), id.handle.as_str()),
                    "handle": id.handle.as_str(),
                    "displayName": id.display_name.as_str(),
                    "bio": id.bio.as_str(),
                })
            });
        let recovery_code = recovery_res
            .get("recoveryCode")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();

        {
            let mut guard = self.state.write().await;
            self.active_runtime_id.store(next_runtime_id(), Ordering::Release);
            *guard = NodeLifecycle::Active(runtime);
        }
        self.lifecycle_notify.notify_waiters();
        Ok(json!({
            "ok": true,
            "state": "active",
            "rootId": hex::encode(id.local_root_id.as_bytes()),
            "handle": id.handle.as_str(),
            "profile": profile,
            "recoveryCode": recovery_code,
            "reviewOptedIn": review_opted_in,
        }))
    }

    async fn cmd_account_recover(&self, payload: Value) -> Result<Value, UiError> {
        let _inflight = InFlightTransitionGuard::try_acquire(
            &self.in_flight_transition,
            InFlightTransitionKind::Recover,
        )?;
        let ctx_initial = {
            let guard = self.state.read().await;
            match &*guard {
                NodeLifecycle::Unconfigured(ctx) => ctx.clone(),
                NodeLifecycle::Active(_) => {
                    return Err(UiError::InvalidIpcRequest(
                        "account already configured".into(),
                    ));
                }
            }
        };

        let raw_code = payload
            .get("recoveryCode")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| UiError::InvalidIpcRequest("missing `recoveryCode`".into()))?;
        let recovery_code = match RecoveryCode::try_from_str(raw_code)
            .and_then(|c| c.decode_secret().map(|_| c))
        {
            Ok(code) => code,
            Err(err) => {
                return Ok(json!({
                    "ok": false,
                    "state": "unconfigured",
                    "error": friendly_recovery_error(&err.to_string()),
                }));
            }
        };

        let payload_relays = parse_relay_array_from_payload(&payload)?;
        let probe_cfg_relays = match &payload_relays {
            Some(relays) => RelayConfig::from_user_list(relays.clone()),
            None => ctx_initial.relay_config.clone(),
        };
        let probe_relay_specs: Vec<EndpointSpec> = probe_cfg_relays
            .effective_relay_addrs()
            .iter()
            .map(|s| EndpointSpec::try_from_str(s))
            .collect::<Result<Vec<_>, _>>()?;

        let mut peer_tickets = Vec::new();
        if let Some(arr) = payload.get("peerTickets").and_then(Value::as_array) {
            for v in arr {
                if let Some(uri) = v.as_str()
                    && let Ok(ticket) = LivePairTicket::decode_uri(uri)
                {
                    peer_tickets.push(ticket);
                }
            }
        }

        let timeout_ms = payload
            .get("probeTimeoutMs")
            .and_then(Value::as_u64)
            .unwrap_or(15_000)
            .clamp(250, 60_000);
        let probe_interval_ms = payload
            .get("probeIntervalMs")
            .and_then(Value::as_u64)
            .unwrap_or(2_500)
            .clamp(100, timeout_ms);
        let probe_cfg = RecoveryProbeConfig {
            bind_addr: EndpointSpec::try_from_str(&ctx_initial.udp_bind)?,
            relay_bridges: probe_relay_specs,
            peer_tickets,
            probe_interval: DurationMs::new(probe_interval_ms),
            timeout: DurationMs::new(timeout_ms),
        };

        // Do NOT hold `transition_lock` across the multi-second network probe so
        // `cmd_mesh_update_endpoints` never stalls or deadlocks while probing!
        let verified_bundle = match EphemeralRecoveryProber::probe(&recovery_code, &probe_cfg).await {
            Ok(bundle) => bundle,
            Err(err) => {
                // Zero vault, identity, WAL, or recovery-key files touched on disk!
                return Ok(json!({
                    "ok": false,
                    "state": "unconfigured",
                    "error": friendly_recovery_error(&err.to_string()),
                }));
            }
        };

        let _tx_lk = self.transition_lock.lock().await;
        let ctx = {
            let guard = self.state.read().await;
            match &*guard {
                NodeLifecycle::Unconfigured(ctx) => ctx.clone(),
                NodeLifecycle::Active(_) => {
                    return Err(UiError::InvalidIpcRequest(
                        "account already configured".into(),
                    ));
                }
            }
        };
        let commit_relay_cfg = match payload_relays {
            Some(relays) => RelayConfig::from_user_list(relays),
            None => ctx.relay_config.clone(),
        };
        let relay_specs: Vec<EndpointSpec> = commit_relay_cfg
            .effective_relay_addrs()
            .iter()
            .map(|s| EndpointSpec::try_from_str(s))
            .collect::<Result<Vec<_>, _>>()?;
        let clear_policy = if commit_relay_cfg.is_explicitly_cleared() {
            RelayClearPolicy::ClearAll
        } else {
            RelayClearPolicy::PreserveOrReplace
        };

        let device_label = payload
            .get("deviceLabel")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .and_then(|s| DeviceLabel::try_from_str(s).ok());

        let prior_bridges = std::fs::read(ctx.data_dir.join(BRIDGES_FILENAME)).ok();
        let vault_dir = VaultDirPath::new(ctx.data_dir.clone());
        let bind_spec = EndpointSpec::try_from_str(&ctx.udp_bind)?;
        let backend = match MeshSpacetimeBackend::new_from_verified_recovery_bundle(
            &vault_dir,
            &bind_spec,
            AttestationPosture::from_tier(ctx.posture_tier),
            verified_bundle,
            device_label,
            &relay_specs,
            clear_policy,
        )
        .await
        {
            Ok(b) => b,
            Err(err) => {
                rollback_unconfigured_dir(&ctx.data_dir, prior_bridges.as_deref());
                return Err(err);
            }
        };
        let runtime = match SovereignUiRuntime::with_backend(backend).await {
            Ok(rt) => Arc::new(rt),
            Err(err) => {
                rollback_unconfigured_dir(&ctx.data_dir, prior_bridges.as_deref());
                return Err(err);
            }
        };
        runtime.flush_pending_persistence().await;

        let id = runtime.backend().identity_snapshot().await;
        let root_hex = hex::encode(id.local_root_id.as_bytes());
        let peer_hex = hex::encode(id.local_peer_id.as_bytes());
        let handle_str = id.handle.as_str().to_string();
        let backup_rev = id.backup_revision.get();
        let profile = json!({
            "rootId": root_hex,
            "peerId": peer_hex,
            "shortTag": short_tag_for_root(id.local_root_id.as_bytes()),
            "avatarColorHex": avatar_color_hex_for_seed(&root_hex),
            "initials": initials_for_name(id.display_name.as_str(), &handle_str),
            "handle": handle_str,
            "displayName": id.display_name.as_str(),
            "bio": id.bio.as_str(),
        });

        {
            let mut guard = self.state.write().await;
            self.active_runtime_id.store(next_runtime_id(), Ordering::Release);
            *guard = NodeLifecycle::Active(runtime);
        }
        self.lifecycle_notify.notify_waiters();
        Ok(json!({
            "ok": true,
            "state": "active",
            "rootId": root_hex,
            "handle": handle_str,
            "backupRevision": backup_rev,
            "profile": profile,
        }))
    }

    async fn cmd_account_backup_import(&self, payload: Value) -> Result<Value, UiError> {
        let raw_passphrase = payload
            .get("passphrase")
            .and_then(Value::as_str)
            .ok_or_else(|| UiError::InvalidIpcRequest("missing `passphrase`".into()))?;
        let typed_passphrase = BackupPassphrase::try_from_str(raw_passphrase)?;
        let backup_b64 = payload
            .get("backupBase64")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| UiError::InvalidIpcRequest("missing `backupBase64`".into()))?;
        let raw_bytes = BASE64_STANDARD
            .decode(backup_b64)
            .map_err(|_| UiError::InvalidIpcRequest("invalid base64 in `backupBase64`".into()))?;
        // Decrypt & verify the entire portable backup strictly in RAM before touching disk.
        let opened = open_portable_account_backup_in_ram(
            &OpaqueRecordPayload::from_vec(raw_bytes),
            &typed_passphrase,
        )?;

        let explicit_relays = parse_relay_array_from_payload(&payload)?;
        let backup_has_relays = opened_portable_backup_has_explicit_relays(&opened);
        let _inflight = InFlightTransitionGuard::try_acquire(
            &self.in_flight_transition,
            InFlightTransitionKind::BackupImport,
        )?;
        let _tx_lk = self.transition_lock.lock().await;

        let active_step_down = {
            let guard = self.state.read().await;
            match &*guard {
                NodeLifecycle::Unconfigured(ctx) => {
                    let has_saved_unconfigured_bridges = ctx.data_dir.join(BRIDGES_FILENAME).exists();
                    let cfg_addrs = ctx.relay_config.effective_relay_addrs();
                    let relays = match explicit_relays {
                        Some(r) => Some(
                            r.iter()
                                .map(|s| EndpointSpec::try_from_str(s))
                                .collect::<Result<Vec<_>, _>>()?,
                        ),
                        None if has_saved_unconfigured_bridges => Some(
                            cfg_addrs
                                .iter()
                                .map(|s| EndpointSpec::try_from_str(s))
                                .collect::<Result<Vec<_>, _>>()?,
                        ),
                        None if backup_has_relays => None,
                        None if ctx.relay_config.is_explicitly_cleared() || !cfg_addrs.is_empty() => {
                            Some(
                                cfg_addrs
                                    .iter()
                                    .map(|s| EndpointSpec::try_from_str(s))
                                    .collect::<Result<Vec<_>, _>>()?,
                            )
                        }
                        None => None,
                    };
                    Err((ctx.data_dir.clone(), ctx.udp_bind.clone(), ctx.posture_tier, relays))
                }
                NodeLifecycle::Active(active_rt) => {
                    let (dir, bind, posture) = self.boot_config.clone().ok_or_else(|| {
                        UiError::InvalidIpcRequest(
                            "vault directory unavailable for active backup import".into(),
                        )
                    })?;
                    let active_relays = active_rt.backend().identity_snapshot().await.relay_addrs;
                    let relays = match explicit_relays {
                        Some(r) => Some(
                            r.iter()
                                .map(|s| EndpointSpec::try_from_str(s))
                                .collect::<Result<Vec<_>, _>>()?,
                        ),
                        None if backup_has_relays => None,
                        None if !active_relays.is_empty() => Some(active_relays.clone()),
                        None => None,
                    };
                    Ok((Arc::clone(active_rt), dir, bind, posture, relays, active_relays))
                }
            }
        };

        let (data_dir, udp_bind, posture_tier, relay_override, was_active_backup, prior_bridges) =
            match active_step_down {
                Err((dir, bind, posture, relays)) => {
                    let prior = std::fs::read(dir.join(BRIDGES_FILENAME)).ok();
                    (dir, bind, posture, relays, None, prior)
                }
                Ok((active_rt, dir, bind, posture, relays, active_relays)) => {
                    let fallback_cfg = if active_relays.is_empty() {
                        RelayConfig::Default
                    } else {
                        RelayConfig::Custom(
                            active_relays.iter().map(|e| e.as_str().to_string()).collect(),
                        )
                    };
                    {
                        let mut guard = self.state.write().await;
                        self.active_runtime_id.store(0, Ordering::Release);
                        *guard = NodeLifecycle::Unconfigured(UnconfiguredNodeContext {
                            data_dir: dir.clone(),
                            udp_bind: bind.clone(),
                            posture_tier: posture,
                            relay_config: fallback_cfg,
                        });
                    }
                    self.lifecycle_notify.notify_waiters();
                    // Explicitly shut down the previous runtime BEFORE touching vault_dir or rebinding UDP!
                    active_rt.shutdown().await;
                    drop(active_rt);
                    let stashed = stash_dir_contents_to_sibling(&dir);
                    (dir, bind, posture, relays, stashed, None)
                }
            };

        let vault_dir = VaultDirPath::new(data_dir.clone());
        let bind_spec = EndpointSpec::try_from_str(&udp_bind)?;
        let import_boot_res: Result<Arc<SovereignUiRuntime>, UiError> = async {
            let backend = commit_opened_portable_backup_to_dir_with_bind(
                &vault_dir,
                &bind_spec,
                opened,
                posture_tier,
                relay_override,
            )
            .await?;
            if let Some(lm) = backend.live_mesh_opt()
                && !backend.identity_snapshot().await.relay_addrs.is_empty()
            {
                lm.ensure_relay_registered_now().await;
            }
            let rt = Arc::new(SovereignUiRuntime::with_backend(backend).await?);
            rt.flush_pending_persistence().await;
            Ok(rt)
        }
        .await;

        let runtime = match import_boot_res {
            Ok(rt) => {
                if let Some(ref stashed) = was_active_backup {
                    let _ = std::fs::remove_dir_all(stashed);
                }
                rt
            }
            Err(err) => {
                if let Some(stashed) = was_active_backup {
                    restore_dir_contents_from_sibling(&data_dir, &stashed);
                    if let Ok(restored_rt) = SovereignUiRuntime::new_in_dir_with_posture(
                        &data_dir,
                        &udp_bind,
                        "mycelium",
                        posture_tier,
                    )
                    .await
                    {
                        let mut guard = self.state.write().await;
                        self.active_runtime_id.store(next_runtime_id(), Ordering::Release);
                        *guard = NodeLifecycle::Active(Arc::new(restored_rt));
                        self.lifecycle_notify.notify_waiters();
                    }
                } else {
                    rollback_unconfigured_dir(&data_dir, prior_bridges.as_deref());
                }
                return Err(err);
            }
        };

        let id = runtime.backend().identity_snapshot().await;
        let root_hex = hex::encode(id.local_root_id.as_bytes());
        let handle_str = id.handle.as_str().to_string();
        let relay_strs: Vec<String> = id.relay_addrs.iter().map(|e| e.as_str().to_string()).collect();
        let home_relay = relay_strs.first().cloned().unwrap_or_default();
        let display_name = {
            let dn = id.display_name.as_str().trim();
            if dn.is_empty() {
                handle_str.clone()
            } else {
                dn.to_string()
            }
        };

        {
            let mut guard = self.state.write().await;
            self.active_runtime_id.store(next_runtime_id(), Ordering::Release);
            *guard = NodeLifecycle::Active(Arc::clone(&runtime));
        }
        self.lifecycle_notify.notify_waiters();
        Ok(json!({
            "ok": true,
            "status": "imported",
            "state": "active",
            "needsOnboarding": false,
            "rootId": root_hex,
            "handle": handle_str,
            "displayName": display_name,
            "relayAddrs": relay_strs,
            "homeRelayAddr": home_relay,
        }))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    use super::*;
    use crate::fabric::types::{PairModeKind, TempDirPrefix, VaultDirPath};

    static LIFECYCLE_TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    fn fresh_test_dir(tag: &str) -> PathBuf {
        let n = LIFECYCLE_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "mycelium-lifecycle-{tag}-{}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn dir_entries(dir: &Path) -> Vec<String> {
        let Ok(rd) = std::fs::read_dir(dir) else {
            return Vec::new();
        };
        let mut names: Vec<String> = rd
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
        names.sort();
        names
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn unconfigured_boot_writes_zero_files_and_failed_recover_keeps_disk_clean() {
        let dir = fresh_test_dir("zero-disk");
        let mgr = NodeLifecycleManager::open_dir(
            &dir,
            "127.0.0.1:0",
            HardwarePostureTier::UnattestedSoftware,
        )
        .await
        .expect("open_dir on empty dir");
        assert!(!mgr.is_active().await);
        assert!(
            dir_entries(&dir).is_empty(),
            "Unconfigured boot must write ZERO files to disk, found {:?}",
            dir_entries(&dir)
        );

        let st = mgr
            .dispatch_ipc(WindowLabel::MainShell, "node_lifecycle_status", json!({}))
            .await
            .unwrap();
        assert_eq!(st["ok"], json!(true));
        assert_eq!(st["state"], json!("unconfigured"));
        assert_eq!(st["needsOnboarding"], json!(true));

        // Non-onboarding command rejected cleanly in Unconfigured
        let err = mgr
            .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("account not configured"));

        // Invalid recovery code -> ok=false, zero disk writes
        let bad = mgr
            .dispatch_ipc(
                WindowLabel::VaultAdmin,
                "account_recover",
                json!({ "recoveryCode": "not-a-valid-recovery-code" }),
            )
            .await
            .unwrap();
        assert_eq!(bad["ok"], json!(false));
        assert_eq!(bad["state"], json!("unconfigured"));
        assert!(dir_entries(&dir).is_empty());

        // Custom relay persisted ONLY to encrypted bridges.mycenc (zero identity/social files)
        let custom_relay = "127.0.0.1:42999#testrelaysecret";
        let ep_res = mgr
            .dispatch_ipc(
                WindowLabel::MainShell,
                "mesh_update_endpoints",
                json!({ "relayAddrs": [custom_relay] }),
            )
            .await
            .unwrap();
        assert_eq!(ep_res["ok"], json!(true));
        assert_eq!(ep_res["homeRelayAddr"], json!(custom_relay));
        assert_eq!(dir_entries(&dir), vec!["bridges.mycenc"]);
        // Verify zero plaintext leakage inside bridges.mycenc
        let raw_bridges = std::fs::read(dir.join("bridges.mycenc")).unwrap();
        assert!(
            !String::from_utf8_lossy(&raw_bridges).contains("testrelaysecret"),
            "bridges.mycenc must be AEAD-encrypted (zero plaintext on disk)"
        );

        // Restart in Unconfigured reloads custom relay from bridges.mycenc
        drop(mgr);
        let mgr2 = NodeLifecycleManager::open_dir(
            &dir,
            "127.0.0.1:0",
            HardwarePostureTier::UnattestedSoftware,
        )
        .await
        .unwrap();
        assert!(!mgr2.is_active().await);
        let st2 = mgr2
            .dispatch_ipc(WindowLabel::MainShell, "node_lifecycle_status", json!({}))
            .await
            .unwrap();
        assert_eq!(st2["homeRelayAddr"], json!(custom_relay));

        // Valid recovery code that times out against unreachable relay -> ok=false, ZERO identity files!
        let dummy_sec = crate::fabric::RecoverySecret::generate().unwrap();
        let dummy_code = RecoveryCode::encode_from_secret(&dummy_sec);
        let timeout_res = mgr2
            .dispatch_ipc(
                WindowLabel::VaultAdmin,
                "account_recover",
                json!({
                    "recoveryCode": dummy_code.as_str(),
                    "probeTimeoutMs": 400,
                    "probeIntervalMs": 150,
                }),
            )
            .await
            .unwrap();
        assert_eq!(timeout_res["ok"], json!(false));
        assert_eq!(timeout_res["state"], json!("unconfigured"));
        assert!(!mgr2.is_active().await);
        assert_eq!(
            dir_entries(&dir),
            vec!["bridges.mycenc"],
            "failed account_recover must leave zero identity/social/recovery files on disk"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn account_create_transitions_unconfigured_to_active_and_reboots_active() {
        let dir = fresh_test_dir("create");
        let mgr = NodeLifecycleManager::open_dir(
            &dir,
            "127.0.0.1:0",
            HardwarePostureTier::UnattestedSoftware,
        )
        .await
        .unwrap();

        // Reserved placeholder handles rejected without touching disk
        assert!(
            mgr.dispatch_ipc(
                WindowLabel::MainShell,
                "account_create",
                json!({ "handle": "@signing_in", "displayName": "Bad" }),
            )
            .await
            .is_err()
        );
        assert!(
            mgr.dispatch_ipc(
                WindowLabel::MainShell,
                "account_create",
                json!({ "handle": "@me.myc", "displayName": "Bad" }),
            )
            .await
            .is_err()
        );
        assert!(dir_entries(&dir).is_empty());

        let custom_relay = "127.0.0.1:42888#mysecretkey1";
        mgr.dispatch_ipc(
            WindowLabel::MainShell,
            "mesh_update_endpoints",
            json!({ "relayAddrs": [custom_relay] }),
        )
        .await
        .unwrap();

        let notify = mgr.lifecycle_changed_notify();
        let waiter = tokio::spawn(async move {
            notify.notified().await;
        });
        tokio::task::yield_now().await;

        let created = mgr
            .dispatch_ipc(
                WindowLabel::MainShell,
                "account_create",
                json!({
                    "handle": "alice_prime",
                    "displayName": "Alice Prime",
                    "bio": "Clean typestate lifecycle",
                    "reviewOptIn": true,
                }),
            )
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), waiter)
            .await
            .expect("lifecycle_changed_notify must wake immediately on Unconfigured -> Active")
            .unwrap();
        assert_eq!(created["ok"], json!(true));
        assert_eq!(created["state"], json!("active"));
        assert_eq!(created["reviewOptedIn"], json!(true));
        assert!(!created["recoveryCode"].as_str().unwrap_or("").is_empty());
        let created_root = created["rootId"].as_str().unwrap().to_string();
        assert!(mgr.is_active().await);

        let init = mgr
            .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
            .await
            .unwrap();
        assert_eq!(init["localRootId"], json!(created_root));
        assert_eq!(init["localProfile"]["displayName"], json!("Alice Prime"));
        assert_eq!(init["localProfile"]["bio"], json!("Clean typestate lifecycle"));
        assert_eq!(init["relayAddrs"], json!([custom_relay]));

        // Cold restart opens directly into Active with exact same identity & relay
        drop(mgr);
        let mgr_restarted = NodeLifecycleManager::open_dir(
            &dir,
            "127.0.0.1:0",
            HardwarePostureTier::UnattestedSoftware,
        )
        .await
        .unwrap();
        assert!(mgr_restarted.is_active().await);
        let st = mgr_restarted
            .dispatch_ipc(WindowLabel::MainShell, "node_lifecycle_status", json!({}))
            .await
            .unwrap();
        assert_eq!(st["state"], json!("active"));
        assert_eq!(st["needsOnboarding"], json!(false));
        assert_eq!(st["rootId"], json!(created_root));
        assert_eq!(st["homeRelayAddr"], json!(custom_relay));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn account_recover_ram_prober_commits_vault_and_activates_recovered_root() {
        let relay_dir =
            VaultDirPath::create_temp_dir(&TempDirPrefix::try_from_str("lc-rec-relay").unwrap())
                .unwrap();
        let a1_dir = fresh_test_dir("rec-a1");
        let bob_dir = fresh_test_dir("rec-bob");
        let a2_dir = fresh_test_dir("rec-a2");

        let relay = SovereignUiRuntime::new_relay_in_dir(
            relay_dir.as_path().to_path_buf(),
            "127.0.0.1:0",
            "@lc-relay.myc",
        )
        .await
        .unwrap();
        let relay_spec = relay.live_mesh().local_addr().to_string();

        let alice1 = SovereignUiRuntime::new_in_dir_with_options(
            &a1_dir,
            "127.0.0.1:0",
            "@alice-lc.myc",
        )
        .await
        .unwrap();
        let bob = SovereignUiRuntime::new_in_dir_with_options(
            &bob_dir,
            "127.0.0.1:0",
            "@bob-lc.myc",
        )
        .await
        .unwrap();
        alice1
            .dispatch_ipc(
                WindowLabel::MainShell,
                "mesh_update_endpoints",
                json!({ "relayAddrs": [relay_spec] }),
            )
            .await
            .unwrap();
        bob.dispatch_ipc(
            WindowLabel::MainShell,
            "mesh_update_endpoints",
            json!({ "relayAddrs": [relay_spec] }),
        )
        .await
        .unwrap();
        alice1.live_mesh().ensure_relay_registered_now().await;
        bob.live_mesh().ensure_relay_registered_now().await;

        let (bob_ticket, _) = bob.backend().mint_pair_ticket().await.unwrap();
        alice1
            .backend()
            .connect_pair_ticket(&bob_ticket, PairModeKind::StandingContact)
            .await
            .unwrap();

        let pub_res = alice1
            .dispatch_ipc(WindowLabel::VaultAdmin, "profile_backup_publish", json!({}))
            .await
            .unwrap();
        let rec_code = pub_res["recoveryCode"].as_str().unwrap().to_string();
        let alice_root_hex = hex::encode(alice1.local_root_id().await);

        let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
        while bob.custodian_capsules_snapshot().await.is_empty() {
            assert!(tokio::time::Instant::now() < deadline, "Bob must receive Alice's recovery capsule");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        // Unconfigured Alice-Device2 recovers cleanly via RAM-only EphemeralRecoveryProber
        let mgr2 = NodeLifecycleManager::open_dir(
            &a2_dir,
            "127.0.0.1:0",
            HardwarePostureTier::UnattestedSoftware,
        )
        .await
        .unwrap();
        assert!(!mgr2.is_active().await);
        assert!(dir_entries(&a2_dir).is_empty());

        let rec = mgr2
            .dispatch_ipc(
                WindowLabel::VaultAdmin,
                "account_recover",
                json!({
                    "recoveryCode": rec_code,
                    "deviceLabel": "LifecycleDevice2",
                    "relayAddrs": [relay_spec],
                    "probeTimeoutMs": 12_000,
                    "probeIntervalMs": 500,
                }),
            )
            .await
            .unwrap();
        assert_eq!(rec["ok"], json!(true), "recovery response: {rec}");
        assert_eq!(rec["state"], json!("active"));
        assert_eq!(rec["rootId"], json!(alice_root_hex));
        assert!(mgr2.is_active().await);
        assert!(a2_dir.join("local_identity.mycenc").exists());
        assert!(a2_dir.join("recovery_secret.key").exists());
        assert!(a2_dir.join("bridges.mycenc").exists());
        assert!(a2_dir.join("local_social_state.mycenc").exists());

        drop(mgr2);
        drop(alice1);
        drop(bob);
        drop(relay);
        relay_dir.remove_dir_best_effort();
        let _ = std::fs::remove_dir_all(&a1_dir);
        let _ = std::fs::remove_dir_all(&bob_dir);
        let _ = std::fs::remove_dir_all(&a2_dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn account_backup_import_applies_optional_relay_addrs_and_preserves_backup_relays_when_omitted() {
        let src_dir = fresh_test_dir("bak-src");
        let dst_preserve_dir = fresh_test_dir("bak-preserve");
        let dst_override_dir = fresh_test_dir("bak-override");

        let src_relay = "127.0.0.1:42771#srcrelaykey1";
        let override_relay = "127.0.0.1:42772#overriderelaykey2";

        let src_mgr = NodeLifecycleManager::open_dir(
            &src_dir,
            "127.0.0.1:0",
            HardwarePostureTier::UnattestedSoftware,
        )
        .await
        .unwrap();
        let created = src_mgr
            .dispatch_ipc(
                WindowLabel::MainShell,
                "account_create",
                json!({
                    "handle": "portable_owner",
                    "displayName": "Portable Owner",
                    "relayAddrs": [src_relay],
                }),
            )
            .await
            .unwrap();
        let root_hex = created["rootId"].as_str().unwrap().to_string();

        let exported = src_mgr
            .dispatch_ipc(
                WindowLabel::VaultAdmin,
                "account_backup_export",
                json!({ "passphrase": "strong-portable-passphrase!" }),
            )
            .await
            .unwrap();
        let backup_b64 = exported["backupBase64"].as_str().unwrap().to_string();

        // 1. Omitting `relayAddrs` preserves the backup's own persisted `src_relay` cleanly.
        let dst_preserve = NodeLifecycleManager::open_dir(
            &dst_preserve_dir,
            "127.0.0.1:0",
            HardwarePostureTier::UnattestedSoftware,
        )
        .await
        .unwrap();
        let imp1 = dst_preserve
            .dispatch_ipc(
                WindowLabel::VaultAdmin,
                "account_backup_import",
                json!({
                    "passphrase": "strong-portable-passphrase!",
                    "backupBase64": backup_b64,
                }),
            )
            .await
            .unwrap();
        assert_eq!(imp1["ok"], json!(true));
        assert_eq!(imp1["rootId"], json!(root_hex));
        assert_eq!(imp1["relayAddrs"], json!([src_relay]));
        let st1 = dst_preserve
            .dispatch_ipc(WindowLabel::MainShell, "node_lifecycle_status", json!({}))
            .await
            .unwrap();
        assert_eq!(st1["relayAddrs"], json!([src_relay]));

        // 2. Supplying `relayAddrs` in `account_backup_import` applies `override_relay` cleanly.
        let dst_override = NodeLifecycleManager::open_dir(
            &dst_override_dir,
            "127.0.0.1:0",
            HardwarePostureTier::UnattestedSoftware,
        )
        .await
        .unwrap();
        let imp2 = dst_override
            .dispatch_ipc(
                WindowLabel::VaultAdmin,
                "account_backup_import",
                json!({
                    "passphrase": "strong-portable-passphrase!",
                    "backupBase64": backup_b64,
                    "relayAddrs": [override_relay],
                }),
            )
            .await
            .unwrap();
        assert_eq!(imp2["ok"], json!(true));
        assert_eq!(imp2["rootId"], json!(root_hex));
        assert_eq!(imp2["relayAddrs"], json!([override_relay]));
        let st2 = dst_override
            .dispatch_ipc(WindowLabel::MainShell, "node_lifecycle_status", json!({}))
            .await
            .unwrap();
        assert_eq!(st2["relayAddrs"], json!([override_relay]));

        drop(dst_override);
        drop(dst_preserve);
        drop(src_mgr);
        let _ = std::fs::remove_dir_all(&src_dir);
        let _ = std::fs::remove_dir_all(&dst_preserve_dir);
        let _ = std::fs::remove_dir_all(&dst_override_dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn active_backup_import_on_fixed_port_shuts_down_prior_runtime_and_recover_probe_does_not_block_endpoint_updates() {
        // 1. RelayConfig makes `explicitly_cleared && !addrs.is_empty()` structurally unrepresentable.
        assert_eq!(
            RelayConfig::from_persisted(vec!["127.0.0.1:42000".into()], true),
            RelayConfig::Custom(vec!["127.0.0.1:42000".into()])
        );
        assert_eq!(RelayConfig::from_user_list(Vec::new()), RelayConfig::ExplicitlyCleared);
        assert!(RelayConfig::ExplicitlyCleared.is_explicitly_cleared());
        assert!(RelayConfig::ExplicitlyCleared.effective_relay_addrs().is_empty());

        // 2. Active backup import on a FIXED UDP port shuts down old runtime before rebinding & overwriting vault!
        let export_src_dir = fresh_test_dir("sm02-export-src");
        let fixed_dst_dir = fresh_test_dir("sm02-fixed-dst");
        let probe_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let fixed_bind = probe_sock.local_addr().unwrap().to_string();
        drop(probe_sock);

        let src_mgr = NodeLifecycleManager::open_dir(
            &export_src_dir,
            "127.0.0.1:0",
            HardwarePostureTier::UnattestedSoftware,
        )
        .await
        .unwrap();
        let src_created = src_mgr
            .dispatch_ipc(
                WindowLabel::MainShell,
                "account_create",
                json!({ "handle": "imported_alice", "displayName": "Imported Alice" }),
            )
            .await
            .unwrap();
        let src_root = src_created["rootId"].as_str().unwrap().to_string();
        let exported = src_mgr
            .dispatch_ipc(
                WindowLabel::VaultAdmin,
                "account_backup_export",
                json!({ "passphrase": "fixed-port-import-passphrase!" }),
            )
            .await
            .unwrap();
        let backup_b64 = exported["backupBase64"].as_str().unwrap().to_string();

        let dst_mgr = NodeLifecycleManager::open_dir(
            &fixed_dst_dir,
            &fixed_bind,
            HardwarePostureTier::UnattestedSoftware,
        )
        .await
        .unwrap();
        assert_eq!(dst_mgr.active_runtime_id(), 0);
        let initial_created = dst_mgr
            .dispatch_ipc(
                WindowLabel::MainShell,
                "account_create",
                json!({ "handle": "initial_bob", "displayName": "Initial Bob" }),
            )
            .await
            .unwrap();
        let initial_root = initial_created["rootId"].as_str().unwrap().to_string();
        let rt_id_1 = dst_mgr.active_runtime_id();
        assert!(rt_id_1 > 0);
        assert_ne!(initial_root, src_root);

        let imported = dst_mgr
            .dispatch_ipc(
                WindowLabel::VaultAdmin,
                "account_backup_import",
                json!({
                    "passphrase": "fixed-port-import-passphrase!",
                    "backupBase64": backup_b64,
                }),
            )
            .await
            .expect("Active -> Active backup import on fixed UDP port must shut down old runtime cleanly");
        assert_eq!(imported["ok"], json!(true));
        assert_eq!(imported["rootId"], json!(src_root));
        let rt_id_2 = dst_mgr.active_runtime_id();
        assert!(rt_id_2 > rt_id_1, "runtime_id must advance monotonically across active backup import");
        let active_rt = dst_mgr.active_runtime().await.unwrap();
        assert_eq!(active_rt.live_mesh().local_addr().to_string(), fixed_bind);

        // 3. During an in-flight `account_recover` network probe, `mesh_update_endpoints` completes without stalling,
        //    while concurrent `account_create` is rejected single-flight!
        let probe_dir = fresh_test_dir("sm02-probe-concurrent");
        let probe_mgr = Arc::new(
            NodeLifecycleManager::open_dir(
                &probe_dir,
                "127.0.0.1:0",
                HardwarePostureTier::UnattestedSoftware,
            )
            .await
            .unwrap(),
        );
        let dummy_sec = crate::fabric::RecoverySecret::generate().unwrap();
        let dummy_code = RecoveryCode::encode_from_secret(&dummy_sec);
        let probe_mgr_bg = Arc::clone(&probe_mgr);
        let recover_task = tokio::spawn(async move {
            probe_mgr_bg
                .dispatch_ipc(
                    WindowLabel::VaultAdmin,
                    "account_recover",
                    json!({
                        "recoveryCode": dummy_code.as_str(),
                        "probeTimeoutMs": 900,
                        "probeIntervalMs": 200,
                    }),
                )
                .await
        });
        tokio::time::sleep(Duration::from_millis(80)).await;

        let t0 = std::time::Instant::now();
        let updated_ep = probe_mgr
            .dispatch_ipc(
                WindowLabel::MainShell,
                "mesh_update_endpoints",
                json!({ "relayAddrs": ["127.0.0.1:42911#liveupdate"] }),
            )
            .await
            .expect("mesh_update_endpoints must not stall behind in-flight recovery probe");
        assert!(
            t0.elapsed() < Duration::from_millis(350),
            "mesh_update_endpoints stalled for {:?}",
            t0.elapsed()
        );
        assert_eq!(updated_ep["homeRelayAddr"], json!("127.0.0.1:42911#liveupdate"));

        let concurrent_create = probe_mgr
            .dispatch_ipc(
                WindowLabel::MainShell,
                "account_create",
                json!({ "handle": "race_user", "displayName": "Race User" }),
            )
            .await;
        assert!(
            concurrent_create.is_err(),
            "concurrent account_create must be rejected while account_recover is in flight"
        );

        let rec_out = recover_task.await.unwrap().unwrap();
        assert_eq!(rec_out["ok"], json!(false));

        drop(active_rt);
        drop(dst_mgr);
        drop(src_mgr);
        drop(probe_mgr);
        let _ = std::fs::remove_dir_all(&export_src_dir);
        let _ = std::fs::remove_dir_all(&fixed_dst_dir);
        let _ = std::fs::remove_dir_all(&probe_dir);
    }
}
