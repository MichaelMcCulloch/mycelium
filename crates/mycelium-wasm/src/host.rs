// SPDX-License-Identifier: AGPL-3.0-or-later
//! Layer 6 `AppletHost`: Wasmtime v51 pooling allocator, background AOT `.cwasm`,
//! turn-bounded `EpochTickerGate` (`0` idle background timers), and single-AST Verus-verified
//! [`VerifiedAppletHostMachine`] & [`VerifiedTurnFuelMachine`].

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::time::Duration;

use mycelium_caps::{CapChainProof, CapControlLog, PeerRootId, RIGHT_READ, RIGHT_WRITE};
use mycelium_crypto::{keyed_mac, verify_keyed_mac};
use mycelium_data::{AttrTag, SpacetimeRelStore, StoredRelFact, VerifiedBlobStore};
use rand::{TryRng, rngs::SysRng};
use wasmtime::{
    Caller, Config, Engine, Extern, InstanceAllocationStrategy, Linker, Module,
    PoolingAllocationConfig, Store, StoreLimits, StoreLimitsBuilder, Trap,
    component::Component,
};

use crate::error::WasmError;
use crate::manifest::{
    AppletCapabilities, MAX_APPLET_MEMORY_MIB, SignedAppletBundle, encode_hex_32,
};
use crate::tariffs::validate_ui_viewmodel_diff;
use crate::verified_wasm::{
    HostCallIoPermit, HostCallKind, HostCallReject, HostRegistrationDecision,
    MAX_HOST_SELECTOR_BYTES, VerifiedAppletHostMachine, VerifiedTurnFuelMachine,
    admit_applet_package_kernel, admit_pool_slot_kernel, host_io_span_within_limit,
    is_valid_pool_params_kernel, scoped_host_call_authorized_kernel, ui_diff_len_within_limit,
};
pub use crate::verified_wasm::{
    EPOCH_DEADLINE_TICKS, EPOCH_TICK_MS, MAX_APPLET_BLOB_HANDLES, MAX_APPLET_PUBLISHED_GOSSIP,
    MAX_APPLET_UI_DIFFS, MAX_EPOCH_DEADLINE_MS, MAX_HOST_CALLS_PER_TURN, MAX_HOST_IO_BYTES,
    MAX_POOL_INSTANCES, MAX_REGISTERED_APPLETS, MAX_TABLE_SLOTS, MAX_UI_VIEWMODEL_DIFF_BYTES,
    TURN_FUEL_BUDGET,
};

/// Domain separation label for keyed BLAKE3 `.cwasm` AOT artifact authentication.
pub const AOT_MAC_DOMAIN: &[u8] = b"MYC-CWASM-AOT-V1";

const WASM_COMPONENT_MAGIC_VERSION: [u8; 4] = [0x0d, 0x00, 0x01, 0x00];

/// Resolve a manifest or guest 6NF attribute selector (`"42"` or named label like `"bio"`)
/// to a deterministic `AttrTag(u16)`.
#[must_use]
pub fn resolve_rel_attr_tag(attr_spec: &str) -> AttrTag {
    if let Ok(tag) = attr_spec.parse::<u16>() {
        return AttrTag(tag);
    }
    let digest = blake3::derive_key("mycelium-wasm-rel-attr-tag", attr_spec.as_bytes());
    AttrTag(u16::from_le_bytes([digest[0], digest[1]]))
}

/// Pure scalar check validating pooling allocator bounds.
#[must_use]
pub const fn is_valid_pool_params(
    active_instances: u32,
    memory_limit_mib: u32,
    table_slots: usize,
    epoch_deadline_ms: u64,
) -> bool {
    is_valid_pool_params_kernel(active_instances, memory_limit_mib, table_slots, epoch_deadline_ms)
}

/// Owned key lookup callback used inside `Store<AppletStoreState>`.
pub type StaticKeyLookup = Arc<dyn Fn(&PeerRootId) -> Option<(u8, Vec<u8>)> + Send + Sync>;

/// Registered media key & plaintext length for a `VerifiedBlobStore` object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifiedBlobHandle {
    pub k_media: [u8; 32],
    pub total_plaintext_len: u64,
}

/// Scoped gossip message emitted by an applet during a guest turn.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GossipPublishRecord {
    pub topic: String,
    pub payload: Vec<u8>,
}

/// Authenticated `.cwasm` AOT precompilation artifact produced by a background worker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrecompiledAotArtifact {
    pub applet_id: String,
    pub wasm_bao_root: [u8; 32],
    pub capabilities: AppletCapabilities,
    pub cwasm_bytes: Vec<u8>,
    pub cwasm_mac: [u8; 32],
}

#[derive(Clone)]
pub enum CompiledArtifact {
    CoreModule(Module),
    Component(Component),
}

#[derive(Clone)]
struct AppletRegistration {
    capabilities: AppletCapabilities,
    allowed_bao_roots: BTreeSet<[u8; 32]>,
    compiled: CompiledArtifact,
    cwasm_bytes: Arc<[u8]>,
    cwasm_mac: [u8; 32],
}

struct AppletRegistryState {
    entries: HashMap<[u8; 32], AppletRegistration>,
    fifo_order: VecDeque<[u8; 32]>,
    host_machine: VerifiedAppletHostMachine,
}

impl AppletRegistryState {
    fn new() -> Self {
        let host_machine = VerifiedAppletHostMachine::new();
        debug_assert!(host_machine.is_wf() && host_machine.active_instances() == 0);
        Self {
            entries: HashMap::with_capacity(MAX_REGISTERED_APPLETS),
            fifo_order: VecDeque::with_capacity(MAX_REGISTERED_APPLETS),
            host_machine,
        }
    }
}

/// Per-turn resources and capability authorization context injected into an applet's `Store`.
#[derive(Clone)]
pub struct AppletTurnResources {
    pub cap_proof: CapChainProof,
    pub cap_log: Arc<CapControlLog>,
    pub key_lookup: StaticKeyLookup,
    pub now_unix_s: u64,
    /// Optional scoped 6NF `SpacetimeRelStore` exposed read-only via `myc::rel_read_attr`.
    pub room_doc: Option<Arc<Mutex<SpacetimeRelStore>>>,
    pub blob_store: Option<Arc<Mutex<VerifiedBlobStore>>>,
    pub blob_handles: HashMap<[u8; 32], VerifiedBlobHandle>,
}

/// Execution telemetry & side-effect output from a completed applet turn.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppletTurnOutcome {
    pub return_code: i32,
    pub fuel_consumed: u64,
    pub fuel_remaining: u64,
    pub host_calls_executed: u64,
    pub host_fuel_charged: u64,
    pub published_gossip: Vec<GossipPublishRecord>,
    pub ui_diffs: Vec<serde_json::Value>,
}

/// Host state held inside each `wasmtime::Store<AppletStoreState>`.
pub struct AppletStoreState {
    limits: StoreLimits,
    capabilities: AppletCapabilities,
    allowed_bao_roots: BTreeSet<[u8; 32]>,
    cap_proof: CapChainProof,
    cap_log: Arc<CapControlLog>,
    key_lookup: StaticKeyLookup,
    now_unix_s: u64,
    rel_store: Option<Arc<Mutex<SpacetimeRelStore>>>,
    blob_store: Option<Arc<Mutex<VerifiedBlobStore>>>,
    blob_handles: HashMap<[u8; 32], VerifiedBlobHandle>,
    turn_fuel_machine: VerifiedTurnFuelMachine,
    published_gossip: Vec<GossipPublishRecord>,
    ui_diffs: Vec<serde_json::Value>,
}

enum TickerTask {
    Tokio(tokio::task::JoinHandle<()>),
    Thread(std::thread::JoinHandle<()>),
}

impl TickerTask {
    fn stop_nonblocking(self) {
        match self {
            Self::Tokio(jh) => jh.abort(),
            Self::Thread(th) => {
                if th.is_finished() {
                    let _ = th.join();
                }
            }
        }
    }

    fn stop_and_join(self) {
        match self {
            Self::Tokio(jh) => jh.abort(),
            Self::Thread(th) => {
                let _ = th.join();
            }
        }
    }
}

/// Turn-bounded epoch ticker gate (`0` background timers or threads when no turn is active).
struct EpochTickerGate {
    engine: Engine,
    active_instances: AtomicU32,
    shutdown: AtomicBool,
    generation: AtomicU64,
    tokio_wake: tokio::sync::Notify,
    thread_wake: (Mutex<()>, Condvar),
    epoch_ticks: AtomicU64,
    active_ticker: Mutex<Option<TickerTask>>,
}

impl EpochTickerGate {
    fn new(engine: Engine) -> Self {
        Self {
            engine,
            active_instances: AtomicU32::new(0),
            shutdown: AtomicBool::new(false),
            generation: AtomicU64::new(0),
            tokio_wake: tokio::sync::Notify::new(),
            thread_wake: (Mutex::new(()), Condvar::new()),
            epoch_ticks: AtomicU64::new(0),
            active_ticker: Mutex::new(None),
        }
    }

    fn wake_all(&self) {
        self.tokio_wake.notify_waiters();
        let (lock, cvar) = &self.thread_wake;
        let _guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        cvar.notify_all();
    }

    fn spawn_turn_ticker(self: &Arc<Self>) {
        if self.shutdown.load(Ordering::Acquire) {
            return;
        }
        let mut ticker_guard = self.active_ticker.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(prev) = ticker_guard.take() {
            prev.stop_nonblocking();
        }
        if self.shutdown.load(Ordering::Acquire)
            || self.active_instances.load(Ordering::Acquire) == 0
        {
            return;
        }
        let my_gen = self.generation.fetch_add(1, Ordering::AcqRel) + 1;
        let gate_for_tick = Arc::clone(self);
        let engine_for_tick = self.engine.clone();
        let task = if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let jh = handle.spawn(async move {
                loop {
                    let state_change = gate_for_tick.tokio_wake.notified();
                    tokio::pin!(state_change);
                    state_change.as_mut().enable();
                    if gate_for_tick.shutdown.load(Ordering::Acquire)
                        || gate_for_tick.generation.load(Ordering::Acquire) != my_gen
                        || gate_for_tick.active_instances.load(Ordering::Acquire) == 0
                    {
                        break;
                    }
                    if tokio::time::timeout(Duration::from_millis(EPOCH_TICK_MS), state_change)
                        .await
                        .is_err()
                        && !gate_for_tick.shutdown.load(Ordering::Acquire)
                        && gate_for_tick.generation.load(Ordering::Acquire) == my_gen
                        && gate_for_tick.active_instances.load(Ordering::Acquire) > 0
                    {
                        engine_for_tick.increment_epoch();
                        gate_for_tick.epoch_ticks.fetch_add(1, Ordering::AcqRel);
                    }
                }
            });
            TickerTask::Tokio(jh)
        } else {
            let th = std::thread::spawn(move || {
                let (lock, cvar) = &gate_for_tick.thread_wake;
                let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                loop {
                    if gate_for_tick.shutdown.load(Ordering::Acquire)
                        || gate_for_tick.generation.load(Ordering::Acquire) != my_gen
                        || gate_for_tick.active_instances.load(Ordering::Acquire) == 0
                    {
                        break;
                    }
                    let (next_guard, timeout_res) = cvar
                        .wait_timeout_while(
                            guard,
                            Duration::from_millis(EPOCH_TICK_MS),
                            |()| {
                                !gate_for_tick.shutdown.load(Ordering::Acquire)
                                    && gate_for_tick.generation.load(Ordering::Acquire) == my_gen
                                    && gate_for_tick.active_instances.load(Ordering::Acquire) > 0
                            },
                        )
                        .unwrap_or_else(|e| e.into_inner());
                    guard = next_guard;
                    if gate_for_tick.shutdown.load(Ordering::Acquire)
                        || gate_for_tick.generation.load(Ordering::Acquire) != my_gen
                        || gate_for_tick.active_instances.load(Ordering::Acquire) == 0
                    {
                        break;
                    }
                    if timeout_res.timed_out() {
                        engine_for_tick.increment_epoch();
                        gate_for_tick.epoch_ticks.fetch_add(1, Ordering::AcqRel);
                    }
                }
            });
            TickerTask::Thread(th)
        };
        *ticker_guard = Some(task);
    }

    fn stop_turn_ticker(&self) {
        self.generation.fetch_add(1, Ordering::AcqRel);
        self.wake_all();
        if let Ok(mut guard) = self.active_ticker.try_lock()
            && self.active_instances.load(Ordering::Acquire) == 0
            && let Some(prev) = guard.take()
        {
            prev.stop_nonblocking();
        }
    }
}

struct ActiveSlotGuard {
    gate: Arc<EpochTickerGate>,
}

impl ActiveSlotGuard {
    fn acquire(gate: Arc<EpochTickerGate>) -> Result<Self, WasmError> {
        let mut cur = gate.active_instances.load(Ordering::Acquire);
        loop {
            let Some(next) = admit_pool_slot_kernel(cur) else {
                return Err(WasmError::PoolCapacityExhausted {
                    max_instances: MAX_POOL_INSTANCES,
                });
            };
            match gate.active_instances.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    if cur == 0 {
                        gate.spawn_turn_ticker();
                    }
                    return Ok(Self { gate });
                }
                Err(actual) => cur = actual,
            }
        }
    }
}

impl Drop for ActiveSlotGuard {
    fn drop(&mut self) {
        let prev = self.gate.active_instances.fetch_sub(1, Ordering::AcqRel);
        if prev == 1 {
            self.gate.stop_turn_ticker();
        }
    }
}

/// Sandboxed Wasmtime runtime host enforcing Suite `0x01` signatures, Zero-WASI,
/// bounded `64`-applet registry capacity, and turn-bounded epoch deadlines.
pub struct AppletHost {
    engine: Engine,
    linker: Linker<AppletStoreState>,
    registry: Arc<RwLock<AppletRegistryState>>,
    ticker_gate: Arc<EpochTickerGate>,
    aot_hmac_key: [u8; 32],
}

impl AppletHost {
    /// Construct a new quiescent [`AppletHost`] (`0` background timers or threads spawned).
    pub fn new() -> Result<Self, WasmError> {
        let mut pooling_cfg = PoolingAllocationConfig::new();
        pooling_cfg
            .total_core_instances(MAX_POOL_INSTANCES)
            .total_component_instances(MAX_POOL_INSTANCES)
            .total_memories(MAX_POOL_INSTANCES)
            .total_tables(MAX_POOL_INSTANCES)
            .total_stacks(MAX_POOL_INSTANCES)
            .max_memories_per_module(1)
            .max_tables_per_module(1)
            .max_memory_size((MAX_APPLET_MEMORY_MIB as usize) * 1024 * 1024)
            .table_elements(MAX_TABLE_SLOTS);
        let mut config = Config::new();
        config.allocation_strategy(InstanceAllocationStrategy::Pooling(pooling_cfg));
        config.consume_fuel(true);
        config.epoch_interruption(true);
        config.wasm_component_model(true);
        let engine = Engine::new(&config).map_err(|e| WasmError::Wasmtime(e.to_string()))?;
        let linker = build_zero_wasi_linker(&engine)?;
        let aot_hmac_key = generate_aot_mac_key()?;
        let ticker_gate = Arc::new(EpochTickerGate::new(engine.clone()));
        Ok(Self {
            engine,
            linker,
            registry: Arc::new(RwLock::new(AppletRegistryState::new())),
            ticker_gate,
            aot_hmac_key,
        })
    }

    /// Return the current active pooled instance count (`0..=32`).
    #[must_use]
    pub fn active_instance_count(&self) -> u32 {
        self.ticker_gate.active_instances.load(Ordering::Acquire)
    }

    /// Return the bounded number of precompiled applets currently cached (`0..=64`).
    #[must_use]
    pub fn registered_applet_count(&self) -> usize {
        self.registry
            .read()
            .map(|guard| guard.host_machine.registered_applets())
            .unwrap_or(0)
    }

    /// Return the cumulative number of demand-gated Wasm epoch increments executed so far.
    #[must_use]
    pub fn epoch_tick_count(&self) -> u64 {
        self.ticker_gate.epoch_ticks.load(Ordering::Acquire)
    }

    /// Verify `bundle` (Zero-WASI manifest + Bao root + Suite `0x01` signature), precompile AOT
    /// `.cwasm`, mint a Law-III [`crate::verified_wasm::VerifiedAppletBundleWitness`], and register
    /// in the hard-capped `64`-slot `VerifiedAppletHostMachine`.
    pub async fn verify_and_precompile_aot(
        &self,
        bundle: &SignedAppletBundle,
    ) -> Result<PrecompiledAotArtifact, WasmError> {
        let verified = bundle.verify()?;
        let engine = self.engine.clone();
        let hmac_key = self.aot_hmac_key;
        let wasm_bytes = verified.wasm_bytes;
        let wasm_bao_root = verified.wasm_bao_root;
        let capabilities = verified.capabilities;
        let allowed_bao_roots = verified.allowed_bao_roots;
        let (cwasm_bytes, cwasm_mac, compiled) = tokio::task::spawn_blocking(move || {
            let is_component = wasm_bytes.len() >= 8
                && wasm_bytes[0..4] == *b"\0asm"
                && wasm_bytes[4..8] == WASM_COMPONENT_MAGIC_VERSION;
            if is_component {
                let cwasm_bytes = engine
                    .precompile_component(&wasm_bytes)
                    .map_err(|e| WasmError::Wasmtime(e.to_string()))?;
                let component = Component::new(&engine, &wasm_bytes)
                    .map_err(|e| WasmError::Wasmtime(e.to_string()))?;
                validate_component_imports_zero_wasi(&engine, &component)?;
                let mac = compute_aot_mac(&hmac_key, &wasm_bao_root, &cwasm_bytes);
                Ok::<_, WasmError>((cwasm_bytes, mac, CompiledArtifact::Component(component)))
            } else {
                let cwasm_bytes = engine
                    .precompile_module(&wasm_bytes)
                    .map_err(|e| WasmError::Wasmtime(e.to_string()))?;
                let module = Module::new(&engine, &wasm_bytes)
                    .map_err(|e| WasmError::Wasmtime(e.to_string()))?;
                validate_module_imports_zero_wasi(&module)?;
                let mac = compute_aot_mac(&hmac_key, &wasm_bao_root, &cwasm_bytes);
                Ok::<_, WasmError>((cwasm_bytes, mac, CompiledArtifact::CoreModule(module)))
            }
        })
        .await
        .map_err(|e| WasmError::TaskJoin(e.to_string()))??;

        let aot_mac_valid = verify_keyed_mac(
            &self.aot_hmac_key,
            &aot_mac_input(&wasm_bao_root, &cwasm_bytes),
            &cwasm_mac,
        );
        let witness = admit_applet_package_kernel(
            true,
            true,
            aot_mac_valid,
            false,
            capabilities.has_nonempty_identity(),
            capabilities.memory_mib,
        )
        .ok_or_else(|| WasmError::InvalidAotMac(encode_hex_32(&wasm_bao_root)))?;
        debug_assert_eq!(witness.memory_mib(), capabilities.memory_mib);

        let registration = AppletRegistration {
            capabilities: capabilities.clone(),
            allowed_bao_roots,
            compiled,
            cwasm_bytes: Arc::from(cwasm_bytes.as_slice()),
            cwasm_mac,
        };
        if let Ok(mut guard) = self.registry.write() {
            let already = guard.entries.contains_key(&wasm_bao_root);
            match guard.host_machine.register_applet(already, witness) {
                HostRegistrationDecision::ReplacedExisting => {
                    guard.entries.insert(wasm_bao_root, registration);
                }
                HostRegistrationDecision::InsertedNew => {
                    guard.fifo_order.push_back(wasm_bao_root);
                    guard.entries.insert(wasm_bao_root, registration);
                }
                HostRegistrationDecision::EvictedOldestAndInserted => {
                    while let Some(oldest_root) = guard.fifo_order.pop_front() {
                        if guard.entries.remove(&oldest_root).is_some() {
                            break;
                        }
                    }
                    guard.fifo_order.push_back(wasm_bao_root);
                    guard.entries.insert(wasm_bao_root, registration);
                }
            }
            debug_assert!(guard.host_machine.is_wf());
            debug_assert_eq!(guard.entries.len(), guard.host_machine.registered_applets());
        } else {
            return Err(WasmError::Wasmtime("applet registry lock poisoned".into()));
        }
        Ok(PrecompiledAotArtifact {
            applet_id: capabilities.applet_id.clone(),
            wasm_bao_root,
            capabilities,
            cwasm_bytes,
            cwasm_mac,
        })
    }

    /// Verify the keyed BLAKE3 authentication tag of a persisted `.cwasm` AOT artifact in constant time.
    #[must_use]
    pub fn verify_aot_artifact_mac(&self, artifact: &PrecompiledAotArtifact) -> bool {
        let msg = aot_mac_input(&artifact.wasm_bao_root, &artifact.cwasm_bytes);
        verify_keyed_mac(&self.aot_hmac_key, &msg, &artifact.cwasm_mac)
    }

    /// Check whether an applet identified by `wasm_bao_root` is precompiled and registered.
    #[must_use]
    pub fn is_registered(&self, wasm_bao_root: &[u8; 32]) -> bool {
        self.registry
            .read()
            .map(|guard| guard.entries.contains_key(wasm_bao_root))
            .unwrap_or(false)
    }

    fn verify_registration_mac(
        &self,
        wasm_bao_root: &[u8; 32],
        reg: &AppletRegistration,
    ) -> Result<(), WasmError> {
        let msg = aot_mac_input(wasm_bao_root, &reg.cwasm_bytes);
        if !verify_keyed_mac(&self.aot_hmac_key, &msg, &reg.cwasm_mac) {
            return Err(WasmError::InvalidAotMac(encode_hex_32(wasm_bao_root)));
        }
        Ok(())
    }

    /// Retrieve a clone of a precompiled [`wasmtime::component::Component`] if registered
    /// and its keyed `.cwasm` AOT MAC verifies cleanly.
    #[must_use]
    pub fn compiled_component(&self, wasm_bao_root: &[u8; 32]) -> Option<Component> {
        self.registry.read().ok().and_then(|guard| {
            let reg = guard.entries.get(wasm_bao_root)?;
            self.verify_registration_mac(wasm_bao_root, reg).ok()?;
            match &reg.compiled {
                CompiledArtifact::Component(c) => Some(c.clone()),
                CompiledArtifact::CoreModule(_) => None,
            }
        })
    }

    /// Instantiate a precompiled applet and invoke exported `entry_fn() -> i32` under
    /// [`VerifiedTurnFuelMachine`] (`Φ_0 = 10,000,000`) and turn-bounded epoch deadlines.
    pub fn invoke_turn(
        &self,
        wasm_bao_root: &[u8; 32],
        entry_fn: &str,
        resources: AppletTurnResources,
    ) -> Result<AppletTurnOutcome, WasmError> {
        let aot_mac_ok;
        let reg = {
            let guard = self
                .registry
                .read()
                .map_err(|_| WasmError::Wasmtime("applet registry lock poisoned".into()))?;
            let reg = guard
                .entries
                .get(wasm_bao_root)
                .cloned()
                .ok_or_else(|| WasmError::NotPrecompiled(encode_hex_32(wasm_bao_root)))?;
            aot_mac_ok = self.verify_registration_mac(wasm_bao_root, &reg).is_ok();
            if !guard.host_machine.admit_turn_invocation(
                aot_mac_ok,
                reg.capabilities.memory_mib,
                resources.blob_handles.len(),
            ) {
                if !aot_mac_ok {
                    return Err(WasmError::InvalidAotMac(encode_hex_32(wasm_bao_root)));
                }
                if resources.blob_handles.len() > MAX_APPLET_BLOB_HANDLES {
                    return Err(WasmError::CapacityExceeded {
                        collection: "blob_handles",
                        len: resources.blob_handles.len(),
                        max: MAX_APPLET_BLOB_HANDLES,
                    });
                }
                return Err(WasmError::MemoryLimitOutOfBounds {
                    requested_mib: reg.capabilities.memory_mib,
                    min_mib: crate::manifest::MIN_APPLET_MEMORY_MIB,
                    max_mib: MAX_APPLET_MEMORY_MIB,
                });
            }
            reg
        };

        let CompiledArtifact::CoreModule(module) = reg.compiled else {
            return Err(WasmError::Wasmtime(
                "direct core entry invocation requires a core Wasm module".into(),
            ));
        };
        let turn_fuel_machine = VerifiedTurnFuelMachine::try_new(
            resources.blob_handles.len(),
            reg.capabilities.allow_ui_viewmodel_diff,
        )
        .ok_or(WasmError::CapacityExceeded {
            collection: "blob_handles",
            len: resources.blob_handles.len(),
            max: MAX_APPLET_BLOB_HANDLES,
        })?;
        debug_assert!(turn_fuel_machine.is_wf());

        let _slot = ActiveSlotGuard::acquire(Arc::clone(&self.ticker_gate))?;
        let memory_bytes = (reg.capabilities.memory_mib as usize)
            .checked_mul(1024 * 1024)
            .ok_or(WasmError::FuelOverflow)?;
        let limits = StoreLimitsBuilder::new()
            .memory_size(memory_bytes)
            .table_elements(MAX_TABLE_SLOTS)
            .instances(1)
            .memories(1)
            .tables(1)
            .trap_on_grow_failure(true)
            .build();
        let initial_fuel = turn_fuel_machine.remaining_fuel();
        let state = AppletStoreState {
            limits,
            capabilities: reg.capabilities,
            allowed_bao_roots: reg.allowed_bao_roots,
            cap_proof: resources.cap_proof,
            cap_log: resources.cap_log,
            key_lookup: resources.key_lookup,
            now_unix_s: resources.now_unix_s,
            rel_store: resources.room_doc,
            blob_store: resources.blob_store,
            blob_handles: resources.blob_handles,
            turn_fuel_machine,
            published_gossip: Vec::new(),
            ui_diffs: Vec::new(),
        };
        let mut store = Store::new(&self.engine, state);
        store.limiter(|s| &mut s.limits);
        store
            .set_fuel(initial_fuel)
            .map_err(|e| WasmError::Wasmtime(e.to_string()))?;
        store.set_epoch_deadline(EPOCH_DEADLINE_TICKS);
        let instance = self
            .linker
            .instantiate(&mut store, &module)
            .map_err(map_wasmtime_error)?;
        let func = instance
            .get_typed_func::<(), i32>(&mut store, entry_fn)
            .map_err(|e| WasmError::Wasmtime(e.to_string()))?;
        let return_code = func.call(&mut store, ()).map_err(map_wasmtime_error)?;
        let fuel_remaining = store
            .get_fuel()
            .map_err(|e| WasmError::Wasmtime(e.to_string()))?;
        let fuel_consumed = TURN_FUEL_BUDGET.saturating_sub(fuel_remaining);
        let final_state = store.into_data();
        debug_assert!(final_state.turn_fuel_machine.is_wf());
        debug_assert_eq!(
            final_state.published_gossip.len(),
            final_state.turn_fuel_machine.published_gossip_count()
        );
        debug_assert_eq!(
            final_state.ui_diffs.len(),
            final_state.turn_fuel_machine.ui_diffs_count()
        );
        Ok(AppletTurnOutcome {
            return_code,
            fuel_consumed,
            fuel_remaining,
            host_calls_executed: final_state.turn_fuel_machine.calls_used(),
            host_fuel_charged: final_state.turn_fuel_machine.host_fuel_charged(),
            published_gossip: final_state.published_gossip,
            ui_diffs: final_state.ui_diffs,
        })
    }
}

impl Drop for AppletHost {
    fn drop(&mut self) {
        self.ticker_gate.shutdown.store(true, Ordering::Release);
        self.ticker_gate.generation.fetch_add(1, Ordering::AcqRel);
        self.ticker_gate.wake_all();
        if let Ok(mut guard) = self.ticker_gate.active_ticker.lock()
            && let Some(task) = guard.take()
        {
            task.stop_and_join();
        }
    }
}

fn generate_aot_mac_key() -> Result<[u8; 32], WasmError> {
    let mut key = [0u8; 32];
    SysRng
        .try_fill_bytes(&mut key)
        .map_err(|_| mycelium_crypto::CryptoError::RngFailure)?;
    Ok(key)
}

fn aot_mac_input(bao_root: &[u8; 32], cwasm_bytes: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(AOT_MAC_DOMAIN.len() + 32 + cwasm_bytes.len());
    msg.extend_from_slice(AOT_MAC_DOMAIN);
    msg.extend_from_slice(bao_root);
    msg.extend_from_slice(cwasm_bytes);
    msg
}

fn compute_aot_mac(key: &[u8; 32], bao_root: &[u8; 32], cwasm_bytes: &[u8]) -> [u8; 32] {
    keyed_mac(key, &aot_mac_input(bao_root, cwasm_bytes))
}

const ALLOWED_MYC_IMPORTS: &[&str] = &[
    "mem_copy_check",
    "blake3_hash",
    "rel_read_attr",
    "bao_read_verified",
    "gossip_publish",
    "emit_ui_diff",
];

fn validate_module_imports_zero_wasi(module: &Module) -> Result<(), WasmError> {
    for import in module.imports() {
        if import.module() != "myc" {
            return Err(WasmError::AmbientAuthorityForbidden(format!(
                "non-myc import '{}::{}'",
                import.module(),
                import.name()
            )));
        }
        if !ALLOWED_MYC_IMPORTS.contains(&import.name()) {
            return Err(WasmError::AmbientAuthorityForbidden(format!(
                "undeclared myc import 'myc::{}'",
                import.name()
            )));
        }
    }
    Ok(())
}

fn validate_component_imports_zero_wasi(
    engine: &Engine,
    component: &Component,
) -> Result<(), WasmError> {
    use wasmtime::component::types::ComponentItem;

    for (import_name, item) in component.component_type().imports(engine) {
        if import_name != "myc" && !import_name.starts_with("myc:") {
            return Err(WasmError::AmbientAuthorityForbidden(format!(
                "non-myc component import '{import_name}'"
            )));
        }
        match item.ty {
            ComponentItem::ComponentFunc(_) => {
                let fn_name = import_name
                    .rsplit_once([':', '/'])
                    .map_or(import_name, |(_, tail)| tail);
                if !ALLOWED_MYC_IMPORTS.contains(&fn_name) {
                    return Err(WasmError::AmbientAuthorityForbidden(format!(
                        "undeclared myc component function import '{import_name}'"
                    )));
                }
            }
            ComponentItem::ComponentInstance(inst_ty) => {
                for (export_name, export_item) in inst_ty.exports(engine) {
                    if !matches!(export_item.ty, ComponentItem::ComponentFunc(_))
                        || !ALLOWED_MYC_IMPORTS.contains(&export_name)
                    {
                        return Err(WasmError::AmbientAuthorityForbidden(format!(
                            "undeclared myc component instance import '{import_name}::{export_name}'"
                        )));
                    }
                }
            }
            _ => {
                return Err(WasmError::AmbientAuthorityForbidden(format!(
                    "unsupported component import item '{import_name}'"
                )));
            }
        }
    }
    Ok(())
}

fn map_wasmtime_error(err: wasmtime::Error) -> WasmError {
    if let Some(wasm_err) = err.downcast_ref::<WasmError>() {
        return match wasm_err {
            WasmError::OutOfFuel {
                remaining,
                required,
            } => WasmError::OutOfFuel {
                remaining: *remaining,
                required: *required,
            },
            WasmError::FuelOverflow => WasmError::FuelOverflow,
            WasmError::UnauthorizedRelAttr(c) => WasmError::UnauthorizedRelAttr(c.clone()),
            WasmError::UnauthorizedBaoRoot(r) => WasmError::UnauthorizedBaoRoot(r.clone()),
            WasmError::UnauthorizedGossipTopic(t) => WasmError::UnauthorizedGossipTopic(t.clone()),
            WasmError::UiDiffNotAllowed => WasmError::UiDiffNotAllowed,
            WasmError::UiDiffTooLarge { len, max } => WasmError::UiDiffTooLarge {
                len: *len,
                max: *max,
            },
            WasmError::UiDiffInvalidJson(m) => WasmError::UiDiffInvalidJson(m.clone()),
            WasmError::UiDiffForbiddenContent(tag) => WasmError::UiDiffForbiddenContent(tag),
            WasmError::CapabilityDenied(m) => WasmError::CapabilityDenied(m.clone()),
            WasmError::GuestMemoryOutOfBounds { ptr, len, mem_size } => {
                WasmError::GuestMemoryOutOfBounds {
                    ptr: *ptr,
                    len: *len,
                    mem_size: *mem_size,
                }
            }
            WasmError::BufferTooSmall { needed, capacity } => WasmError::BufferTooSmall {
                needed: *needed,
                capacity: *capacity,
            },
            WasmError::AmbientAuthorityForbidden(m) => {
                WasmError::AmbientAuthorityForbidden(m.clone())
            }
            WasmError::InvalidAotMac(r) => WasmError::InvalidAotMac(r.clone()),
            WasmError::HostCallLimitExceeded { max_calls } => WasmError::HostCallLimitExceeded {
                max_calls: *max_calls,
            },
            WasmError::CapacityExceeded {
                collection,
                len,
                max,
            } => WasmError::CapacityExceeded {
                collection,
                len: *len,
                max: *max,
            },
            other => WasmError::Wasmtime(other.to_string()),
        };
    }
    if let Some(trap) = err.downcast_ref::<Trap>() {
        match trap {
            Trap::OutOfFuel => {
                return WasmError::OutOfFuel {
                    remaining: 0,
                    required: 1,
                };
            }
            Trap::Interrupt => return WasmError::EpochDeadlineExceeded,
            _ => {}
        }
    }
    WasmError::Wasmtime(err.to_string())
}

fn map_host_call_reject(rej: HostCallReject, io_bytes: usize) -> WasmError {
    match rej {
        HostCallReject::HostCallLimitExceeded => WasmError::HostCallLimitExceeded {
            max_calls: MAX_HOST_CALLS_PER_TURN,
        },
        HostCallReject::IoSpanOutOfBounds => WasmError::GuestMemoryOutOfBounds {
            ptr: 0,
            len: io_bytes as u32,
            mem_size: MAX_HOST_IO_BYTES,
        },
        HostCallReject::UiDiffTooLarge => WasmError::UiDiffTooLarge {
            len: io_bytes,
            max: MAX_UI_VIEWMODEL_DIFF_BYTES,
        },
        HostCallReject::UiDiffNotAllowed => WasmError::UiDiffNotAllowed,
        HostCallReject::ManifestOrCapDenied => {
            WasmError::CapabilityDenied("host call denied by manifest or capability gate".into())
        }
        HostCallReject::GossipCapacityExceeded => WasmError::CapacityExceeded {
            collection: "published_gossip",
            len: MAX_APPLET_PUBLISHED_GOSSIP + 1,
            max: MAX_APPLET_PUBLISHED_GOSSIP,
        },
        HostCallReject::UiDiffCapacityExceeded => WasmError::CapacityExceeded {
            collection: "ui_diffs",
            len: MAX_APPLET_UI_DIFFS + 1,
            max: MAX_APPLET_UI_DIFFS,
        },
        HostCallReject::FuelOverflow => WasmError::FuelOverflow,
        HostCallReject::OutOfFuel(remaining, required) => WasmError::OutOfFuel {
            remaining,
            required,
        },
    }
}

fn step_turn_host_call(
    caller: &mut Caller<'_, AppletStoreState>,
    call_kind: HostCallKind,
    io_bytes: usize,
    aux_units: u64,
    manifest_scope_permitted: bool,
) -> Result<HostCallIoPermit, wasmtime::Error> {
    let wasm_fuel = caller
        .get_fuel()
        .map_err(|e| wasmtime::Error::new(WasmError::Wasmtime(e.to_string())))?;
    let res = caller.data_mut().turn_fuel_machine.step_host_call(
        wasm_fuel,
        call_kind,
        io_bytes,
        aux_units,
        manifest_scope_permitted,
    );
    let next_fuel = caller.data().turn_fuel_machine.remaining_fuel();
    caller
        .set_fuel(next_fuel)
        .map_err(|e| wasmtime::Error::new(WasmError::Wasmtime(e.to_string())))?;
    let permit = res.map_err(|rej| wasmtime::Error::new(map_host_call_reject(rej, io_bytes)))?;
    debug_assert_eq!(permit.call_kind(), call_kind);
    debug_assert!(permit.tariff_charged() >= crate::verified_wasm::MIN_HOST_CALL_TARIFF);
    debug_assert_eq!(permit.authorized_io_bytes(), io_bytes);
    Ok(permit)
}

fn commit_turn_host_permit(
    caller: &mut Caller<'_, AppletStoreState>,
    permit: HostCallIoPermit,
    manifest_permits_call: bool,
    cap_chain_authorized_at_epoch: bool,
    has_required_right: bool,
) -> Result<usize, wasmtime::Error> {
    let io_bytes = permit.authorized_io_bytes();
    caller
        .data_mut()
        .turn_fuel_machine
        .commit_io_permit(
            permit,
            manifest_permits_call,
            cap_chain_authorized_at_epoch,
            has_required_right,
        )
        .map_err(|rej| wasmtime::Error::new(map_host_call_reject(rej, io_bytes)))
}

fn checked_guest_span(ptr: i32, len: i32, max_len: usize) -> Result<(usize, usize), wasmtime::Error> {
    let ptr_u = usize::try_from(ptr).map_err(|_| {
        wasmtime::Error::new(WasmError::GuestMemoryOutOfBounds {
            ptr: ptr as u32,
            len: len as u32,
            mem_size: 0,
        })
    })?;
    let len_u = usize::try_from(len).map_err(|_| {
        wasmtime::Error::new(WasmError::GuestMemoryOutOfBounds {
            ptr: ptr as u32,
            len: len as u32,
            mem_size: 0,
        })
    })?;
    if !host_io_span_within_limit(len_u, max_len) {
        return Err(wasmtime::Error::new(WasmError::GuestMemoryOutOfBounds {
            ptr: ptr as u32,
            len: len as u32,
            mem_size: max_len,
        }));
    }
    Ok((ptr_u, len_u))
}

fn guest_memory_read(
    caller: &mut Caller<'_, AppletStoreState>,
    ptr: usize,
    len: usize,
) -> Result<Vec<u8>, wasmtime::Error> {
    let memory = caller
        .get_export("memory")
        .and_then(Extern::into_memory)
        .ok_or_else(|| wasmtime::Error::new(WasmError::Wasmtime("missing guest memory".into())))?;
    let mem_size = memory.data_size(&*caller);
    let end = ptr.checked_add(len).ok_or_else(|| {
        wasmtime::Error::new(WasmError::GuestMemoryOutOfBounds {
            ptr: ptr as u32,
            len: len as u32,
            mem_size,
        })
    })?;
    if end > mem_size {
        return Err(wasmtime::Error::new(WasmError::GuestMemoryOutOfBounds {
            ptr: ptr as u32,
            len: len as u32,
            mem_size,
        }));
    }
    let mut buf = vec![0u8; len];
    memory.read(&*caller, ptr, &mut buf).map_err(|_| {
        wasmtime::Error::new(WasmError::GuestMemoryOutOfBounds {
            ptr: ptr as u32,
            len: len as u32,
            mem_size,
        })
    })?;
    Ok(buf)
}

fn guest_memory_write(
    caller: &mut Caller<'_, AppletStoreState>,
    ptr: usize,
    bytes: &[u8],
) -> Result<(), wasmtime::Error> {
    let memory = caller
        .get_export("memory")
        .and_then(Extern::into_memory)
        .ok_or_else(|| wasmtime::Error::new(WasmError::Wasmtime("missing guest memory".into())))?;
    let mem_size = memory.data_size(&*caller);
    let end = ptr.checked_add(bytes.len()).ok_or_else(|| {
        wasmtime::Error::new(WasmError::GuestMemoryOutOfBounds {
            ptr: ptr as u32,
            len: bytes.len() as u32,
            mem_size,
        })
    })?;
    if end > mem_size {
        return Err(wasmtime::Error::new(WasmError::GuestMemoryOutOfBounds {
            ptr: ptr as u32,
            len: bytes.len() as u32,
            mem_size,
        }));
    }
    memory.write(&mut *caller, ptr, bytes).map_err(|_| {
        wasmtime::Error::new(WasmError::GuestMemoryOutOfBounds {
            ptr: ptr as u32,
            len: bytes.len() as u32,
            mem_size,
        })
    })
}

fn verify_caller_capability(
    state: &AppletStoreState,
    required_right: u16,
    manifest_permits: bool,
) -> Result<(), wasmtime::Error> {
    let lookup_ref = state.key_lookup.as_ref();
    let effective = state
        .cap_proof
        .verify_against_log(&state.cap_log, lookup_ref, state.now_unix_s)
        .map_err(|e| wasmtime::Error::new(WasmError::CapabilityDenied(e.to_string())))?;
    let has_right = (effective & required_right) == required_right;
    if !scoped_host_call_authorized_kernel(manifest_permits, true, has_right) {
        return Err(wasmtime::Error::new(WasmError::CapabilityDenied(format!(
            "missing required right mask 0x{required_right:04x} (effective=0x{effective:04x})"
        ))));
    }
    Ok(())
}

fn count_json_nodes(v: &serde_json::Value) -> u64 {
    match v {
        serde_json::Value::Array(items) => {
            1u64.saturating_add(items.iter().map(count_json_nodes).sum::<u64>())
        }
        serde_json::Value::Object(map) => {
            1u64.saturating_add(map.values().map(count_json_nodes).sum::<u64>())
        }
        _ => 1,
    }
}

fn werr<E: Into<WasmError>>(err: E) -> wasmtime::Error {
    wasmtime::Error::new(err.into())
}

fn we_msg(msg: impl Into<String>) -> wasmtime::Error {
    wasmtime::Error::new(WasmError::Wasmtime(msg.into()))
}

fn read_guest_utf8(
    caller: &mut Caller<'_, AppletStoreState>,
    ptr: usize,
    len: usize,
) -> wasmtime::Result<String> {
    String::from_utf8(guest_memory_read(caller, ptr, len)?)
        .map_err(|e| werr(WasmError::InvalidManifest(e.to_string())))
}

fn rel_fact_to_json(fact: &StoredRelFact) -> serde_json::Value {
    let value = fact
        .decode_value::<serde_json::Value>()
        .unwrap_or_else(|_| serde_json::Value::String(hex::encode(&fact.value_bytes)));
    serde_json::json!({
        "scope_id_hex": encode_hex_32(&fact.scope_id),
        "record_id_hex": encode_hex_32(&fact.record_id),
        "primary_entity_hex": encode_hex_32(&fact.primary_entity),
        "attr": fact.attr.0,
        "author_root_hex": encode_hex_32(&fact.author_root),
        "hlc_ms": fact.hlc_ms,
        "hlc_logical": fact.hlc_logical,
        "scalar_u64": fact.scalar_u64,
        "value": value,
    })
}

fn build_zero_wasi_linker(engine: &Engine) -> Result<Linker<AppletStoreState>, WasmError> {
    let mut linker: Linker<AppletStoreState> = Linker::new(engine);
    linker
        .func_wrap(
            "myc",
            "mem_copy_check",
            |mut caller: Caller<'_, AppletStoreState>, ptr: i32, len: i32| -> wasmtime::Result<i32> {
                let (ptr_u, len_u) = checked_guest_span(ptr, len, MAX_HOST_IO_BYTES)?;
                let permit = step_turn_host_call(
                    &mut caller,
                    HostCallKind::MemCopyCheck,
                    len_u,
                    0,
                    true,
                )?;
                let io_len = commit_turn_host_permit(&mut caller, permit, true, true, true)?;
                let _ = guest_memory_read(&mut caller, ptr_u, io_len)?;
                Ok(0)
            },
        )
        .map_err(|e| WasmError::Wasmtime(e.to_string()))?;

    linker
        .func_wrap(
            "myc",
            "blake3_hash",
            |mut caller: Caller<'_, AppletStoreState>,
             ptr: i32,
             len: i32,
             out_ptr: i32|
             -> wasmtime::Result<i32> {
                let (ptr_u, len_u) = checked_guest_span(ptr, len, MAX_HOST_IO_BYTES)?;
                let (out_u, _) = checked_guest_span(out_ptr, 32, 32)?;
                let permit = step_turn_host_call(
                    &mut caller,
                    HostCallKind::Blake3Hash,
                    len_u,
                    0,
                    true,
                )?;
                let io_len = commit_turn_host_permit(&mut caller, permit, true, true, true)?;
                let data = guest_memory_read(&mut caller, ptr_u, io_len)?;
                guest_memory_write(&mut caller, out_u, blake3::hash(&data).as_bytes())?;
                Ok(0)
            },
        )
        .map_err(|e| WasmError::Wasmtime(e.to_string()))?;

    linker
        .func_wrap(
            "myc",
            "rel_read_attr",
            |mut caller: Caller<'_, AppletStoreState>,
             attr_ptr: i32,
             attr_len: i32,
             out_ptr: i32,
             out_cap: i32|
             -> wasmtime::Result<i32> {
                let (attr_u, attr_len_u) =
                    checked_guest_span(attr_ptr, attr_len, MAX_HOST_SELECTOR_BYTES)?;
                let (out_u, out_cap_u) = checked_guest_span(out_ptr, out_cap, MAX_HOST_IO_BYTES)?;
                let sel_permit = step_turn_host_call(
                    &mut caller,
                    HostCallKind::RelReadSelector,
                    attr_len_u,
                    0,
                    true,
                )?;
                let sel_len = commit_turn_host_permit(&mut caller, sel_permit, true, true, true)?;
                let attr_spec = read_guest_utf8(&mut caller, attr_u, sel_len)?;
                let manifest_ok = caller
                    .data()
                    .capabilities
                    .allowed_rel_attrs
                    .iter()
                    .any(|a| a == &attr_spec);
                if !manifest_ok {
                    return Err(werr(WasmError::UnauthorizedRelAttr(attr_spec)));
                }
                verify_caller_capability(caller.data(), RIGHT_READ, manifest_ok)?;
                let store_arc = caller
                    .data()
                    .rel_store
                    .as_ref()
                    .cloned()
                    .ok_or_else(|| {
                        werr(WasmError::CapabilityDenied("no SpacetimeRelStore attached".into()))
                    })?;
                let attr_tag = resolve_rel_attr_tag(&attr_spec);
                let (nodes, json_bytes) = {
                    let guard = store_arc
                        .lock()
                        .map_err(|_| we_msg("SpacetimeRelStore lock poisoned"))?;
                    let facts: Vec<serde_json::Value> = guard
                        .attr_facts(attr_tag)
                        .into_iter()
                        .map(rel_fact_to_json)
                        .collect();
                    let json_val = serde_json::Value::Array(facts);
                    (
                        count_json_nodes(&json_val),
                        serde_json::to_vec(&json_val).map_err(|e| we_msg(e.to_string()))?,
                    )
                };
                let write_span = json_bytes.len().min(out_cap_u);
                let read_permit = step_turn_host_call(
                    &mut caller,
                    HostCallKind::RelReadNodes,
                    write_span,
                    nodes,
                    manifest_ok,
                )?;
                if json_bytes.len() > out_cap_u {
                    return Err(werr(WasmError::BufferTooSmall {
                        needed: json_bytes.len(),
                        capacity: out_cap_u,
                    }));
                }
                let authorized_len =
                    commit_turn_host_permit(&mut caller, read_permit, manifest_ok, true, true)?;
                guest_memory_write(&mut caller, out_u, &json_bytes[..authorized_len])?;
                Ok(authorized_len as i32)
            },
        )
        .map_err(|e| WasmError::Wasmtime(e.to_string()))?;

    linker
        .func_wrap(
            "myc",
            "bao_read_verified",
            |mut caller: Caller<'_, AppletStoreState>,
             root_ptr: i32,
             offset: i64,
             len: i32,
             out_ptr: i32|
             -> wasmtime::Result<i32> {
                let (root_u, _) = checked_guest_span(root_ptr, 32, 32)?;
                let (out_u, len_u) = checked_guest_span(out_ptr, len, MAX_HOST_IO_BYTES)?;
                let offset_u = u64::try_from(offset)
                    .map_err(|_| werr(WasmError::CapabilityDenied("negative Bao offset".into())))?;
                let permit = step_turn_host_call(
                    &mut caller,
                    HostCallKind::BaoReadVerified,
                    len_u,
                    0,
                    true,
                )?;
                let bao_root: [u8; 32] = guest_memory_read(&mut caller, root_u, 32)?
                    .try_into()
                    .map_err(|_| we_msg("root len"))?;
                let manifest_ok = caller.data().allowed_bao_roots.contains(&bao_root);
                if !manifest_ok {
                    return Err(werr(WasmError::UnauthorizedBaoRoot(encode_hex_32(&bao_root))));
                }
                verify_caller_capability(caller.data(), RIGHT_READ, manifest_ok)?;
                let authorized_len =
                    commit_turn_host_permit(&mut caller, permit, manifest_ok, true, true)?;
                let handle = caller
                    .data()
                    .blob_handles
                    .get(&bao_root)
                    .copied()
                    .ok_or_else(|| {
                        werr(WasmError::CapabilityDenied(format!(
                            "missing media handle {}",
                            encode_hex_32(&bao_root)
                        )))
                    })?;
                let store_arc = caller
                    .data()
                    .blob_store
                    .as_ref()
                    .cloned()
                    .ok_or_else(|| {
                        werr(WasmError::CapabilityDenied("no VerifiedBlobStore attached".into()))
                    })?;
                let pt_end = offset_u
                    .checked_add(authorized_len as u64)
                    .ok_or_else(|| werr(WasmError::FuelOverflow))?;
                let slice = store_arc
                    .lock()
                    .map_err(|_| we_msg("VerifiedBlobStore lock poisoned"))?
                    .read_verified_media_slice(
                        &bao_root,
                        &handle.k_media,
                        handle.total_plaintext_len,
                        offset_u,
                        pt_end,
                    )
                    .map_err(werr)?;
                guest_memory_write(&mut caller, out_u, &slice)?;
                Ok(slice.len() as i32)
            },
        )
        .map_err(|e| WasmError::Wasmtime(e.to_string()))?;

    linker
        .func_wrap(
            "myc",
            "gossip_publish",
            |mut caller: Caller<'_, AppletStoreState>,
             topic_ptr: i32,
             topic_len: i32,
             payload_ptr: i32,
             payload_len: i32|
             -> wasmtime::Result<i32> {
                let (topic_u, topic_len_u) =
                    checked_guest_span(topic_ptr, topic_len, MAX_HOST_SELECTOR_BYTES)?;
                let (payload_u, payload_len_u) =
                    checked_guest_span(payload_ptr, payload_len, MAX_HOST_IO_BYTES)?;
                let permit = step_turn_host_call(
                    &mut caller,
                    HostCallKind::GossipPublish,
                    payload_len_u,
                    topic_len_u as u64,
                    true,
                )?;
                let topic = read_guest_utf8(&mut caller, topic_u, topic_len_u)?;
                let manifest_ok = caller
                    .data()
                    .capabilities
                    .allowed_gossip_subtopics
                    .iter()
                    .any(|t| t == &topic);
                if !manifest_ok {
                    return Err(werr(WasmError::UnauthorizedGossipTopic(topic)));
                }
                verify_caller_capability(caller.data(), RIGHT_WRITE, manifest_ok)?;
                let authorized_len =
                    commit_turn_host_permit(&mut caller, permit, manifest_ok, true, true)?;
                let payload = guest_memory_read(&mut caller, payload_u, authorized_len)?;
                caller
                    .data_mut()
                    .published_gossip
                    .push(GossipPublishRecord { topic, payload });
                Ok(0)
            },
        )
        .map_err(|e| WasmError::Wasmtime(e.to_string()))?;

    linker
        .func_wrap(
            "myc",
            "emit_ui_diff",
            |mut caller: Caller<'_, AppletStoreState>,
             json_ptr: i32,
             json_len: i32|
             -> wasmtime::Result<i32> {
                let oob = || {
                    werr(WasmError::GuestMemoryOutOfBounds {
                        ptr: json_ptr as u32,
                        len: json_len as u32,
                        mem_size: 0,
                    })
                };
                let (ptr_u, len_u) = (
                    usize::try_from(json_ptr).map_err(|_| oob())?,
                    usize::try_from(json_len).map_err(|_| oob())?,
                );
                if !ui_diff_len_within_limit(len_u) {
                    let _ = step_turn_host_call(
                        &mut caller,
                        HostCallKind::EmitUiDiffOversizePenalty,
                        0,
                        0,
                        true,
                    )?;
                    return Err(werr(WasmError::UiDiffTooLarge {
                        len: len_u,
                        max: MAX_UI_VIEWMODEL_DIFF_BYTES,
                    }));
                }
                let allow_ui = caller.data().capabilities.allow_ui_viewmodel_diff;
                let permit = step_turn_host_call(
                    &mut caller,
                    HostCallKind::EmitUiDiff,
                    len_u,
                    0,
                    allow_ui,
                )?;
                let json_bytes = guest_memory_read(&mut caller, ptr_u, permit.authorized_io_bytes())?;
                let parsed = validate_ui_viewmodel_diff(&json_bytes).map_err(werr)?;
                let _ = commit_turn_host_permit(&mut caller, permit, allow_ui, true, true)?;
                caller.data_mut().ui_diffs.push(parsed);
                Ok(0)
            },
        )
        .map_err(|e| WasmError::Wasmtime(e.to_string()))?;
    Ok(linker)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aot_mac_key_is_randomized_and_rejects_tampered_artifacts() {
        let host_a = AppletHost::new().unwrap();
        let host_b = AppletHost::new().unwrap();
        assert_ne!(host_a.aot_hmac_key, host_b.aot_hmac_key);
        let wasm_bao_root = [0xABu8; 32];
        let cwasm_bytes = b"precompiled-cwasm-payload".to_vec();
        let cwasm_mac = compute_aot_mac(&host_a.aot_hmac_key, &wasm_bao_root, &cwasm_bytes);
        let artifact = PrecompiledAotArtifact {
            applet_id: "org.mycelium.test".into(),
            wasm_bao_root,
            capabilities: AppletCapabilities {
                applet_id: "org.mycelium.test".into(),
                name: "Test".into(),
                version: "0.1.0".into(),
                memory_mib: 16,
                allowed_rel_attrs: Vec::new(),
                allowed_bao_roots_hex: Vec::new(),
                allowed_gossip_subtopics: Vec::new(),
                allow_ui_viewmodel_diff: false,
            },
            cwasm_bytes,
            cwasm_mac,
        };
        assert!(host_a.verify_aot_artifact_mac(&artifact));
        assert!(!host_b.verify_aot_artifact_mac(&artifact));

        let mut bad_bytes = artifact.clone();
        bad_bytes.cwasm_bytes[0] ^= 0x01;
        assert!(!host_a.verify_aot_artifact_mac(&bad_bytes));

        let mut bad_root = artifact.clone();
        bad_root.wasm_bao_root[0] ^= 0x80;
        assert!(!host_a.verify_aot_artifact_mac(&bad_root));

        let mut bad_mac = artifact.clone();
        bad_mac.cwasm_mac[31] ^= 0x01;
        assert!(!host_a.verify_aot_artifact_mac(&bad_mac));

        let mut truncated = artifact;
        truncated.cwasm_bytes.pop();
        assert!(!host_a.verify_aot_artifact_mac(&truncated));
    }

    #[test]
    fn demand_gated_epoch_ticker_stays_zero_when_idle_and_ticks_while_active_thread() {
        let host = AppletHost::new().unwrap();
        assert_eq!(host.active_instance_count(), 0);
        assert_eq!(host.epoch_tick_count(), 0);
        assert!(
            host.ticker_gate.active_ticker.lock().unwrap().is_none(),
            "idle AppletHost must hold 0 background ticker threads"
        );

        // Idle for 5 * EPOCH_TICK_MS -> strictly 0 wakeups / 0 epoch increments.
        std::thread::sleep(Duration::from_millis(5 * EPOCH_TICK_MS));
        assert_eq!(host.epoch_tick_count(), 0);

        // Acquire an active slot (0 -> 1) -> turn-bounded ticker spawns and ticks every 10 ms.
        {
            let _slot = ActiveSlotGuard::acquire(Arc::clone(&host.ticker_gate)).unwrap();
            assert_eq!(host.active_instance_count(), 1);
            std::thread::sleep(Duration::from_millis(35));
            assert!(
                host.epoch_tick_count() >= 2,
                "expected epoch increments while active, got {}",
                host.epoch_tick_count()
            );
        }

        // After 1 -> 0 drop, turn-bounded ticker terminates with 0 further ticks.
        assert_eq!(host.active_instance_count(), 0);
        let settled = host.epoch_tick_count();
        std::thread::sleep(Duration::from_millis(5 * EPOCH_TICK_MS));
        assert_eq!(host.epoch_tick_count(), settled);

        // Drop joins immediately without 10 ms sleep lag.
        let t0 = std::time::Instant::now();
        drop(host);
        assert!(t0.elapsed() < Duration::from_millis(50));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn demand_gated_epoch_ticker_stays_zero_when_idle_and_interrupts_active_applet() {
        use mycelium_caps::{
            CapChainProof, CapControlLog, PeerRootId, RIGHT_READ, derive_resource_id,
        };
        use mycelium_crypto::{
            CryptoSubstrate, Suite01Frodo1344SlhSha2, SuiteId, substrate_for_suite,
        };
        use wasm_encoder::{
            CodeSection, ExportKind, ExportSection, Function, FunctionSection, Instruction,
            Module as WasmModule, TypeSection, ValType,
        };

        let host = Arc::new(AppletHost::new().unwrap());
        assert_eq!(host.epoch_tick_count(), 0);
        tokio::time::sleep(Duration::from_millis(5 * EPOCH_TICK_MS)).await;
        assert_eq!(host.epoch_tick_count(), 0, "idle Tokio ticker must emit 0 ticks");

        let mut m = WasmModule::new();
        let mut types = TypeSection::new();
        types.ty().function([], [ValType::I32]);
        m.section(&types);
        let mut funcs = FunctionSection::new();
        funcs.function(0);
        m.section(&funcs);
        let mut exports = ExportSection::new();
        exports.export("run", ExportKind::Func, 0);
        m.section(&exports);
        let mut code = CodeSection::new();
        let mut f = Function::new([]);
        f.instruction(&Instruction::Loop(wasm_encoder::BlockType::Empty));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::End);
        code.function(&f);
        m.section(&code);
        let loop_wasm = m.finish();

        let (vk, sk) = Suite01Frodo1344SlhSha2.sig_keygen(&[0x3Au8; 64]).unwrap();
        let toml = format!(
            "applet_id = \"org.mycelium.epoch-test\"\nname = \"Epoch Test\"\nversion = \"0.1.0\"\n\
             memory_mib = 16\nallowed_rel_attrs = []\nallowed_bao_roots_hex = [\"{}\"]\n\
             allowed_gossip_subtopics = []\nallow_ui_viewmodel_diff = false\n",
            encode_hex_32(&[0x11u8; 32])
        );
        let bundle = SignedAppletBundle::sign_with_suite01(toml, loop_wasm, vk, &sk).unwrap();
        let art = host.verify_and_precompile_aot(&bundle).await.unwrap();

        tokio::time::sleep(Duration::from_millis(3 * EPOCH_TICK_MS)).await;
        assert_eq!(host.epoch_tick_count(), 0);

        let (cap_vk, cap_sk) = substrate_for_suite(SuiteId::MlKem1024MlDsa87.as_byte())
            .unwrap()
            .sig_keygen(&[0x4Bu8; 64])
            .unwrap();
        let alice: PeerRootId = *blake3::hash(&cap_vk).as_bytes();
        let rid = derive_resource_id(&alice, &[0x99u8; 32]);
        let mut log = CapControlLog::new(rid, alice);
        let grant = mycelium_caps::CapGrant::issue_root(
            rid,
            alice,
            alice,
            RIGHT_READ,
            1,
            1,
            1_800_000_000,
            SuiteId::MlKem1024MlDsa87.as_byte(),
            &cap_sk,
        )
        .unwrap();
        let lookup_fn = |id: &PeerRootId| {
            (*id == alice).then(|| (SuiteId::MlKem1024MlDsa87.as_byte(), cap_vk.clone()))
        };
        log.append_grant(grant.clone(), &lookup_fn, 1_700_000_000)
            .unwrap();
        let key_lookup: StaticKeyLookup = Arc::new(move |id| {
            (*id == alice).then(|| (SuiteId::MlKem1024MlDsa87.as_byte(), cap_vk.clone()))
        });
        let resources = AppletTurnResources {
            cap_proof: CapChainProof::new(rid, alice, vec![grant]),
            cap_log: Arc::new(log),
            key_lookup,
            now_unix_s: 1_700_000_000,
            room_doc: None,
            blob_store: None,
            blob_handles: HashMap::new(),
        };

        let slot = ActiveSlotGuard::acquire(Arc::clone(&host.ticker_gate)).unwrap();
        tokio::time::sleep(Duration::from_millis(25)).await;
        assert!(host.epoch_tick_count() >= 1);
        let host_run = Arc::clone(&host);
        let root = art.wasm_bao_root;
        let turn_res =
            tokio::task::spawn_blocking(move || host_run.invoke_turn(&root, "run", resources))
                .await
                .unwrap();
        assert!(matches!(
            turn_res,
            Err(WasmError::OutOfFuel { .. } | WasmError::EpochDeadlineExceeded)
        ));
        drop(slot);

        let settled = host.epoch_tick_count();
        tokio::time::sleep(Duration::from_millis(5 * EPOCH_TICK_MS)).await;
        assert_eq!(host.epoch_tick_count(), settled);
    }

    #[tokio::test]
    async fn sm35_component_zero_wasi_cwasm_mac_and_bounded_machines_enforced() {
        use mycelium_caps::{
            CapChainProof, CapControlLog, PeerRootId, RIGHT_READ, RIGHT_WRITE, derive_resource_id,
        };
        use mycelium_crypto::{
            CryptoSubstrate, Suite01Frodo1344SlhSha2, SuiteId, substrate_for_suite,
        };
        use wasm_encoder::{
            CodeSection, Component as WasmComponent, ComponentImportSection, ComponentTypeRef,
            ComponentTypeSection, ExportKind, ExportSection, Function, FunctionSection,
            Instruction, Module as WasmModule, TypeSection, ValType,
        };

        let host = AppletHost::new().unwrap();
        let (vk, sk) = Suite01Frodo1344SlhSha2.sig_keygen(&[0x71u8; 64]).unwrap();
        let toml = format!(
            "applet_id = \"org.mycelium.sm35\"\nname = \"SM35\"\nversion = \"0.1.0\"\n\
             memory_mib = 16\nallowed_rel_attrs = []\nallowed_bao_roots_hex = [\"{}\"]\n\
             allowed_gossip_subtopics = [\"room/cap\"]\nallow_ui_viewmodel_diff = true\n",
            encode_hex_32(&[0x11u8; 32])
        );

        // 1. WebAssembly Component importing a WASI / non-`myc` function MUST be rejected!
        let mut bad_comp = WasmComponent::new();
        let mut comp_types = ComponentTypeSection::new();
        comp_types
            .function()
            .params::<[(&str, wasm_encoder::ComponentValType); 0], _>([])
            .result(None);
        bad_comp.section(&comp_types);
        let mut comp_imports = ComponentImportSection::new();
        comp_imports.import("wasi:cli/environment@0.2.0", ComponentTypeRef::Func(0));
        bad_comp.section(&comp_imports);
        let bad_comp_bytes = bad_comp.finish();
        assert_eq!(&bad_comp_bytes[4..8], &WASM_COMPONENT_MAGIC_VERSION);
        let bad_comp_bundle =
            SignedAppletBundle::sign_with_suite01(toml.clone(), bad_comp_bytes, vk.clone(), &sk)
                .unwrap();
        assert!(matches!(
            host.verify_and_precompile_aot(&bad_comp_bundle).await,
            Err(WasmError::AmbientAuthorityForbidden(_))
        ));

        // 2. Zero-WASI Component precompiles cleanly and verifies cwasm_mac.
        let empty_comp_bytes = WasmComponent::new().finish();
        let ok_comp_bundle =
            SignedAppletBundle::sign_with_suite01(toml.clone(), empty_comp_bytes, vk.clone(), &sk)
                .unwrap();
        let comp_art = host.verify_and_precompile_aot(&ok_comp_bundle).await.unwrap();
        assert!(host.compiled_component(&comp_art.wasm_bao_root).is_some());
        {
            let mut guard = host.registry.write().unwrap();
            guard
                .entries
                .get_mut(&comp_art.wasm_bao_root)
                .unwrap()
                .cwasm_mac[0] ^= 0xFF;
        }
        assert!(host.compiled_component(&comp_art.wasm_bao_root).is_none());

        // 3. Corrupting `reg.cwasm_mac` on a registered core module fails closed with `InvalidAotMac`.
        let build_ret_const_module = |ret_val: i32| -> Vec<u8> {
            let mut m = WasmModule::new();
            let mut types = TypeSection::new();
            types.ty().function([], [ValType::I32]);
            m.section(&types);
            let mut funcs = FunctionSection::new();
            funcs.function(0);
            m.section(&funcs);
            let mut exports = ExportSection::new();
            exports.export("run", ExportKind::Func, 0);
            m.section(&exports);
            let mut code = CodeSection::new();
            let mut f = Function::new([]);
            f.instruction(&Instruction::I32Const(ret_val));
            f.instruction(&Instruction::End);
            code.function(&f);
            m.section(&code);
            m.finish()
        };

        let core_bundle = SignedAppletBundle::sign_with_suite01(
            toml.clone(),
            build_ret_const_module(7),
            vk.clone(),
            &sk,
        )
        .unwrap();
        let core_art = host.verify_and_precompile_aot(&core_bundle).await.unwrap();

        let (cap_vk, cap_sk) = substrate_for_suite(SuiteId::MlKem1024MlDsa87.as_byte())
            .unwrap()
            .sig_keygen(&[0x72u8; 64])
            .unwrap();
        let alice: PeerRootId = *blake3::hash(&cap_vk).as_bytes();
        let rid = derive_resource_id(&alice, &[0x88u8; 32]);
        let mut log = CapControlLog::new(rid, alice);
        let grant = mycelium_caps::CapGrant::issue_root(
            rid,
            alice,
            alice,
            RIGHT_READ | RIGHT_WRITE,
            1,
            1,
            1_800_000_000,
            SuiteId::MlKem1024MlDsa87.as_byte(),
            &cap_sk,
        )
        .unwrap();
        let lookup_fn = |id: &PeerRootId| {
            (*id == alice).then(|| (SuiteId::MlKem1024MlDsa87.as_byte(), cap_vk.clone()))
        };
        log.append_grant(grant.clone(), &lookup_fn, 1_700_000_000)
            .unwrap();
        let key_lookup: StaticKeyLookup = Arc::new(move |id| {
            (*id == alice).then(|| (SuiteId::MlKem1024MlDsa87.as_byte(), cap_vk.clone()))
        });
        let resources = AppletTurnResources {
            cap_proof: CapChainProof::new(rid, alice, vec![grant]),
            cap_log: Arc::new(log),
            key_lookup,
            now_unix_s: 1_700_000_000,
            room_doc: None,
            blob_store: None,
            blob_handles: HashMap::new(),
        };

        assert_eq!(
            host.invoke_turn(&core_art.wasm_bao_root, "run", resources.clone())
                .unwrap()
                .return_code,
            7
        );

        // 4. MAX_APPLET_BLOB_HANDLES (32) hard cap on invoke_turn!
        let mut oversize_handles = HashMap::new();
        for i in 0..=MAX_APPLET_BLOB_HANDLES {
            let mut k = [0u8; 32];
            k[0] = i as u8;
            oversize_handles.insert(
                k,
                VerifiedBlobHandle {
                    k_media: k,
                    total_plaintext_len: 16,
                },
            );
        }
        let mut bad_res = resources.clone();
        bad_res.blob_handles = oversize_handles;
        assert!(matches!(
            host.invoke_turn(&core_art.wasm_bao_root, "run", bad_res),
            Err(WasmError::CapacityExceeded {
                collection: "blob_handles",
                max: MAX_APPLET_BLOB_HANDLES,
                ..
            })
        ));

        {
            let mut guard = host.registry.write().unwrap();
            guard
                .entries
                .get_mut(&core_art.wasm_bao_root)
                .unwrap()
                .cwasm_mac[15] ^= 0x01;
        }
        assert!(matches!(
            host.invoke_turn(&core_art.wasm_bao_root, "run", resources.clone()),
            Err(WasmError::InvalidAotMac(_))
        ));

        // 5. MAX_REGISTERED_APPLETS (64) hard cap on AppletHost.registry!
        let cap_host = AppletHost::new().unwrap();
        let mut first_root = [0u8; 32];
        for idx in 0..(MAX_REGISTERED_APPLETS + 2) {
            let b = SignedAppletBundle::sign_with_suite01(
                toml.clone(),
                build_ret_const_module(100 + idx as i32),
                vk.clone(),
                &sk,
            )
            .unwrap();
            let art = cap_host.verify_and_precompile_aot(&b).await.unwrap();
            if idx == 0 {
                first_root = art.wasm_bao_root;
            }
            assert!(cap_host.registered_applet_count() <= MAX_REGISTERED_APPLETS);
        }
        assert_eq!(cap_host.registered_applet_count(), MAX_REGISTERED_APPLETS);
        assert!(
            !cap_host.is_registered(&first_root),
            "oldest registered applet must be evicted past MAX_REGISTERED_APPLETS=64"
        );

        // 6. VerifiedTurnFuelMachine enforces MAX_APPLET_UI_DIFFS (16) and MAX_APPLET_PUBLISHED_GOSSIP (64)!
        let mut tfm = VerifiedTurnFuelMachine::try_new(0, true).unwrap();
        for _ in 0..MAX_APPLET_UI_DIFFS {
            let p = tfm
                .step_host_call(TURN_FUEL_BUDGET, HostCallKind::EmitUiDiff, 16, 0, true)
                .unwrap();
            assert_eq!(tfm.commit_io_permit(p, true, true, true).unwrap(), 16);
        }
        assert_eq!(
            tfm.step_host_call(TURN_FUEL_BUDGET, HostCallKind::EmitUiDiff, 16, 0, true),
            Err(HostCallReject::UiDiffCapacityExceeded)
        );
        for _ in 0..MAX_APPLET_PUBLISHED_GOSSIP {
            let p = tfm
                .step_host_call(TURN_FUEL_BUDGET, HostCallKind::GossipPublish, 8, 8, true)
                .unwrap();
            assert_eq!(tfm.commit_io_permit(p, true, true, true).unwrap(), 8);
        }
        assert_eq!(
            tfm.step_host_call(TURN_FUEL_BUDGET, HostCallKind::GossipPublish, 8, 8, true),
            Err(HostCallReject::GossipCapacityExceeded)
        );
    }
}
