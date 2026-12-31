// SPDX-License-Identifier: AGPL-3.0-or-later
//! Parallel path racing (`LanDirect`, `UpnpPcpPinhole`, `ReflexiveIpv6`,

use core::net::{IpAddr, SocketAddr};
use mycelium_crypto::PeerId;
use mycelium_wire::{
    FrameType, ReplayWindow65536, TransportSessionKeys, decode_stealth_envelope,
    encode_stealth_envelope,
};
use rand::rngs::SysRng;
use rand_core::{TryRng, UnwrapErr};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::time::Duration;

use crate::error::NatError;
use crate::verified_nat;

/// Background direct-upgrade retry interval when pinned to `PeerDerpRelay` (`30` s).
pub const DIRECT_UPGRADE_INTERVAL_SECS: u64 = 30;

/// Maximum session RTT bound permitted for direct path verification (`10,000` ms).
pub const MAX_ACCEPTABLE_PROBE_RTT_MS: u64 = verified_nat::MAX_ACCEPTABLE_PROBE_RTT_MS;

/// Maximum probes emitted per sans-IO multi-slot path validation round (`16`).
pub const MAX_PATH_PROBES: u16 = verified_nat::MAX_PATH_PROBES;

/// Hard capacity bound on tracked candidate slots per [`SansIoPathValidator`] (`64`).
pub const MAX_VALIDATOR_SLOTS: usize = verified_nat::MAX_VALIDATOR_SLOTS;

/// Default minimum spacing between consecutive sans-IO path probes (`100` ms).
pub const DEFAULT_PATH_PROBE_INTERVAL_MS: u64 = verified_nat::DEFAULT_PATH_PROBE_INTERVAL_MS;

/// Default idle freshness TTL for validated sans-IO socket slots (`60,000` ms), keeping
/// winning sockets pinned across normal keepalive/lease intervals while still failing over
/// immediately on [`SansIoPathValidator::invalidate_on_network_change`],
/// [`SansIoPathValidator::invalidate_remote`], or [`SansIoPathValidator::record_send_failure`].
pub const DEFAULT_SLOT_VALIDATION_TTL_MS: u64 = verified_nat::DEFAULT_SLOT_VALIDATION_TTL_MS;

/// Direct (non-relay) UDP transport path classes ordered by preference.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DirectPathKind {
    LanDirect,
    UpnpPcpPinhole,
    ReflexiveIpv6,
    ReflexiveIpv4Easy,
    BirthdayPunched,
}

impl DirectPathKind {
    /// Convert to [`PathKind`].
    #[must_use]
    pub const fn to_path_kind(self) -> PathKind {
        match self {
            Self::LanDirect => PathKind::LanDirect,
            Self::UpnpPcpPinhole => PathKind::UpnpPcpPinhole,
            Self::ReflexiveIpv6 => PathKind::ReflexiveIpv6,
            Self::ReflexiveIpv4Easy => PathKind::ReflexiveIpv4Easy,
            Self::BirthdayPunched => PathKind::BirthdayPunched,
        }
    }

    /// Try to extract a [`DirectPathKind`] from a general [`PathKind`].
    #[must_use]
    pub const fn from_path_kind(kind: PathKind) -> Option<Self> {
        match kind {
            PathKind::LanDirect => Some(Self::LanDirect),
            PathKind::UpnpPcpPinhole => Some(Self::UpnpPcpPinhole),
            PathKind::ReflexiveIpv6 => Some(Self::ReflexiveIpv6),
            PathKind::ReflexiveIpv4Easy => Some(Self::ReflexiveIpv4Easy),
            PathKind::BirthdayPunched => Some(Self::BirthdayPunched),
            PathKind::PeerDerpRelay => None,
        }
    }
}

/// Candidate or active transport path class ordered by preference.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PathKind {
    LanDirect,
    UpnpPcpPinhole,
    ReflexiveIpv6,
    ReflexiveIpv4Easy,
    BirthdayPunched,
    PeerDerpRelay,
}

impl PathKind {
    #[inline]
    const fn to_verified_code(self) -> u8 {
        match self {
            Self::LanDirect => verified_nat::PATH_KIND_LAN_DIRECT,
            Self::UpnpPcpPinhole => verified_nat::PATH_KIND_UPNP_PCP,
            Self::ReflexiveIpv6 => verified_nat::PATH_KIND_REFLEXIVE_IPV6,
            Self::ReflexiveIpv4Easy => verified_nat::PATH_KIND_REFLEXIVE_IPV4,
            Self::BirthdayPunched => verified_nat::PATH_KIND_BIRTHDAY_PUNCHED,
            Self::PeerDerpRelay => verified_nat::PATH_KIND_PEER_DERP_RELAY,
        }
    }
    #[inline]
    const fn from_verified_code(code: u8) -> Self {
        match code {
            verified_nat::PATH_KIND_LAN_DIRECT => Self::LanDirect,
            verified_nat::PATH_KIND_UPNP_PCP => Self::UpnpPcpPinhole,
            verified_nat::PATH_KIND_REFLEXIVE_IPV6 => Self::ReflexiveIpv6,
            verified_nat::PATH_KIND_REFLEXIVE_IPV4 => Self::ReflexiveIpv4Easy,
            verified_nat::PATH_KIND_BIRTHDAY_PUNCHED => Self::BirthdayPunched,
            _ => Self::PeerDerpRelay,
        }
    }
    /// Convert to [`DirectPathKind`] if this is a direct UDP path.
    #[must_use]
    pub const fn to_direct(self) -> Option<DirectPathKind> {
        DirectPathKind::from_path_kind(self)
    }
    /// Returns `true` for all direct (non-relay) UDP paths.
    #[must_use]
    pub fn is_direct(self) -> bool {
        verified_nat::exec_is_direct_path(self.to_verified_code())
    }
    /// Deterministic preference rank (higher is strictly preferred).
    #[must_use]
    pub fn rank(self) -> u8 {
        verified_nat::exec_path_rank(self.to_verified_code())
    }
}

/// Compute the **Principle of Least Action** transport cost (in effective milliseconds)
#[must_use]
pub fn path_physical_action_ms(kind: PathKind, rtt_ms: u64) -> u64 {
    verified_nat::exec_path_physical_action_ms(kind.to_verified_code(), rtt_ms)
}

#[must_use]
fn poisson_delay_from_u64_sample(mean_ms: u128, uniform_u64: u64) -> Duration {
    if mean_ms == 0 { return Duration::from_millis(1); }
    let min_ms = (mean_ms / 4).max(1).min(u128::from(u64::MAX)) as u64;
    let max_ms = mean_ms.saturating_mul(4).max(u128::from(min_ms)).min(u128::from(u64::MAX)) as u64;
    let u_pos = uniform_u64 | 1;
    let lz = u_pos.leading_zeros();
    let norm = u_pos << lz;
    let m_q16 = (norm >> 47) & 0xFFFF;
    let one_minus_m = 65_536u64 - m_q16;
    let corr_q16 = (((m_q16 * one_minus_m) >> 16) * 22_272) >> 16;
    let log2_1_plus_f_q16 = (m_q16 + corr_q16).min(65_536);
    let neg_log2_u_q16 = ((u64::from(lz) + 1) << 16) - log2_1_plus_f_q16;
    let neg_ln_u_q16 = (u128::from(neg_log2_u_q16) * 45_426u128) >> 16;
    let sampled_ms = (mean_ms.saturating_mul(neg_ln_u_q16) >> 16).clamp(u128::from(min_ms), u128::from(max_ms)) as u64;
    Duration::from_millis(sampled_ms)
}

/// Sample a CSPRNG-backed **Memoryless Poisson Inter-Arrival Delay** with mean
#[must_use]
pub fn sample_poisson_upgrade_delay(mean_secs: u64) -> Duration {
    let mut raw = [0u8; 8];
    let _ = UnwrapErr(SysRng).try_fill_bytes(&mut raw);
    let mean_ms = u128::from(mean_secs).saturating_mul(1_000);
    poisson_delay_from_u64_sample(mean_ms, u64::from_le_bytes(raw))
}

/// Authenticated inner payload of a `mycelium_wire::FrameType::PathProbe` (`0x04`)
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathProbeMessage {
    pub probe_id: u64,
    pub sender_peer_id: PeerId,
    pub candidate_kind: PathKind,
    pub is_response: bool,
    pub challenge_16b: [u8; 16],
}

impl PathProbeMessage {
    /// Serialize to CBOR bytes.
    pub fn to_cbor(&self) -> Result<Vec<u8>, NatError> {
        let mut out = Vec::new();
        ciborium::ser::into_writer(self, &mut out).map_err(|e| NatError::Cbor(e.to_string()))?;
        Ok(out)
    }
    /// Deserialize from CBOR bytes.
    pub fn from_cbor(bytes: &[u8]) -> Result<Self, NatError> {
        ciborium::de::from_reader(bytes).map_err(|e| NatError::Cbor(e.to_string()))
    }
}

/// Closed sum type representing the active transport path while enforcing Verus-proven
/// **Path Upgrade Monotonicity**.
///
/// Eliminates invalid products such as `(PeerDerpRelay, Some(addr), direct_healthy: true)`
/// or `(LanDirect, None, direct_healthy: true)`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ActivePathState {
    RelayPinned {
        rtt_ms: u64,
    },
    Direct {
        kind: DirectPathKind,
        remote_addr: SocketAddr,
        rtt_ms: u64,
    },
}

impl ActivePathState {
    /// Create initial state pinned to [`PathKind::PeerDerpRelay`].
    #[must_use]
    pub const fn pinned_peer_derp(relay_rtt_ms: u64) -> Self {
        Self::RelayPinned {
            rtt_ms: relay_rtt_ms,
        }
    }

    /// Create initial state on a verified direct path.
    #[must_use]
    pub const fn direct(kind: DirectPathKind, remote_addr: SocketAddr, rtt_ms: u64) -> Self {
        Self::Direct {
            kind,
            remote_addr,
            rtt_ms,
        }
    }

    /// Create initial state from a general [`PathKind`], falling back to [`Self::RelayPinned`]
    /// if `kind == PathKind::PeerDerpRelay`.
    #[must_use]
    pub const fn from_path_kind(kind: PathKind, remote_addr: SocketAddr, rtt_ms: u64) -> Self {
        match DirectPathKind::from_path_kind(kind) {
            Some(direct_kind) => Self::Direct {
                kind: direct_kind,
                remote_addr,
                rtt_ms,
            },
            None => Self::RelayPinned { rtt_ms },
        }
    }

    /// Active [`PathKind`] projected from this sum state.
    #[must_use]
    pub const fn active_kind(&self) -> PathKind {
        match self {
            Self::RelayPinned { .. } => PathKind::PeerDerpRelay,
            Self::Direct { kind, .. } => kind.to_path_kind(),
        }
    }

    /// Returns `true` iff the active path is a healthy verified direct UDP path.
    #[must_use]
    pub const fn is_direct_healthy(&self) -> bool {
        matches!(self, Self::Direct { .. })
    }

    /// Active direct remote address (`None` when pinned to relay).
    #[must_use]
    pub const fn remote_addr(&self) -> Option<SocketAddr> {
        match self {
            Self::RelayPinned { .. } => None,
            Self::Direct { remote_addr, .. } => Some(*remote_addr),
        }
    }

    /// Active path RTT in milliseconds.
    #[must_use]
    pub const fn active_rtt_ms(&self) -> u64 {
        match self {
            Self::RelayPinned { rtt_ms } | Self::Direct { rtt_ms, .. } => *rtt_ms,
        }
    }

    /// Demote an unhealthy direct path cleanly back to [`Self::RelayPinned`].
    pub fn demote_to_relay(&mut self, relay_rtt_ms: u64) {
        *self = Self::RelayPinned {
            rtt_ms: relay_rtt_ms,
        };
    }

    /// Apply a probe outcome while enforcing **Path Upgrade Monotonicity**:
    pub fn apply_probe_outcome(
        &mut self,
        candidate: PathKind,
        remote_addr: Option<SocketAddr>,
        authenticated: bool,
        rtt_ms: u64,
        session_bound_max_rtt_ms: u64,
    ) -> bool {
        let eff_auth = authenticated && (!candidate.is_direct() || remote_addr.is_some());
        let (changed, next_kind_code, _next_healthy, next_rtt) =
            verified_nat::exec_transition_path(
                self.active_kind().to_verified_code(),
                self.is_direct_healthy(),
                self.active_rtt_ms(),
                candidate.to_verified_code(),
                eff_auth,
                rtt_ms,
                session_bound_max_rtt_ms,
            );
        if changed {
            let next_kind = PathKind::from_verified_code(next_kind_code);
            *self = match (next_kind.to_direct(), remote_addr) {
                (Some(dk), Some(addr)) => Self::Direct {
                    kind: dk,
                    remote_addr: addr,
                    rtt_ms: next_rtt,
                },
                _ => Self::RelayPinned { rtt_ms: next_rtt },
            };
        }
        changed
    }
}

/// Composite key identifying a `(socket_slot, remote_endpoint)` candidate path
/// across a shared multi-interface `SocketPool`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SlotPathKey {
    pub slot_id: u8,
    pub remote: SocketAddr,
}

impl SlotPathKey {
    /// Construct a new [`SlotPathKey`].
    #[must_use]
    pub const fn new(slot_id: u8, remote: SocketAddr) -> Self {
        Self { slot_id, remote }
    }
}

/// Pure sans-IO instruction emitted by [`SansIoPathValidator::next_probe_action`]
/// directing the caller's shared `SocketPool` to send one authenticated path probe.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PathProbeAction {
    pub path: SlotPathKey,
    pub probe_seq: u16,
    pub binding_gen: u64,
    pub scheduled_at_ms: u64,
}

/// Structured outcome produced by a [`SansIoPathValidator`] state transition.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PathValidationOutcome {
    /// Candidate `(slot_id, remote)` passed authenticated verification and is now
    /// the active winning path (or refreshed the existing winning path).
    Validated {
        path: SlotPathKey,
        state: ActivePathState,
        promoted: bool,
    },
    /// Authenticated traffic arrived on a valid alternate slot, refreshing its
    /// telemetry without displacing a strictly preferred healthy winning path.
    AlternateVerified {
        path: SlotPathKey,
        state: ActivePathState,
    },
    /// Validation was rejected (e.g., RTT exceeded session or global bounds).
    Rejected {
        path: SlotPathKey,
        state: ActivePathState,
    },
    /// Prior slot validations were invalidated because the socket-pool binding
    /// generation changed (network handoff / interface rebind).
    Invalidated {
        previous_gen: u64,
        new_gen: u64,
    },
}

/// Closed validation lifecycle of a single `(slot_id, remote)` socket candidate.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SlotState {
    Unvalidated,
    Validated {
        binding_gen: u64,
        rx_ms: u64,
        rtt_ms: u64,
    },
}

impl SlotState {
    #[must_use]
    pub const fn validated_gen(&self) -> Option<u64> {
        match self {
            Self::Unvalidated => None,
            Self::Validated { binding_gen, .. } => Some(*binding_gen),
        }
    }

    #[must_use]
    pub const fn last_rx_ms(&self) -> Option<u64> {
        match self {
            Self::Unvalidated => None,
            Self::Validated { rx_ms, .. } => Some(*rx_ms),
        }
    }

    #[must_use]
    pub const fn last_rtt_ms(&self) -> Option<u64> {
        match self {
            Self::Unvalidated => None,
            Self::Validated { rtt_ms, .. } => Some(*rtt_ms),
        }
    }
}

/// Per-`(slot_id, remote)` telemetry tracked inside [`SansIoPathValidator`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SlotPathTelemetry {
    pub kind: PathKind,
    pub state: SlotState,
    pub last_tx_ms: Option<u64>,
    pub tx_attempts: u64,
    pub auth_rx_count: u64,
}

impl SlotPathTelemetry {
    #[must_use]
    const fn new(kind: PathKind) -> Self {
        Self {
            kind,
            state: SlotState::Unvalidated,
            last_tx_ms: None,
            tx_attempts: 0,
            auth_rx_count: 0,
        }
    }

    /// Validated socket-pool generation, if currently validated.
    #[must_use]
    pub const fn validated_gen(&self) -> Option<u64> {
        self.state.validated_gen()
    }

    /// Last authenticated RX timestamp in milliseconds, if validated.
    #[must_use]
    pub const fn last_rx_ms(&self) -> Option<u64> {
        self.state.last_rx_ms()
    }

    /// Last measured RTT in milliseconds, if validated.
    #[must_use]
    pub const fn last_rtt_ms(&self) -> Option<u64> {
        self.state.last_rtt_ms()
    }
}

/// Infer a direct [`PathKind`] classification from a remote [`SocketAddr`].
#[must_use]
pub fn infer_direct_path_kind(remote: SocketAddr) -> PathKind {
    match remote.ip() {
        IpAddr::V4(v4) => {
            if v4.is_private() || v4.is_loopback() || v4.is_link_local() {
                PathKind::LanDirect
            } else {
                PathKind::ReflexiveIpv4Easy
            }
        }
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            let is_link_local = (seg0 & 0xffc0) == 0xfe80;
            let is_unique_local = (seg0 & 0xfe00) == 0xfc00;
            if v6.is_loopback() || is_link_local || is_unique_local {
                PathKind::LanDirect
            } else {
                PathKind::ReflexiveIpv6
            }
        }
    }
}

/// Pure Sans-IO Multi-Slot Path Validator backed by [`verified_nat::VerifiedSansIoPathMachine`]
/// single-AST proofs.
///
/// Drives RFC 8305 / Tailscale DISCO multi-interface path validation directly over a
/// shared `SocketPool` without spawning per-peer UDP sockets or tasks, enforcing a hard
/// [`MAX_VALIDATOR_SLOTS`] (`64`) slot table ceiling and [`verified_nat::VerifiedDirectPongWitness`]
/// promotion gating.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SansIoPathValidator {
    machine: verified_nat::VerifiedSansIoPathMachine,
    active_remote: Option<SocketAddr>,
    probe_cursor: usize,
    winning_path: Option<SlotPathKey>,
    slots: BTreeMap<SlotPathKey, (SlotPathTelemetry, u64)>,
    next_insertion_seq: u64,
}

impl SansIoPathValidator {
    /// Construct a new [`SansIoPathValidator`] at socket-pool generation `binding_gen`.
    #[must_use]
    pub fn new(
        binding_gen: u64,
        initial_state: ActivePathState,
        session_bound_max_rtt_ms: u64,
    ) -> Self {
        let initial_kind = initial_state.active_kind().to_verified_code();
        let initial_rtt_ms = initial_state.active_rtt_ms();
        let active_remote = initial_state.remote_addr();
        Self {
            machine: verified_nat::VerifiedSansIoPathMachine::new(
                binding_gen,
                initial_kind,
                initial_rtt_ms,
                session_bound_max_rtt_ms,
            ),
            active_remote,
            probe_cursor: 0,
            winning_path: None,
            slots: BTreeMap::new(),
            next_insertion_seq: 0,
        }
    }

    /// Construct a validator initially pinned to [`PathKind::PeerDerpRelay`] with global RTT bound.
    #[must_use]
    pub fn pinned_relay(binding_gen: u64, relay_rtt_ms: u64) -> Self {
        Self::new(
            binding_gen,
            ActivePathState::pinned_peer_derp(relay_rtt_ms),
            MAX_ACCEPTABLE_PROBE_RTT_MS,
        )
    }

    /// Override the minimum spacing between consecutive probes emitted by [`Self::next_probe_action`].
    #[must_use]
    pub const fn with_probe_interval_ms(mut self, probe_interval_ms: u64) -> Self {
        self.machine = self.machine.with_probe_interval_ms(probe_interval_ms);
        self
    }

    /// Current socket-pool binding generation tracked by this validator.
    #[must_use]
    pub const fn binding_gen(&self) -> u64 {
        self.machine.binding_gen()
    }

    /// Current [`ActivePathState`] maintained via [`verified_nat::VerifiedSansIoPathMachine`].
    #[must_use]
    pub const fn active_state(&self) -> ActivePathState {
        let kind = PathKind::from_verified_code(self.machine.active_kind());
        let rtt_ms = self.machine.active_rtt_ms();
        match (DirectPathKind::from_path_kind(kind), self.active_remote) {
            (Some(direct_kind), Some(remote_addr)) => ActivePathState::Direct {
                kind: direct_kind,
                remote_addr,
                rtt_ms,
            },
            _ => ActivePathState::RelayPinned { rtt_ms },
        }
    }

    /// Currently promoted winning `(slot_id, remote)` path, if any.
    #[must_use]
    pub const fn winning_path(&self) -> Option<SlotPathKey> {
        self.winning_path
    }

    /// Number of probes emitted in the current validation round (`<= MAX_PATH_PROBES`).
    #[must_use]
    pub const fn probes_emitted(&self) -> u16 {
        self.machine.probes_emitted()
    }

    /// Number of tracked candidate slots (`<= MAX_VALIDATOR_SLOTS`).
    #[must_use]
    pub const fn slots_len(&self) -> usize {
        self.machine.slots_len()
    }

    /// Inspect telemetry for a tracked `(slot_id, remote)` candidate path.
    #[must_use]
    pub fn telemetry(&self, path: SlotPathKey) -> Option<&SlotPathTelemetry> {
        self.slots.get(&path).map(|(telem, _)| telem)
    }

    /// Select the deterministic eviction victim when `slots` reaches [`MAX_VALIDATOR_SLOTS`] (`64`):
    /// 1. Oldest unvalidated slot (`last_tx_ms` ascending, then insertion order, then lowest path rank).
    /// 2. Highest-RTT stale-generation validated slot (`rtt_ms` descending, then oldest `rx_ms`).
    /// 3. Highest-RTT non-winning current-generation validated slot (`rtt_ms` descending, then oldest `rx_ms`).
    fn find_eviction_victim(&self) -> Option<SlotPathKey> {
        let current_gen = self.machine.binding_gen();
        self.slots
            .iter()
            .filter(|&(&cand_key, _)| Some(cand_key) != self.winning_path)
            .min_by_key(|&(&cand_key, &(ref telem, ins_seq))| match telem.state {
                SlotState::Unvalidated => (
                    0u8,
                    telem.last_tx_ms.unwrap_or(0),
                    ins_seq,
                    u64::from(telem.kind.rank()),
                    cand_key,
                ),
                SlotState::Validated {
                    binding_gen,
                    rx_ms,
                    rtt_ms,
                } if binding_gen != current_gen => {
                    (1u8, u64::MAX - rtt_ms, rx_ms, ins_seq, cand_key)
                }
                SlotState::Validated { rx_ms, rtt_ms, .. } => {
                    (2u8, u64::MAX - rtt_ms, rx_ms, ins_seq, cand_key)
                }
            })
            .map(|(&key, _)| key)
    }

    fn upsert_slot(
        &mut self,
        key: SlotPathKey,
        default_kind: PathKind,
    ) -> Option<&mut SlotPathTelemetry> {
        let already_present = self.slots.contains_key(&key);
        let victim = if already_present || self.slots.len() < MAX_VALIDATOR_SLOTS {
            None
        } else {
            self.find_eviction_victim()
        };
        let (admitted, must_evict) = self
            .machine
            .admit_slot_step(already_present, victim.is_some());
        if !admitted {
            return None;
        }
        if must_evict && let Some(victim_key) = victim {
            self.slots.remove(&victim_key);
        }
        let seq = self.next_insertion_seq;
        if !already_present {
            self.next_insertion_seq = self.next_insertion_seq.saturating_add(1);
            self.slots
                .insert(key, (SlotPathTelemetry::new(default_kind), seq));
        }
        debug_assert_eq!(self.slots.len(), self.machine.slots_len());
        self.slots.get_mut(&key).map(|(telem, _)| telem)
    }

    /// Register or update the [`PathKind`] of a `(slot_id, remote)` candidate path.
    pub fn register_candidate(&mut self, slot_id: u8, remote: SocketAddr, kind: PathKind) {
        let key = SlotPathKey::new(slot_id, remote);
        if let Some(telem) = self.upsert_slot(key, kind) {
            telem.kind = kind;
        }
    }

    /// Register all `slots` targeting `remote` using [`infer_direct_path_kind`].
    pub fn register_slot_candidates(&mut self, slots: &[u8], remote: SocketAddr) {
        let kind = infer_direct_path_kind(remote);
        slots.iter().copied().for_each(|slot_id| {
            let key = SlotPathKey::new(slot_id, remote);
            let _ = self.upsert_slot(key, kind);
        });
    }

    /// Reset the bounded per-round probe counter so a fresh validation round can begin.
    pub fn reset_probe_budget(&mut self) {
        self.machine.reset_probe_budget();
    }

    /// Recompute `winning_path` and `active_state` from surviving `SlotState::Validated`
    /// entries matching `self.binding_gen()`, promoting the lowest-action/lowest-RTT validated
    /// direct slot or transitioning cleanly to [`ActivePathState::RelayPinned`].
    fn promote_surviving_slot_or_relay(&mut self) {
        let current_gen = self.machine.binding_gen();
        let best = self
            .slots
            .iter()
            .filter_map(|(&key, (telem, _))| {
                let SlotState::Validated {
                    binding_gen,
                    rx_ms,
                    rtt_ms,
                } = telem.state
                else {
                    return None;
                };
                if binding_gen != current_gen {
                    return None;
                }
                let direct_kind = telem.kind.to_direct()?;
                let action = path_physical_action_ms(telem.kind, rtt_ms);
                Some((key, direct_kind, rtt_ms, rx_ms, action, telem.kind.rank()))
            })
            .min_by(|a, b| {
                a.4.cmp(&b.4)
                    .then_with(|| b.5.cmp(&a.5))
                    .then_with(|| a.2.cmp(&b.2))
                    .then_with(|| b.3.cmp(&a.3))
                    .then_with(|| a.0.cmp(&b.0))
            });

        match best {
            Some((key, direct_kind, rtt_ms, _, _, _)) => {
                self.winning_path = Some(key);
                self.active_remote = Some(key.remote);
                self.machine.sync_surviving_direct_or_relay(Some((
                    direct_kind.to_path_kind().to_verified_code(),
                    rtt_ms,
                )));
            }
            None => {
                self.winning_path = None;
                self.active_remote = None;
                self.machine.sync_surviving_direct_or_relay(None);
            }
        }
    }

    /// Record an outbound transmission attempt on `(slot_id, remote)` at monotonic `now_ms`.
    pub fn record_tx_attempt(&mut self, slot_id: u8, remote: SocketAddr, now_ms: u64) {
        let key = SlotPathKey::new(slot_id, remote);
        let default_kind = infer_direct_path_kind(remote);
        if let Some(telem) = self.upsert_slot(key, default_kind) {
            telem.last_tx_ms = Some(now_ms);
            telem.tx_attempts = telem.tx_attempts.saturating_add(1);
        }
    }

    /// Record authenticated inbound traffic on `(slot_id, remote)` with explicit `kind`,
    /// minting a linear [`verified_nat::VerifiedDirectPongWitness`] and driving promotion
    /// strictly through [`verified_nat::VerifiedSansIoPathMachine::promote_slot_with_witness`].
    pub fn record_authenticated_rx_outcome(
        &mut self,
        slot_id: u8,
        remote: SocketAddr,
        kind: PathKind,
        rtt_ms: u64,
        now_ms: u64,
    ) -> PathValidationOutcome {
        let key = SlotPathKey::new(slot_id, remote);
        let current_gen = self.machine.binding_gen();
        let Some(witness) = verified_nat::VerifiedDirectPongWitness::try_mint(
            kind.to_verified_code(),
            !kind.is_direct(),
            current_gen,
            current_gen,
            rtt_ms,
            self.machine.session_bound_max_rtt_ms(),
            now_ms,
        ) else {
            return PathValidationOutcome::Rejected {
                path: key,
                state: self.active_state(),
            };
        };

        let same_winner = self.winning_path == Some(key);
        let winner_stale = match self.winning_path {
            None => true,
            Some(prev_key) => self
                .slots
                .get(&prev_key)
                .is_none_or(|(prev, _)| prev.validated_gen() != Some(current_gen)),
        };

        let (verdict, val_gen, val_rx_ms, val_rtt_ms) =
            self.machine
                .promote_slot_with_witness(witness, same_winner, winner_stale);

        if let Some(telem) = self.upsert_slot(key, kind) {
            telem.kind = kind;
            telem.state = SlotState::Validated {
                binding_gen: val_gen,
                rx_ms: val_rx_ms,
                rtt_ms: val_rtt_ms,
            };
            telem.auth_rx_count = telem.auth_rx_count.saturating_add(1);
        }

        match verdict {
            verified_nat::PROMOTE_VERDICT_NEW_WINNER => {
                self.winning_path = Some(key);
                self.active_remote = Some(remote);
                PathValidationOutcome::Validated {
                    path: key,
                    state: self.active_state(),
                    promoted: true,
                }
            }
            verified_nat::PROMOTE_VERDICT_REFRESH_WINNER => {
                self.active_remote = Some(remote);
                PathValidationOutcome::Validated {
                    path: key,
                    state: self.active_state(),
                    promoted: false,
                }
            }
            _ => PathValidationOutcome::AlternateVerified {
                path: key,
                state: self.active_state(),
            },
        }
    }

    /// Record authenticated inbound traffic on `(slot_id, remote)` with measured `rtt_ms`
    /// at monotonic `now_ms`, transitioning state via [`verified_nat::VerifiedSansIoPathMachine`].
    pub fn record_authenticated_rx(
        &mut self,
        slot_id: u8,
        remote: SocketAddr,
        rtt_ms: u64,
        now_ms: u64,
    ) -> ActivePathState {
        let key = SlotPathKey::new(slot_id, remote);
        let kind = self
            .slots
            .get(&key)
            .map_or_else(|| infer_direct_path_kind(remote), |(t, _)| t.kind);
        let _ = self.record_authenticated_rx_outcome(slot_id, remote, kind, rtt_ms, now_ms);
        self.active_state()
    }

    /// Select outbound `SocketPool` slot IDs for `remote` under RFC 8305 / Tailscale DISCO
    /// semantics:
    ///
    /// - If a validated, current-generation, fresh (`now_ms - last_rx_ms <= slot_ttl_ms`) slot
    ///   exists in `available_slots` for `remote`, returns solely that single winning slot.
    ///   Callers should pass [`DEFAULT_SLOT_VALIDATION_TTL_MS`] (`60,000` ms) for idle
    ///   freshness rather than a short ARQ PTO so validated slots stay pinned across normal
    ///   keepalive/lease intervals.
    /// - If unvalidated (packet #1), silent past `slot_ttl_ms`, invalidated via
    ///   [`Self::invalidate_on_network_change`] / [`Self::invalidate_remote`] /
    ///   [`Self::record_send_failure`], or absent from `available_slots`, fans out across all
    ///   deduplicated `available_slots` (preserving order, including un-fwmarked kernel slots).
    #[must_use]
    pub fn select_send_slots(
        &self,
        available_slots: &[u8],
        remote: SocketAddr,
        now_ms: u64,
        slot_ttl_ms: u64,
    ) -> Vec<u8> {
        if available_slots.is_empty() {
            return Vec::new();
        }
        let dedup_available: Vec<u8> = available_slots
            .iter()
            .copied()
            .fold(Vec::with_capacity(available_slots.len()), |mut acc, slot| {
                if !acc.contains(&slot) {
                    acc.push(slot);
                }
                acc
            });

        let current_gen = self.machine.binding_gen();
        let best_fresh_slot = dedup_available
            .iter()
            .copied()
            .filter_map(|slot_id| {
                let key = SlotPathKey::new(slot_id, remote);
                let (telem, _) = self.slots.get(&key)?;
                let (has_validated, validated_gen, last_rx_ms, rtt) = match telem.state {
                    SlotState::Validated {
                        binding_gen,
                        rx_ms,
                        rtt_ms,
                    } => (true, binding_gen, rx_ms, rtt_ms),
                    SlotState::Unvalidated => (false, 0, 0, MAX_ACCEPTABLE_PROBE_RTT_MS),
                };
                let mode = verified_nat::exec_select_send_mode(
                    has_validated,
                    true,
                    validated_gen,
                    current_gen,
                    last_rx_ms,
                    now_ms,
                    slot_ttl_ms,
                );
                if mode == verified_nat::SEND_MODE_VALIDATED_SLOT {
                    let is_winner = self.winning_path == Some(key);
                    let action = path_physical_action_ms(telem.kind, rtt);
                    Some((slot_id, is_winner, action, telem.kind.rank(), last_rx_ms))
                } else {
                    None
                }
            })
            .min_by(|a, b| {
                b.1.cmp(&a.1)
                    .then_with(|| a.2.cmp(&b.2))
                    .then_with(|| b.3.cmp(&a.3))
                    .then_with(|| b.4.cmp(&a.4))
                    .then_with(|| a.0.cmp(&b.0))
            })
            .map(|entry| entry.0);

        match best_fresh_slot {
            Some(slot_id) => vec![slot_id],
            None => {
                let mode = verified_nat::exec_select_send_mode(
                    false,
                    false,
                    0,
                    current_gen,
                    0,
                    now_ms,
                    slot_ttl_ms,
                );
                debug_assert_eq!(mode, verified_nat::SEND_MODE_FANOUT_CANDIDATES);
                dedup_available
            }
        }
    }

    /// Immediately invalidate all stale path validations when the socket-pool `binding_gen`
    /// changes (e.g., Android `NetworkEndpointMonitor` rebind or interface switch), returning
    /// `Some(PathValidationOutcome::Invalidated { .. })` if invalidation occurred.
    pub fn invalidate_on_network_change_outcome(
        &mut self,
        binding_gen: u64,
    ) -> Option<PathValidationOutcome> {
        let previous_gen = self.machine.binding_gen();
        if !self.machine.invalidate_on_binding_gen_change(binding_gen) {
            return None;
        }
        self.slots.values_mut().for_each(|(telem, _)| {
            telem.state = SlotState::Unvalidated;
        });
        self.winning_path = None;
        self.active_remote = None;
        Some(PathValidationOutcome::Invalidated {
            previous_gen,
            new_gen: binding_gen,
        })
    }

    /// Immediately invalidate stale validations if `binding_gen` changed.
    ///
    /// Returns `true` if invalidation occurred, or `false` if `binding_gen` is unchanged.
    pub fn invalidate_on_network_change(&mut self, binding_gen: u64) -> bool {
        self.invalidate_on_network_change_outcome(binding_gen).is_some()
    }

    /// Immediately clear validation for `(slot_id, remote)` after an OS send error
    /// or socket failure, automatically promoting the lowest-RTT surviving validated
    /// slot for `self.binding_gen()` or transitioning cleanly to [`ActivePathState::RelayPinned`].
    ///
    /// Returns `true` if the slot was previously validated or held `winning_path`.
    pub fn record_send_failure(&mut self, slot_id: u8, remote: SocketAddr) -> bool {
        let key = SlotPathKey::new(slot_id, remote);
        let mut cleared = false;
        if let Some((telem, _)) = self.slots.get_mut(&key)
            && !matches!(telem.state, SlotState::Unvalidated)
        {
            telem.state = SlotState::Unvalidated;
            cleared = true;
        }
        if self.winning_path == Some(key) {
            cleared = true;
        }
        if cleared {
            self.promote_surviving_slot_or_relay();
        }
        cleared
    }

    /// Immediately clear validation for all tracked slots targeting `remote`
    /// (e.g. after an ARQ retry timeout), promoting any surviving validated slot on
    /// another remote or transitioning cleanly to [`ActivePathState::RelayPinned`].
    ///
    /// Returns `true` if any slot for `remote` was previously validated or held `winning_path`.
    pub fn invalidate_remote(&mut self, remote: SocketAddr) -> bool {
        let mut cleared = false;
        self.slots
            .iter_mut()
            .filter(|(k, _)| k.remote == remote)
            .for_each(|(_, (telem, _))| {
                if !matches!(telem.state, SlotState::Unvalidated) {
                    telem.state = SlotState::Unvalidated;
                    cleared = true;
                }
            });
        if self.winning_path.is_some_and(|w| w.remote == remote) {
            cleared = true;
        }
        if cleared {
            self.promote_surviving_slot_or_relay();
        }
        cleared
    }

    /// Emit the next bounded sans-IO path probe instruction at monotonic `now_ms`,
    /// guaranteed by [`verified_nat::VerifiedSansIoPathMachine::next_probe_action`] to strictly
    /// decrease `Φ = MAX_PATH_PROBES - probes_emitted` on every emitted probe and return `None`
    /// whenever `Φ == 0` or `now_ms >= hard_deadline_ms`.
    pub fn next_probe_action(
        &mut self,
        now_ms: u64,
        hard_deadline_ms: u64,
    ) -> Option<PathProbeAction> {
        let current_gen = self.machine.binding_gen();
        let unvalidated: Vec<SlotPathKey> = self
            .slots
            .iter()
            .filter_map(|(&key, (telem, _))| {
                (telem.validated_gen() != Some(current_gen)).then_some(key)
            })
            .collect();
        let pool: Vec<SlotPathKey> = if !unvalidated.is_empty() {
            unvalidated
        } else {
            self.slots.keys().copied().collect()
        };
        let probe_seq =
            self.machine
                .next_probe_action(!pool.is_empty(), now_ms, hard_deadline_ms)?;
        let chosen = pool[self.probe_cursor % pool.len()];
        self.probe_cursor = self.probe_cursor.wrapping_add(1);
        Some(PathProbeAction {
            path: chosen,
            probe_seq,
            binding_gen: current_gen,
            scheduled_at_ms: now_ms,
        })
    }
}

/// Encode an authenticated `PathProbe` (`0x04`) Stealth Envelope.
pub fn encode_path_probe_packet(keys: &TransportSessionKeys, pkt_counter: u64,
    msg: &PathProbeMessage) -> Result<Vec<u8>, NatError> {
    let payload = msg.to_cbor()?;
    let pkt = encode_stealth_envelope(&keys.k_tx, &keys.k_hp_tx, keys.session_id, pkt_counter,
        FrameType::PathProbe, &payload, 16, None)?;
    Ok(pkt)
}

/// Decode and authenticate an incoming `PathProbe` (`0x04`) Stealth Envelope.
pub fn decode_path_probe_packet(keys: &TransportSessionKeys, replay_window: &mut ReplayWindow65536,
    datagram: &[u8]) -> Result<(u64, PathProbeMessage), NatError> {
    let dec = decode_stealth_envelope(&keys.k_rx, &keys.k_hp_rx, keys.session_id, None, replay_window,
        datagram)?;
    if dec.frame_type != FrameType::PathProbe {
        return Err(NatError::PathProbeFailed(
            "expected FrameType::PathProbe (0x04)",
        ));
    }
    let msg = PathProbeMessage::from_cbor(&dec.inner_payload)?;
    Ok((dec.pkt_counter, msg))
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;
    use core::net::{Ipv4Addr, SocketAddrV4};
    #[kani::proof]
    fn prove_poisson_delay_bounds_and_least_action_scoring() {
        let u: u64 = kani::any();
        let mean_ms = u128::from(DIRECT_UPGRADE_INTERVAL_SECS) * 1_000;
        let d = poisson_delay_from_u64_sample(mean_ms, u);
        assert!(d >= Duration::from_millis(7_500) && d <= Duration::from_secs(DIRECT_UPGRADE_INTERVAL_SECS * 4));
        assert!(poisson_delay_from_u64_sample(1_000, u) >= Duration::from_millis(1));
        let rtt: u64 = kani::any();
        kani::assume(rtt <= 10_000);
        assert_eq!(path_physical_action_ms(PathKind::LanDirect, 0), 0);
        assert_eq!(path_physical_action_ms(PathKind::PeerDerpRelay, 0), 2_500);
        assert!(path_physical_action_ms(PathKind::BirthdayPunched, 12) < path_physical_action_ms(PathKind::LanDirect, 8_000));
        let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 9), 51820));
        let mut state = ActivePathState::direct(DirectPathKind::BirthdayPunched, addr, 12);
        assert!(!state.apply_probe_outcome(PathKind::LanDirect, Some(addr), true, 8_000, MAX_ACCEPTABLE_PROBE_RTT_MS));
        assert!(state.apply_probe_outcome(PathKind::LanDirect, Some(addr), true, 10, MAX_ACCEPTABLE_PROBE_RTT_MS));
    }
}
