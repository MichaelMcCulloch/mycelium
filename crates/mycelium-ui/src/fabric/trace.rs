// SPDX-License-Identifier: AGPL-3.0-or-later
//! Deterministic Flight-Recorder Debug Trace Capture & Simulation Replayer
//! for the unified `SpacetimeBackend` fabric.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use serde::{Deserialize, Serialize};

use super::types::{
    BurdenEwmaBps, ByteCount, ConductanceQ16, DeviceCount, DeviceId, DropTag, DurationMs,
    EntityId, EpochNum, HlcInstant, PairModeKind, PeerCount, RecordCount, RecordEditKind,
    RetentionSecs, RootId, ScopeId, SprayQuota, SymbolCount, TraceBlob, TraceMediumKind, TraceSeq,
};
use crate::error::UiError;

/// Typed capture state for [`FabricTraceSink`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum TraceCaptureMode {
    Enabled,
    Disabled,
}

impl TraceCaptureMode {
    #[inline] #[must_use] pub const fn is_enabled(self) -> bool { matches!(self, Self::Enabled) }
}

/// Strongly-typed flight-recorder trace event emitted by a backend observer node.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FabricTraceEvent {
    pub seq: TraceSeq,
    pub at: HlcInstant,
    pub observer_root: RootId,
    pub observer_device: DeviceId,
    pub kind: FabricTraceKind,
}

/// Typed event payload variants captured by [`FabricTraceSink`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum FabricTraceKind {
    PeerLinkUp { peer_device: DeviceId, peer_root: RootId, medium: TraceMediumKind, mode: PairModeKind },
    PeerLinkDown { peer_device: DeviceId },
    IbltSyncEmitted { peer_device: DeviceId, cell_count: SymbolCount, wire_bytes: ByteCount },
    IbltPeelResolved { peer_device: DeviceId, peeled_cleanly: bool, local_only: SymbolCount, remote_only: SymbolCount },
    RecordSealed { scope: ScopeId, entity: EntityId, edit_kind: RecordEditKind, payload_bytes: ByteCount, direct_fanout: PeerCount, custody_fanout: PeerCount },
    RecordAdmitted { scope: ScopeId, entity: EntityId, author: RootId, from_cloaked_custody: bool, wire_bytes: ByteCount },
    RecordRejected { scope: ScopeId, entity: EntityId },
    CustodyStored { drop_tag: DropTag, entity: EntityId, quota: SprayQuota, payload_bytes: ByteCount, burden_ewma: BurdenEwmaBps },
    CustodyNullified { drop_tag: DropTag, entity: EntityId, delivery_rtt: RetentionSecs },
    ScopeEpochAdvanced { scope: ScopeId, epoch: EpochNum, member_count: PeerCount },
    NetworkConditionChanged { medium: TraceMediumKind, latency: DurationMs, drop_ppm: ConductanceQ16 },
}

#[derive(Debug)]
struct FabricTraceRingState {
    next_seq: TraceSeq,
    observer_high_water: BTreeMap<(RootId, DeviceId), HlcInstant>,
    events: VecDeque<FabricTraceEvent>,
}

/// Thread-safe bounded ring-buffer flight recorder with a zero-overhead atomic fast-path when disabled.
#[derive(Debug)]
pub struct FabricTraceSink {
    capacity: RecordCount,
    enabled: AtomicBool,
    ring: Mutex<FabricTraceRingState>,
}

impl FabricTraceSink {
    #[must_use] pub fn new_enabled(capacity: RecordCount) -> Self { Self::with_mode(capacity, TraceCaptureMode::Enabled) }
    #[must_use] pub fn new_disabled(capacity: RecordCount) -> Self { Self::with_mode(capacity, TraceCaptureMode::Disabled) }
    #[must_use] pub fn with_mode(capacity: RecordCount, mode: TraceCaptureMode) -> Self {
        Self {
            capacity,
            enabled: AtomicBool::new(mode.is_enabled()),
            ring: Mutex::new(FabricTraceRingState {
                next_seq: TraceSeq::new(1),
                observer_high_water: BTreeMap::new(),
                events: VecDeque::with_capacity(capacity.get().min(4096)),
            }),
        }
    }
    #[inline] #[must_use] pub fn is_enabled(&self) -> bool { self.enabled.load(Ordering::Relaxed) }
    pub fn set_mode(&self, mode: TraceCaptureMode) { self.enabled.store(mode.is_enabled(), Ordering::Relaxed); }
    #[inline] #[must_use] pub const fn capacity(&self) -> RecordCount { self.capacity }
    #[must_use] pub fn len(&self) -> RecordCount { RecordCount::new(self.ring.lock().map_or(0, |g| g.events.len())) }
    #[must_use] pub fn is_empty(&self) -> bool { self.len().get() == 0 }
    pub fn clear(&self) {
        if let Ok(mut guard) = self.ring.lock() {
            guard.events.clear();
            guard.observer_high_water.clear();
        }
    }

    /// Record a trace event if enabled; returns `None` immediately in ~0 ns when disabled.
    pub fn record(&self, at: HlcInstant, observer_root: RootId, observer_device: DeviceId, kind: FabricTraceKind) -> Option<TraceSeq> {
        if !self.is_enabled() { return None; }
        let mut guard = self.ring.lock().ok()?;
        let seq = guard.next_seq;
        guard.next_seq = seq.saturating_add(TraceSeq::new(1));
        if self.capacity.get() == 0 { return Some(seq); }
        let effective_at = match guard.observer_high_water.get_mut(&(observer_root, observer_device)) {
            Some(hw) => {
                if at > *hw { *hw = at; }
                *hw
            }
            None => {
                guard.observer_high_water.insert((observer_root, observer_device), at);
                at
            }
        };
        while guard.events.len() >= self.capacity.get() { let _ = guard.events.pop_front(); }
        guard.events.push_back(FabricTraceEvent { seq, at: effective_at, observer_root, observer_device, kind });
        Some(seq)
    }

    #[must_use] pub fn snapshot(&self) -> Vec<FabricTraceEvent> { self.ring.lock().map(|g| g.events.iter().cloned().collect()).unwrap_or_default() }
    pub fn export_cbor(&self) -> Result<TraceBlob, UiError> { to_cbor_bytes(&self.snapshot()) }
    pub fn export_jsonl(&self) -> Result<TraceBlob, UiError> { to_jsonl_bytes(&self.snapshot()) }
    pub fn import_cbor(blob: &TraceBlob) -> Result<Vec<FabricTraceEvent>, UiError> { from_cbor_bytes(blob) }
    pub fn import_jsonl(blob: &TraceBlob) -> Result<Vec<FabricTraceEvent>, UiError> { from_jsonl_bytes(blob) }
}

pub fn to_cbor_bytes(events: &[FabricTraceEvent]) -> Result<TraceBlob, UiError> {
    let mut out = Vec::with_capacity(events.len().saturating_mul(96));
    ciborium::into_writer(&events, &mut out).map_err(|e| UiError::InvalidIpcRequest(format!("encode trace CBOR: {e}")))?;
    Ok(TraceBlob::from_vec(out))
}

pub fn from_cbor_bytes(blob: &TraceBlob) -> Result<Vec<FabricTraceEvent>, UiError> {
    if blob.is_empty() { return Err(UiError::InvalidIpcRequest("empty trace CBOR blob".into())); }
    ciborium::from_reader(blob.as_bytes()).map_err(|e| UiError::InvalidIpcRequest(format!("decode trace CBOR: {e}")))
}

pub fn to_jsonl_bytes(events: &[FabricTraceEvent]) -> Result<TraceBlob, UiError> {
    let mut out = Vec::with_capacity(events.len().saturating_mul(160));
    for ev in events { serde_json::to_writer(&mut out, ev)?; out.push(b'\n'); }
    Ok(TraceBlob::from_vec(out))
}

pub fn from_jsonl_bytes(blob: &TraceBlob) -> Result<Vec<FabricTraceEvent>, UiError> {
    let text = std::str::from_utf8(blob.as_bytes()).map_err(|e| UiError::InvalidIpcRequest(format!("invalid UTF-8 in trace JSONL: {e}")))?;
    let mut out = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if !trimmed.is_empty() { out.push(serde_json::from_str::<FabricTraceEvent>(trimmed)?); }
    }
    Ok(out)
}

// ============================================================================
// Deterministic Simulation Replayer & Invariant Auditor
// ============================================================================

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct ActivePeerLink {
    pub peer_device: DeviceId,
    pub peer_root: RootId,
    pub medium: TraceMediumKind,
    pub mode: PairModeKind,
    pub established_at: HlcInstant,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct ActiveCustodySlot {
    pub drop_tag: DropTag,
    pub entity: EntityId,
    pub quota: SprayQuota,
    pub payload_bytes: ByteCount,
    pub burden_ewma: BurdenEwmaBps,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct ReconstructedMediumCondition {
    pub latency: DurationMs,
    pub drop_ppm: ConductanceQ16,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct ReconstructedNodeTimeline {
    pub root_id: RootId,
    pub device_id: DeviceId,
    pub active_links: BTreeMap<DeviceId, ActivePeerLink>,
    pub timeline: Vec<FabricTraceEvent>,
    pub iblt_syncs_emitted: RecordCount,
    pub iblt_symbols_emitted: SymbolCount,
    pub iblt_wire_bytes: ByteCount,
    pub iblt_clean_peels: RecordCount,
    pub records_sealed: RecordCount,
    pub records_admitted: RecordCount,
    pub records_rejected: RecordCount,
    pub custody_stored: RecordCount,
    pub custody_nullified: RecordCount,
    pub current_custody_bytes: ByteCount,
    pub peak_custody_bytes: ByteCount,
    pub active_custody: Vec<ActiveCustodySlot>,
    pub latest_scope_epochs: BTreeMap<ScopeId, EpochNum>,
    pub medium_conditions: BTreeMap<TraceMediumKind, ReconstructedMediumCondition>,
    pub first_at: HlcInstant,
    pub last_at: HlcInstant,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum TraceAuditViolation {
    NonMonotonicSeq { observer_root: RootId, observer_device: DeviceId, prev_seq: TraceSeq, got_seq: TraceSeq },
    HlcRegression { observer_root: RootId, observer_device: DeviceId, prev_at: HlcInstant, got_at: HlcInstant },
    PostNullifierReadmission { observer_device: DeviceId, entity: EntityId, seq: TraceSeq },
    QuiescentDemandBurst { observer_device: DeviceId, peer_device: DeviceId, seq: TraceSeq },
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct TraceReplayReport {
    pub event_count: RecordCount,
    pub observer_count: DeviceCount,
    pub total_iblt_syncs: RecordCount,
    pub total_iblt_wire_bytes: ByteCount,
    pub total_records_sealed: RecordCount,
    pub total_records_admitted: RecordCount,
    pub total_records_rejected: RecordCount,
    pub total_custody_stored: RecordCount,
    pub total_custody_nullified: RecordCount,
    pub active_custody_entries: RecordCount,
    pub peak_custody_bytes: ByteCount,
    pub node_timelines: Vec<ReconstructedNodeTimeline>,
    pub violations: Vec<TraceAuditViolation>,
}

impl TraceReplayReport {
    #[inline] #[must_use] pub fn is_clean(&self) -> bool { self.violations.is_empty() }
    #[must_use] pub fn node_timeline(&self, device: DeviceId) -> Option<&ReconstructedNodeTimeline> {
        self.node_timelines.iter().find(|n| n.device_id == device)
    }
}

struct NodeReplayAcc {
    root_id: RootId,
    device_id: DeviceId,
    last_seq: TraceSeq,
    last_at: HlcInstant,
    first_at: HlcInstant,
    active_links: BTreeMap<DeviceId, ActivePeerLink>,
    timeline: Vec<FabricTraceEvent>,
    iblt_syncs_emitted: RecordCount,
    iblt_symbols_emitted: SymbolCount,
    iblt_wire_bytes: ByteCount,
    iblt_clean_peels: RecordCount,
    records_sealed: RecordCount,
    records_admitted: RecordCount,
    records_rejected: RecordCount,
    custody_stored: RecordCount,
    custody_nullified: RecordCount,
    current_custody_bytes: ByteCount,
    peak_custody_bytes: ByteCount,
    active_custody: BTreeMap<(DropTag, EntityId), ActiveCustodySlot>,
    nullified_entities: BTreeSet<(DropTag, EntityId)>,
    quiescent_peers: BTreeSet<DeviceId>,
    latest_scope_epochs: BTreeMap<ScopeId, EpochNum>,
    medium_conditions: BTreeMap<TraceMediumKind, ReconstructedMediumCondition>,
}

impl NodeReplayAcc {
    fn new(ev: &FabricTraceEvent) -> Self {
        Self {
            root_id: ev.observer_root,
            device_id: ev.observer_device,
            last_seq: ev.seq,
            last_at: ev.at,
            first_at: ev.at,
            active_links: BTreeMap::new(),
            timeline: Vec::new(),
            iblt_syncs_emitted: RecordCount::ZERO,
            iblt_symbols_emitted: SymbolCount::ZERO,
            iblt_wire_bytes: ByteCount::ZERO,
            iblt_clean_peels: RecordCount::ZERO,
            records_sealed: RecordCount::ZERO,
            records_admitted: RecordCount::ZERO,
            records_rejected: RecordCount::ZERO,
            custody_stored: RecordCount::ZERO,
            custody_nullified: RecordCount::ZERO,
            current_custody_bytes: ByteCount::ZERO,
            peak_custody_bytes: ByteCount::ZERO,
            active_custody: BTreeMap::new(),
            nullified_entities: BTreeSet::new(),
            quiescent_peers: BTreeSet::new(),
            latest_scope_epochs: BTreeMap::new(),
            medium_conditions: BTreeMap::new(),
        }
    }

    fn into_timeline(self) -> ReconstructedNodeTimeline {
        ReconstructedNodeTimeline {
            root_id: self.root_id,
            device_id: self.device_id,
            active_links: self.active_links,
            timeline: self.timeline,
            iblt_syncs_emitted: self.iblt_syncs_emitted,
            iblt_symbols_emitted: self.iblt_symbols_emitted,
            iblt_wire_bytes: self.iblt_wire_bytes,
            iblt_clean_peels: self.iblt_clean_peels,
            records_sealed: self.records_sealed,
            records_admitted: self.records_admitted,
            records_rejected: self.records_rejected,
            custody_stored: self.custody_stored,
            custody_nullified: self.custody_nullified,
            current_custody_bytes: self.current_custody_bytes,
            peak_custody_bytes: self.peak_custody_bytes,
            active_custody: self.active_custody.into_values().collect(),
            latest_scope_epochs: self.latest_scope_epochs,
            medium_conditions: self.medium_conditions,
            first_at: self.first_at,
            last_at: self.last_at,
        }
    }
}

/// Deterministic state-machine trace replayer and invariant auditor.
#[derive(Clone, Copy, Debug, Default)]
pub struct TraceReplayer;

impl TraceReplayer {
    #[must_use]
    pub fn audit(events: &[FabricTraceEvent]) -> TraceReplayReport {
        let mut nodes: BTreeMap<(RootId, DeviceId), NodeReplayAcc> = BTreeMap::new();
        let mut violations = Vec::new();
        let (mut total_iblt_syncs, mut total_iblt_wire_bytes) = (RecordCount::ZERO, ByteCount::ZERO);
        let (mut total_records_sealed, mut total_records_admitted, mut total_records_rejected) =
            (RecordCount::ZERO, RecordCount::ZERO, RecordCount::ZERO);
        let (mut total_custody_stored, mut total_custody_nullified) = (RecordCount::ZERO, RecordCount::ZERO);
        let (mut global_custody_bytes, mut peak_custody_bytes) = (ByteCount::ZERO, ByteCount::ZERO);

        for ev in events {
            let key = (ev.observer_root, ev.observer_device);
            let is_new = !nodes.contains_key(&key);
            let node = nodes.entry(key).or_insert_with(|| NodeReplayAcc::new(ev));

            if !is_new {
                if ev.seq <= node.last_seq {
                    violations.push(TraceAuditViolation::NonMonotonicSeq {
                        observer_root: ev.observer_root,
                        observer_device: ev.observer_device,
                        prev_seq: node.last_seq,
                        got_seq: ev.seq,
                    });
                }
                if ev.at < node.last_at {
                    violations.push(TraceAuditViolation::HlcRegression {
                        observer_root: ev.observer_root,
                        observer_device: ev.observer_device,
                        prev_at: node.last_at,
                        got_at: ev.at,
                    });
                }
                node.last_seq = ev.seq;
                if ev.at > node.last_at { node.last_at = ev.at; }
            }

            node.timeline.push(ev.clone());

            match ev.kind {
                FabricTraceKind::PeerLinkUp { peer_device, peer_root, medium, mode } => {
                    node.active_links.insert(peer_device, ActivePeerLink { peer_device, peer_root, medium, mode, established_at: ev.at });
                    node.quiescent_peers.remove(&peer_device);
                }
                FabricTraceKind::PeerLinkDown { peer_device } => {
                    node.active_links.remove(&peer_device);
                    node.quiescent_peers.remove(&peer_device);
                }
                FabricTraceKind::IbltSyncEmitted { peer_device, cell_count, wire_bytes } => {
                    if node.quiescent_peers.contains(&peer_device) {
                        violations.push(TraceAuditViolation::QuiescentDemandBurst { observer_device: ev.observer_device, peer_device, seq: ev.seq });
                    }
                    node.iblt_syncs_emitted = node.iblt_syncs_emitted.saturating_add(RecordCount::new(1));
                    node.iblt_symbols_emitted = node.iblt_symbols_emitted.saturating_add(cell_count);
                    node.iblt_wire_bytes = node.iblt_wire_bytes.saturating_add(wire_bytes);
                    total_iblt_syncs = total_iblt_syncs.saturating_add(RecordCount::new(1));
                    total_iblt_wire_bytes = total_iblt_wire_bytes.saturating_add(wire_bytes);
                }
                FabricTraceKind::IbltPeelResolved { peer_device, peeled_cleanly, local_only, remote_only } => {
                    if peeled_cleanly && local_only.get() == 0 && remote_only.get() == 0 {
                        node.quiescent_peers.insert(peer_device);
                        node.iblt_clean_peels = node.iblt_clean_peels.saturating_add(RecordCount::new(1));
                    } else {
                        node.quiescent_peers.remove(&peer_device);
                    }
                }
                FabricTraceKind::RecordSealed { .. } => {
                    node.records_sealed = node.records_sealed.saturating_add(RecordCount::new(1));
                    total_records_sealed = total_records_sealed.saturating_add(RecordCount::new(1));
                    node.quiescent_peers.clear();
                }
                FabricTraceKind::RecordAdmitted { scope, entity, from_cloaked_custody, .. } => {
                    let scope_as_drop = DropTag::from_raw_bytes(*scope.as_bytes());
                    let readmitted_nullified = node.nullified_entities.contains(&(scope_as_drop, entity))
                        || (from_cloaked_custody
                            && node.nullified_entities.iter().any(|&(_, e)| e == entity));
                    if readmitted_nullified {
                        violations.push(TraceAuditViolation::PostNullifierReadmission { observer_device: ev.observer_device, entity, seq: ev.seq });
                    }
                    node.records_admitted = node.records_admitted.saturating_add(RecordCount::new(1));
                    total_records_admitted = total_records_admitted.saturating_add(RecordCount::new(1));
                    node.quiescent_peers.clear();
                }
                FabricTraceKind::RecordRejected { .. } => {
                    node.records_rejected = node.records_rejected.saturating_add(RecordCount::new(1));
                    total_records_rejected = total_records_rejected.saturating_add(RecordCount::new(1));
                }
                FabricTraceKind::CustodyStored { drop_tag, entity, quota, payload_bytes, burden_ewma } => {
                    if node.nullified_entities.contains(&(drop_tag, entity)) {
                        violations.push(TraceAuditViolation::PostNullifierReadmission { observer_device: ev.observer_device, entity, seq: ev.seq });
                    }
                    node.custody_stored = node.custody_stored.saturating_add(RecordCount::new(1));
                    total_custody_stored = total_custody_stored.saturating_add(RecordCount::new(1));
                    let slot = ActiveCustodySlot { drop_tag, entity, quota, payload_bytes, burden_ewma };
                    if let Some(prev) = node.active_custody.insert((drop_tag, entity), slot) {
                        node.current_custody_bytes = node.current_custody_bytes.saturating_sub(prev.payload_bytes);
                        global_custody_bytes = global_custody_bytes.saturating_sub(prev.payload_bytes);
                    }
                    node.current_custody_bytes = node.current_custody_bytes.saturating_add(payload_bytes);
                    global_custody_bytes = global_custody_bytes.saturating_add(payload_bytes);
                    if node.current_custody_bytes > node.peak_custody_bytes { node.peak_custody_bytes = node.current_custody_bytes; }
                    if global_custody_bytes > peak_custody_bytes { peak_custody_bytes = global_custody_bytes; }
                    node.quiescent_peers.clear();
                }
                FabricTraceKind::CustodyNullified { drop_tag, entity, .. } => {
                    node.custody_nullified = node.custody_nullified.saturating_add(RecordCount::new(1));
                    total_custody_nullified = total_custody_nullified.saturating_add(RecordCount::new(1));
                    node.nullified_entities.insert((drop_tag, entity));
                    if let Some(removed) = node.active_custody.remove(&(drop_tag, entity)) {
                        node.current_custody_bytes = node.current_custody_bytes.saturating_sub(removed.payload_bytes);
                        global_custody_bytes = global_custody_bytes.saturating_sub(removed.payload_bytes);
                    }
                    node.quiescent_peers.clear();
                }
                FabricTraceKind::ScopeEpochAdvanced { scope, epoch, .. } => {
                    node.latest_scope_epochs.insert(scope, epoch);
                    node.quiescent_peers.clear();
                }
                FabricTraceKind::NetworkConditionChanged { medium, latency, drop_ppm } => {
                    node.medium_conditions.insert(medium, ReconstructedMediumCondition { latency, drop_ppm });
                }
            }
        }

        let active_custody_entries = RecordCount::new(nodes.values().map(|n| n.active_custody.len()).sum());
        let observer_count = DeviceCount::new(nodes.len());
        let node_timelines = nodes.into_values().map(NodeReplayAcc::into_timeline).collect();
        TraceReplayReport {
            event_count: RecordCount::new(events.len()),
            observer_count,
            total_iblt_syncs,
            total_iblt_wire_bytes,
            total_records_sealed,
            total_records_admitted,
            total_records_rejected,
            total_custody_stored,
            total_custody_nullified,
            active_custody_entries,
            peak_custody_bytes,
            node_timelines,
            violations,
        }
    }

    pub fn replay_and_audit(events: &[FabricTraceEvent]) -> Result<TraceReplayReport, UiError> {
        let report = Self::audit(events);
        if let Some(first) = report.violations.first() {
            return Err(UiError::InvalidIpcRequest(format!(
                "trace audit detected {} invariant violation(s); first: {first:?}",
                report.violations.len()
            )));
        }
        Ok(report)
    }
}

pub fn replay_and_audit_trace(events: &[FabricTraceEvent]) -> Result<TraceReplayReport, UiError> {
    TraceReplayer::replay_and_audit(events)
}

// ============================================================================
// Unit Tests (>= 2:1 test:code ratio)
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fabric::types::{HlcLogical, HlcPhysicalMs, RecordEditKind};
    use std::sync::Arc;

    fn rid(b: u8) -> RootId {
        RootId::from_raw_bytes([b; 32])
    }

    fn did(b: u8) -> DeviceId {
        DeviceId::from_raw_bytes([b; 32])
    }

    fn sid(b: u8) -> ScopeId {
        ScopeId::from_raw_bytes([b; 32])
    }

    fn eid(b: u8) -> EntityId {
        EntityId::from_raw_bytes([b; 32])
    }

    fn dtag(b: u8) -> DropTag {
        DropTag::from_raw_bytes([b; 32])
    }

    fn hlc(ms: u64, log: u32) -> HlcInstant {
        HlcInstant::new(HlcPhysicalMs::new(ms), HlcLogical::new(log))
    }

    #[test]
    fn disabled_sink_fast_path_and_ring_wraparound_behave_deterministically() {
        let sink = FabricTraceSink::new_disabled(RecordCount::new(4));
        assert!(!sink.is_enabled());
        assert!(sink.is_empty());
        assert_eq!(sink.capacity(), RecordCount::new(4));
        for i in 0..10u8 {
            assert_eq!(
                sink.record(
                    hlc(100 + u64::from(i), 0),
                    rid(1),
                    did(1),
                    FabricTraceKind::RecordRejected {
                        scope: sid(1),
                        entity: eid(i),
                    },
                ),
                None
            );
        }
        assert!(sink.is_empty());
        assert!(sink.snapshot().is_empty());

        sink.set_mode(TraceCaptureMode::Enabled);
        assert!(sink.is_enabled());
        for i in 1..=7u8 {
            let seq = sink
                .record(
                    hlc(200 + u64::from(i), 0),
                    rid(1),
                    did(1),
                    FabricTraceKind::RecordRejected {
                        scope: sid(1),
                        entity: eid(i),
                    },
                )
                .unwrap();
            assert_eq!(seq, TraceSeq::new(u64::from(i)));
        }
        assert_eq!(sink.len(), RecordCount::new(4));
        let snap = sink.snapshot();
        assert_eq!(
            snap.iter().map(|e| e.seq.get()).collect::<Vec<_>>(),
            vec![4, 5, 6, 7]
        );

        sink.set_mode(TraceCaptureMode::Disabled);
        assert_eq!(
            sink.record(
                hlc(999, 0),
                rid(1),
                did(1),
                FabricTraceKind::PeerLinkDown {
                    peer_device: did(2)
                },
            ),
            None
        );
        assert_eq!(sink.len(), RecordCount::new(4));

        sink.clear();
        assert!(sink.is_empty());

        let zero_cap = FabricTraceSink::new_enabled(RecordCount::ZERO);
        assert_eq!(
            zero_cap.record(
                hlc(10, 0),
                rid(1),
                did(1),
                FabricTraceKind::PeerLinkDown {
                    peer_device: did(2)
                },
            ),
            Some(TraceSeq::new(1))
        );
        assert!(zero_cap.is_empty());

        let one_cap = FabricTraceSink::new_enabled(RecordCount::new(1));
        let _ = one_cap.record(
            hlc(1, 0),
            rid(1),
            did(1),
            FabricTraceKind::PeerLinkDown {
                peer_device: did(2)
            },
        );
        let _ = one_cap.record(
            hlc(2, 0),
            rid(1),
            did(1),
            FabricTraceKind::PeerLinkDown {
                peer_device: did(3)
            },
        );
        assert_eq!(one_cap.len(), RecordCount::new(1));
        assert_eq!(one_cap.snapshot()[0].seq, TraceSeq::new(2));
    }

    #[test]
    fn concurrent_threads_record_unique_monotonic_sequences() {
        let sink = Arc::new(FabricTraceSink::new_enabled(RecordCount::new(128)));
        let mut handles = Vec::new();
        for t in 0..4u8 {
            let s = Arc::clone(&sink);
            handles.push(std::thread::spawn(move || {
                let mut seqs = Vec::new();
                for i in 0..16u64 {
                    let seq = s
                        .record(
                            hlc(1_000 + i, u32::from(t)),
                            rid(t + 1),
                            did(t + 1),
                            FabricTraceKind::RecordRejected {
                                scope: sid(1),
                                entity: eid(t),
                            },
                        )
                        .unwrap();
                    seqs.push(seq.get());
                }
                seqs
            }));
        }
        let mut all_seqs = Vec::new();
        for h in handles {
            all_seqs.extend(h.join().unwrap());
        }
        all_seqs.sort_unstable();
        all_seqs.dedup();
        assert_eq!(all_seqs.len(), 64);
        assert_eq!(sink.len(), RecordCount::new(64));
    }

    #[test]
    fn concurrent_same_observer_out_of_order_hlc_clamps_monotonically_and_passes_audit() {
        let sink = Arc::new(FabricTraceSink::new_enabled(RecordCount::new(512)));
        let obs_r = rid(0x84);
        let obs_d = did(0x8A);
        let other_r = rid(0x99);
        let other_d = did(0x9A);

        // Exact CI #34491 regression: newer HLC acquires mutex before an older pre-captured HLC
        let s1 = sink
            .record(
                hlc(1_798_081_465_306, 7),
                obs_r,
                obs_d,
                FabricTraceKind::RecordRejected {
                    scope: sid(1),
                    entity: eid(1),
                },
            )
            .unwrap();
        let s2 = sink
            .record(
                hlc(1_798_081_465_269, 0),
                obs_r,
                obs_d,
                FabricTraceKind::RecordRejected {
                    scope: sid(1),
                    entity: eid(2),
                },
            )
            .unwrap();
        // Distinct observer must keep its own independent clock watermark
        let s3 = sink
            .record(
                hlc(1_798_081_000_000, 0),
                other_r,
                other_d,
                FabricTraceKind::RecordRejected {
                    scope: sid(1),
                    entity: eid(3),
                },
            )
            .unwrap();
        assert_eq!((s1.get(), s2.get(), s3.get()), (1, 2, 3));

        // Stress concurrent multi-thread out-of-order HLC submissions on the same observer
        let barrier = Arc::new(std::sync::Barrier::new(6));
        let mut handles = Vec::new();
        for t in 0..6u8 {
            let s = Arc::clone(&sink);
            let b = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                b.wait();
                for step in 0..32u64 {
                    // Intentionally jitter timestamps backward & forward across threads
                    let jittered_ms = 1_798_081_465_300 + (step * 7) - u64::from(t) * 11;
                    let logical = u32::from(t) ^ ((step as u32) & 3);
                    s.record(
                        hlc(jittered_ms, logical),
                        obs_r,
                        obs_d,
                        FabricTraceKind::RecordRejected {
                            scope: sid(2),
                            entity: eid(t.wrapping_add(step as u8)),
                        },
                    )
                    .unwrap();
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }

        let snap = sink.snapshot();
        assert_eq!(snap.len(), 3 + 6 * 32);
        // Ring entries must be strictly sequential in `seq` (assigned inside the ring mutex)
        for (idx, ev) in snap.iter().enumerate() {
            assert_eq!(ev.seq, TraceSeq::new((idx as u64) + 1));
        }
        assert_eq!(snap[0].at, hlc(1_798_081_465_306, 7));
        assert_eq!(snap[1].at, hlc(1_798_081_465_306, 7));
        assert_eq!(snap[2].at, hlc(1_798_081_000_000, 0));

        let report = replay_and_audit_trace(&snap).expect("multi-thread trace must audit cleanly");
        assert!(report.is_clean());
    }

    #[test]
    fn cbor_and_jsonl_roundtrips_preserve_every_variant_and_reject_corrupt_blobs() {
        let sink = FabricTraceSink::new_enabled(RecordCount::new(64));
        let r_a = rid(0xA0);
        let d_a = did(0xA1);
        let r_b = rid(0xB0);
        let d_b = did(0xB1);

        let kinds = vec![
            FabricTraceKind::PeerLinkUp {
                peer_device: d_b,
                peer_root: r_b,
                medium: TraceMediumKind::DirectIp,
                mode: PairModeKind::StandingContact,
            },
            FabricTraceKind::PeerLinkUp {
                peer_device: did(0xC1),
                peer_root: rid(0xC0),
                medium: TraceMediumKind::ProximityL2,
                mode: PairModeKind::SoftBridge,
            },
            FabricTraceKind::IbltSyncEmitted {
                peer_device: d_b,
                cell_count: SymbolCount::new(32),
                wire_bytes: ByteCount::new(1024),
            },
            FabricTraceKind::IbltPeelResolved {
                peer_device: d_b,
                peeled_cleanly: false,
                local_only: SymbolCount::new(2),
                remote_only: SymbolCount::new(3),
            },
            FabricTraceKind::IbltPeelResolved {
                peer_device: d_b,
                peeled_cleanly: true,
                local_only: SymbolCount::ZERO,
                remote_only: SymbolCount::ZERO,
            },
            FabricTraceKind::RecordSealed {
                scope: sid(0x10),
                entity: eid(0x20),
                edit_kind: RecordEditKind::Genesis,
                payload_bytes: ByteCount::new(256),
                direct_fanout: PeerCount::new(2),
                custody_fanout: PeerCount::new(1),
            },
            FabricTraceKind::RecordSealed {
                scope: sid(0x10),
                entity: eid(0x20),
                edit_kind: RecordEditKind::Edit,
                payload_bytes: ByteCount::new(300),
                direct_fanout: PeerCount::new(2),
                custody_fanout: PeerCount::new(0),
            },
            FabricTraceKind::RecordAdmitted {
                scope: sid(0x10),
                entity: eid(0x21),
                author: r_b,
                from_cloaked_custody: true,
                wire_bytes: ByteCount::new(384),
            },
            FabricTraceKind::RecordRejected {
                scope: sid(0x10),
                entity: eid(0x22),
            },
            FabricTraceKind::CustodyStored {
                drop_tag: dtag(0x30),
                entity: eid(0x31),
                quota: SprayQuota::new_clamped(4),
                payload_bytes: ByteCount::new(512),
                burden_ewma: BurdenEwmaBps::new(4096),
            },
            FabricTraceKind::CustodyNullified {
                drop_tag: dtag(0x30),
                entity: eid(0x31),
                delivery_rtt: RetentionSecs::new(3),
            },
            FabricTraceKind::ScopeEpochAdvanced {
                scope: sid(0x10),
                epoch: EpochNum::new(2),
                member_count: PeerCount::new(5),
            },
            FabricTraceKind::NetworkConditionChanged {
                medium: TraceMediumKind::BlindRelay,
                latency: DurationMs::new(85),
                drop_ppm: ConductanceQ16::new(750),
            },
            FabricTraceKind::PeerLinkDown { peer_device: d_b },
        ];

        for (idx, kind) in kinds.into_iter().enumerate() {
            sink.record(hlc(10_000 + idx as u64, 0), r_a, d_a, kind);
        }

        let original = sink.snapshot();
        let cbor_blob = sink.export_cbor().unwrap();
        assert!(!cbor_blob.is_empty());
        assert_eq!(FabricTraceSink::import_cbor(&cbor_blob).unwrap(), original);

        let jsonl_blob = sink.export_jsonl().unwrap();
        assert_eq!(FabricTraceSink::import_jsonl(&jsonl_blob).unwrap(), original);

        // Blank lines in JSONL are skipped cleanly
        let mut padded_jsonl = jsonl_blob.as_bytes().to_vec();
        padded_jsonl.extend_from_slice(b"\n   \n\n");
        assert_eq!(
            from_jsonl_bytes(&TraceBlob::from_vec(padded_jsonl)).unwrap(),
            original
        );

        // Empty JSONL yields empty vec, while empty CBOR fails
        assert!(from_jsonl_bytes(&TraceBlob::from_vec(Vec::new())).unwrap().is_empty());
        assert!(from_cbor_bytes(&TraceBlob::from_vec(Vec::new())).is_err());
        assert!(from_cbor_bytes(&TraceBlob::from_vec(vec![0xFF, 0x00, 0x11])).is_err());
        assert!(from_jsonl_bytes(&TraceBlob::from_vec(vec![0xFF, 0xFE])).is_err());
        assert!(from_jsonl_bytes(&TraceBlob::from_vec(b"{not-valid-json}\n".to_vec())).is_err());
    }

    #[test]
    fn multi_node_and_multi_device_constellation_replay_tracks_all_metrics() {
        let alice_r = rid(0x01);
        let alice_phone = did(0x11);
        let alice_desktop = did(0x12);
        let bob_r = rid(0x02);
        let bob_d = did(0x22);
        let carol_r = rid(0x03);
        let carol_d = did(0x33);
        let sink = FabricTraceSink::new_enabled(RecordCount::new(128));

        // Alice has two devices under one sovereign RootId
        sink.record(
            hlc(1000, 0),
            alice_r,
            alice_phone,
            FabricTraceKind::PeerLinkUp {
                peer_device: alice_desktop,
                peer_root: alice_r,
                medium: TraceMediumKind::ProximityL2,
                mode: PairModeKind::StandingContact,
            },
        );
        sink.record(
            hlc(1001, 0),
            alice_r,
            alice_desktop,
            FabricTraceKind::PeerLinkUp {
                peer_device: alice_phone,
                peer_root: alice_r,
                medium: TraceMediumKind::ProximityL2,
                mode: PairModeKind::StandingContact,
            },
        );
        sink.record(
            hlc(1002, 0),
            alice_r,
            alice_phone,
            FabricTraceKind::PeerLinkUp {
                peer_device: bob_d,
                peer_root: bob_r,
                medium: TraceMediumKind::DirectIp,
                mode: PairModeKind::StandingContact,
            },
        );
        sink.record(
            hlc(1003, 0),
            bob_r,
            bob_d,
            FabricTraceKind::PeerLinkUp {
                peer_device: alice_phone,
                peer_root: alice_r,
                medium: TraceMediumKind::DirectIp,
                mode: PairModeKind::StandingContact,
            },
        );
        sink.record(
            hlc(1004, 0),
            bob_r,
            bob_d,
            FabricTraceKind::PeerLinkUp {
                peer_device: carol_d,
                peer_root: carol_r,
                medium: TraceMediumKind::BlindRelay,
                mode: PairModeKind::SoftBridge,
            },
        );
        sink.record(
            hlc(1005, 0),
            carol_r,
            carol_d,
            FabricTraceKind::PeerLinkUp {
                peer_device: bob_d,
                peer_root: bob_r,
                medium: TraceMediumKind::BlindRelay,
                mode: PairModeKind::SoftBridge,
            },
        );

        let pair_ac = ScopeId::pair(alice_r, carol_r);
        let msg_eid = eid(0x90);
        let outer_1 = eid(0x91);
        let outer_2 = eid(0x92);
        let drop_1 = dtag(0xA1);
        let drop_2 = dtag(0xA2);

        sink.record(
            hlc(1010, 0),
            alice_r,
            alice_phone,
            FabricTraceKind::RecordSealed {
                scope: pair_ac,
                entity: msg_eid,
                edit_kind: RecordEditKind::Genesis,
                payload_bytes: ByteCount::new(1024),
                direct_fanout: PeerCount::new(1),
                custody_fanout: PeerCount::new(1),
            },
        );
        sink.record(
            hlc(1012, 0),
            alice_r,
            alice_phone,
            FabricTraceKind::IbltSyncEmitted {
                peer_device: bob_d,
                cell_count: SymbolCount::new(16),
                wire_bytes: ByteCount::new(768),
            },
        );
        sink.record(
            hlc(1015, 0),
            bob_r,
            bob_d,
            FabricTraceKind::CustodyStored {
                drop_tag: drop_1,
                entity: outer_1,
                quota: SprayQuota::new_clamped(3),
                payload_bytes: ByteCount::new(1200),
                burden_ewma: BurdenEwmaBps::new(2400),
            },
        );
        sink.record(
            hlc(1016, 0),
            bob_r,
            bob_d,
            FabricTraceKind::CustodyStored {
                drop_tag: drop_2,
                entity: outer_2,
                quota: SprayQuota::new_clamped(2),
                payload_bytes: ByteCount::new(800),
                burden_ewma: BurdenEwmaBps::new(2800),
            },
        );
        sink.record(
            hlc(1017, 0),
            bob_r,
            bob_d,
            FabricTraceKind::IbltSyncEmitted {
                peer_device: carol_d,
                cell_count: SymbolCount::new(16),
                wire_bytes: ByteCount::new(768),
            },
        );
        sink.record(
            hlc(1020, 0),
            carol_r,
            carol_d,
            FabricTraceKind::RecordAdmitted {
                scope: pair_ac,
                entity: msg_eid,
                author: alice_r,
                from_cloaked_custody: true,
                wire_bytes: ByteCount::new(1200),
            },
        );
        sink.record(
            hlc(1021, 0),
            carol_r,
            carol_d,
            FabricTraceKind::RecordRejected {
                scope: pair_ac,
                entity: eid(0x99),
            },
        );
        sink.record(
            hlc(1025, 0),
            bob_r,
            bob_d,
            FabricTraceKind::CustodyNullified {
                drop_tag: drop_1,
                entity: outer_1,
                delivery_rtt: RetentionSecs::new(1),
            },
        );
        sink.record(
            hlc(1030, 0),
            alice_r,
            alice_phone,
            FabricTraceKind::IbltPeelResolved {
                peer_device: bob_d,
                peeled_cleanly: true,
                local_only: SymbolCount::ZERO,
                remote_only: SymbolCount::ZERO,
            },
        );
        // ScopeEpochAdvanced clears quiescence before next sync
        sink.record(
            hlc(1040, 0),
            alice_r,
            alice_phone,
            FabricTraceKind::ScopeEpochAdvanced {
                scope: pair_ac,
                epoch: EpochNum::new(2),
                member_count: PeerCount::new(2),
            },
        );
        sink.record(
            hlc(1041, 0),
            alice_r,
            alice_phone,
            FabricTraceKind::IbltSyncEmitted {
                peer_device: bob_d,
                cell_count: SymbolCount::new(8),
                wire_bytes: ByteCount::new(256),
            },
        );
        sink.record(
            hlc(1050, 0),
            carol_r,
            carol_d,
            FabricTraceKind::NetworkConditionChanged {
                medium: TraceMediumKind::BlindRelay,
                latency: DurationMs::new(120),
                drop_ppm: ConductanceQ16::new(200),
            },
        );

        let events = sink.snapshot();
        let report = replay_and_audit_trace(&events).unwrap();
        assert!(report.is_clean());
        assert_eq!(report.event_count, RecordCount::new(events.len()));
        assert_eq!(report.observer_count, DeviceCount::new(4));
        assert_eq!(report.total_iblt_syncs, RecordCount::new(3));
        assert_eq!(report.total_iblt_wire_bytes, ByteCount::new(768 + 768 + 256));
        assert_eq!(report.total_records_sealed, RecordCount::new(1));
        assert_eq!(report.total_records_admitted, RecordCount::new(1));
        assert_eq!(report.total_records_rejected, RecordCount::new(1));
        assert_eq!(report.total_custody_stored, RecordCount::new(2));
        assert_eq!(report.total_custody_nullified, RecordCount::new(1));
        assert_eq!(report.active_custody_entries, RecordCount::new(1));
        assert_eq!(report.peak_custody_bytes, ByteCount::new(2000));

        let bob_tl = report.node_timeline(bob_d).unwrap();
        assert_eq!(bob_tl.active_links.len(), 2);
        assert_eq!(bob_tl.current_custody_bytes, ByteCount::new(800));
        assert_eq!(bob_tl.peak_custody_bytes, ByteCount::new(2000));
        assert_eq!(bob_tl.active_custody.len(), 1);
        assert_eq!(bob_tl.active_custody[0].entity, outer_2);

        let alice_p_tl = report.node_timeline(alice_phone).unwrap();
        assert_eq!(alice_p_tl.root_id, alice_r);
        assert_eq!(alice_p_tl.active_links.len(), 2);
        assert_eq!(alice_p_tl.iblt_symbols_emitted, SymbolCount::new(24));
        assert_eq!(alice_p_tl.iblt_clean_peels, RecordCount::new(1));
        assert_eq!(alice_p_tl.latest_scope_epochs.get(&pair_ac), Some(&EpochNum::new(2)));
        assert_eq!(alice_p_tl.first_at, hlc(1000, 0));
        assert_eq!(alice_p_tl.last_at, hlc(1041, 0));

        let alice_d_tl = report.node_timeline(alice_desktop).unwrap();
        assert_eq!(alice_d_tl.root_id, alice_r);
        assert_eq!(alice_d_tl.active_links.len(), 1);

        let carol_tl = report.node_timeline(carol_d).unwrap();
        assert_eq!(
            carol_tl.medium_conditions.get(&TraceMediumKind::BlindRelay),
            Some(&ReconstructedMediumCondition {
                latency: DurationMs::new(120),
                drop_ppm: ConductanceQ16::new(200),
            })
        );
        assert!(report.node_timeline(did(0xFF)).is_none());
    }

    #[test]
    fn replayer_detects_every_causal_nullifier_and_quiescent_violation_variant() {
        let r1 = rid(0x01);
        let d1 = did(0x11);
        let d2 = did(0x22);
        let scope = sid(0x44);
        let entity = eid(0x55);
        let drop = dtag(0x66);

        // 1. Equal seq + backward HLC physical
        let bad_seq_hlc = vec![
            FabricTraceEvent {
                seq: TraceSeq::new(5),
                at: hlc(2000, 1),
                observer_root: r1,
                observer_device: d1,
                kind: FabricTraceKind::RecordRejected { scope, entity },
            },
            FabricTraceEvent {
                seq: TraceSeq::new(5),
                at: hlc(1999, 9),
                observer_root: r1,
                observer_device: d1,
                kind: FabricTraceKind::RecordRejected { scope, entity },
            },
        ];
        assert!(replay_and_audit_trace(&bad_seq_hlc).is_err());
        let rep1 = TraceReplayer::audit(&bad_seq_hlc);
        assert!(!rep1.is_clean());
        assert_eq!(rep1.violations.len(), 2);
        assert!(matches!(rep1.violations[0], TraceAuditViolation::NonMonotonicSeq { .. }));
        assert!(matches!(rep1.violations[1], TraceAuditViolation::HlcRegression { .. }));

        // 2. Decreasing seq + same physical with decreasing logical
        let bad_logical = vec![
            FabricTraceEvent {
                seq: TraceSeq::new(2),
                at: hlc(2000, 3),
                observer_root: r1,
                observer_device: d1,
                kind: FabricTraceKind::RecordRejected { scope, entity },
            },
            FabricTraceEvent {
                seq: TraceSeq::new(1),
                at: hlc(2000, 2),
                observer_root: r1,
                observer_device: d1,
                kind: FabricTraceKind::RecordRejected { scope, entity },
            },
        ];
        let rep_log = TraceReplayer::audit(&bad_logical);
        assert_eq!(rep_log.violations.len(), 2);

        // 3. Post-nullifier re-admission via RecordAdmitted AND CustodyStored
        let post_null = vec![
            FabricTraceEvent {
                seq: TraceSeq::new(1),
                at: hlc(1000, 0),
                observer_root: r1,
                observer_device: d1,
                kind: FabricTraceKind::CustodyStored {
                    drop_tag: drop,
                    entity,
                    quota: SprayQuota::new_clamped(2),
                    payload_bytes: ByteCount::new(400),
                    burden_ewma: BurdenEwmaBps::new(100),
                },
            },
            FabricTraceEvent {
                seq: TraceSeq::new(2),
                at: hlc(1001, 0),
                observer_root: r1,
                observer_device: d1,
                kind: FabricTraceKind::CustodyNullified {
                    drop_tag: drop,
                    entity,
                    delivery_rtt: RetentionSecs::new(1),
                },
            },
            FabricTraceEvent {
                seq: TraceSeq::new(3),
                at: hlc(1002, 0),
                observer_root: r1,
                observer_device: d1,
                kind: FabricTraceKind::RecordAdmitted {
                    scope,
                    entity,
                    author: r1,
                    from_cloaked_custody: true,
                    wire_bytes: ByteCount::new(400),
                },
            },
            FabricTraceEvent {
                seq: TraceSeq::new(4),
                at: hlc(1003, 0),
                observer_root: r1,
                observer_device: d1,
                kind: FabricTraceKind::CustodyStored {
                    drop_tag: drop,
                    entity,
                    quota: SprayQuota::new_clamped(2),
                    payload_bytes: ByteCount::new(400),
                    burden_ewma: BurdenEwmaBps::new(100),
                },
            },
        ];
        let rep_null = TraceReplayer::audit(&post_null);
        assert_eq!(rep_null.violations.len(), 2);
        assert_eq!(
            rep_null.violations[0],
            TraceAuditViolation::PostNullifierReadmission {
                observer_device: d1,
                entity,
                seq: TraceSeq::new(3),
            }
        );
        assert_eq!(
            rep_null.violations[1],
            TraceAuditViolation::PostNullifierReadmission {
                observer_device: d1,
                entity,
                seq: TraceSeq::new(4),
            }
        );

        // 4. Quiescent demand burst detection
        let burst = vec![
            FabricTraceEvent {
                seq: TraceSeq::new(1),
                at: hlc(1000, 0),
                observer_root: r1,
                observer_device: d1,
                kind: FabricTraceKind::IbltPeelResolved {
                    peer_device: d2,
                    peeled_cleanly: true,
                    local_only: SymbolCount::ZERO,
                    remote_only: SymbolCount::ZERO,
                },
            },
            FabricTraceEvent {
                seq: TraceSeq::new(2),
                at: hlc(1001, 0),
                observer_root: r1,
                observer_device: d1,
                kind: FabricTraceKind::IbltSyncEmitted {
                    peer_device: d2,
                    cell_count: SymbolCount::new(16),
                    wire_bytes: ByteCount::new(512),
                },
            },
        ];
        let rep_burst = TraceReplayer::audit(&burst);
        assert_eq!(
            rep_burst.violations,
            vec![TraceAuditViolation::QuiescentDemandBurst {
                observer_device: d1,
                peer_device: d2,
                seq: TraceSeq::new(2),
            }]
        );
    }

    #[test]
    fn quiescence_clears_on_local_mutations_link_events_and_nonzero_peels() {
        let r1 = rid(0x01);
        let d1 = did(0x11);
        let r2 = rid(0x02);
        let d2 = did(0x22);
        let d3 = did(0x33);
        let scope = sid(0x44);
        let entity = eid(0x55);
        let drop = dtag(0x66);
        let sink = FabricTraceSink::new_enabled(RecordCount::new(64));

        // Quiescent with d2, then cleared by RecordSealed -> valid sync to d2
        sink.record(
            hlc(100, 0),
            r1,
            d1,
            FabricTraceKind::IbltPeelResolved {
                peer_device: d2,
                peeled_cleanly: true,
                local_only: SymbolCount::ZERO,
                remote_only: SymbolCount::ZERO,
            },
        );
        // Sync to DIFFERENT peer d3 is NOT quiescent!
        sink.record(
            hlc(101, 0),
            r1,
            d1,
            FabricTraceKind::IbltSyncEmitted {
                peer_device: d3,
                cell_count: SymbolCount::new(8),
                wire_bytes: ByteCount::new(256),
            },
        );
        sink.record(
            hlc(102, 0),
            r1,
            d1,
            FabricTraceKind::RecordSealed {
                scope,
                entity,
                edit_kind: RecordEditKind::Edit,
                payload_bytes: ByteCount::new(64),
                direct_fanout: PeerCount::new(1),
                custody_fanout: PeerCount::ZERO,
            },
        );
        sink.record(
            hlc(103, 0),
            r1,
            d1,
            FabricTraceKind::IbltSyncEmitted {
                peer_device: d2,
                cell_count: SymbolCount::new(8),
                wire_bytes: ByteCount::new(256),
            },
        );

        // Quiescent again, cleared by PeerLinkDown + PeerLinkUp
        sink.record(
            hlc(104, 0),
            r1,
            d1,
            FabricTraceKind::IbltPeelResolved {
                peer_device: d2,
                peeled_cleanly: true,
                local_only: SymbolCount::ZERO,
                remote_only: SymbolCount::ZERO,
            },
        );
        sink.record(
            hlc(105, 0),
            r1,
            d1,
            FabricTraceKind::PeerLinkDown { peer_device: d2 },
        );
        sink.record(
            hlc(106, 0),
            r1,
            d1,
            FabricTraceKind::PeerLinkUp {
                peer_device: d2,
                peer_root: r2,
                medium: TraceMediumKind::DirectIp,
                mode: PairModeKind::StandingContact,
            },
        );
        sink.record(
            hlc(107, 0),
            r1,
            d1,
            FabricTraceKind::IbltSyncEmitted {
                peer_device: d2,
                cell_count: SymbolCount::new(8),
                wire_bytes: ByteCount::new(256),
            },
        );

        // Non-zero peel (remote_only > 0) does NOT mark link quiescent
        sink.record(
            hlc(108, 0),
            r1,
            d1,
            FabricTraceKind::IbltPeelResolved {
                peer_device: d2,
                peeled_cleanly: true,
                local_only: SymbolCount::ZERO,
                remote_only: SymbolCount::new(3),
            },
        );
        sink.record(
            hlc(109, 0),
            r1,
            d1,
            FabricTraceKind::IbltSyncEmitted {
                peer_device: d2,
                cell_count: SymbolCount::new(8),
                wire_bytes: ByteCount::new(256),
            },
        );

        // Unmatched pre-window nullifier does not underflow custody bytes
        sink.record(
            hlc(110, 0),
            r1,
            d1,
            FabricTraceKind::CustodyNullified {
                drop_tag: drop,
                entity: eid(0x77),
                delivery_rtt: RetentionSecs::new(2),
            },
        );

        let report = replay_and_audit_trace(&sink.snapshot()).unwrap();
        assert!(report.is_clean());
        let tl = report.node_timeline(d1).unwrap();
        assert_eq!(tl.current_custody_bytes, ByteCount::ZERO);
        assert_eq!(tl.iblt_clean_peels, RecordCount::new(2));
        assert_eq!(tl.iblt_syncs_emitted, RecordCount::new(4));
    }

    #[test]
    fn custody_overwrite_and_link_churn_maintain_exact_byte_conservation() {
        let r1 = rid(0x01);
        let d1 = did(0x11);
        let r2 = rid(0x02);
        let d2 = did(0x22);
        let e_a = eid(0x55);
        let e_b = eid(0x56);
        let drop_a = dtag(0x66);
        let drop_b = dtag(0x67);

        let events = vec![
            FabricTraceEvent {
                seq: TraceSeq::new(1),
                at: hlc(100, 0),
                observer_root: r1,
                observer_device: d1,
                kind: FabricTraceKind::PeerLinkUp {
                    peer_device: d2,
                    peer_root: r2,
                    medium: TraceMediumKind::ProximityL2,
                    mode: PairModeKind::SoftBridge,
                },
            },
            FabricTraceEvent {
                seq: TraceSeq::new(2),
                at: hlc(101, 0),
                observer_root: r1,
                observer_device: d1,
                kind: FabricTraceKind::CustodyStored {
                    drop_tag: drop_a,
                    entity: e_a,
                    quota: SprayQuota::new_clamped(2),
                    payload_bytes: ByteCount::new(500),
                    burden_ewma: BurdenEwmaBps::new(100),
                },
            },
            FabricTraceEvent {
                seq: TraceSeq::new(3),
                at: hlc(102, 0),
                observer_root: r1,
                observer_device: d1,
                kind: FabricTraceKind::CustodyStored {
                    drop_tag: drop_a,
                    entity: e_a,
                    quota: SprayQuota::new_clamped(1),
                    payload_bytes: ByteCount::new(300),
                    burden_ewma: BurdenEwmaBps::new(200),
                },
            },
            FabricTraceEvent {
                seq: TraceSeq::new(4),
                at: hlc(103, 0),
                observer_root: r1,
                observer_device: d1,
                kind: FabricTraceKind::CustodyStored {
                    drop_tag: drop_b,
                    entity: e_b,
                    quota: SprayQuota::new_clamped(4),
                    payload_bytes: ByteCount::new(700),
                    burden_ewma: BurdenEwmaBps::new(300),
                },
            },
            FabricTraceEvent {
                seq: TraceSeq::new(5),
                at: hlc(104, 0),
                observer_root: r1,
                observer_device: d1,
                kind: FabricTraceKind::CustodyNullified {
                    drop_tag: drop_a,
                    entity: e_a,
                    delivery_rtt: RetentionSecs::new(5),
                },
            },
            FabricTraceEvent {
                seq: TraceSeq::new(6),
                at: hlc(105, 0),
                observer_root: r1,
                observer_device: d1,
                kind: FabricTraceKind::PeerLinkDown { peer_device: d2 },
            },
        ];

        let report = replay_and_audit_trace(&events).unwrap();
        let tl = report.node_timeline(d1).unwrap();
        assert!(tl.active_links.is_empty());
        assert_eq!(tl.current_custody_bytes, ByteCount::new(700));
        assert_eq!(tl.peak_custody_bytes, ByteCount::new(1000));
        assert_eq!(report.peak_custody_bytes, ByteCount::new(1000));
        assert_eq!(tl.active_custody.len(), 1);
        assert_eq!(tl.active_custody[0].entity, e_b);
        assert_eq!(tl.active_custody[0].quota, SprayQuota::new_clamped(4));

        // Report itself serializes cleanly through CBOR
        let mut cbor = Vec::new();
        ciborium::into_writer(&report, &mut cbor).unwrap();
        let dec: TraceReplayReport = ciborium::from_reader(cbor.as_slice()).unwrap();
        assert_eq!(dec, report);

        // Distinct drop_tag with same EntityId does NOT false-positive PostNullifierReadmission
        let distinct_drop_events = vec![
            FabricTraceEvent {
                seq: TraceSeq::new(1),
                at: hlc(200, 0),
                observer_root: r1,
                observer_device: d1,
                kind: FabricTraceKind::CustodyNullified {
                    drop_tag: drop_a,
                    entity: e_a,
                    delivery_rtt: RetentionSecs::new(1),
                },
            },
            FabricTraceEvent {
                seq: TraceSeq::new(2),
                at: hlc(201, 0),
                observer_root: r1,
                observer_device: d1,
                kind: FabricTraceKind::CustodyStored {
                    drop_tag: drop_b,
                    entity: e_a,
                    quota: SprayQuota::new_clamped(2),
                    payload_bytes: ByteCount::new(128),
                    burden_ewma: BurdenEwmaBps::new(64),
                },
            },
        ];
        assert!(TraceReplayer::audit(&distinct_drop_events).is_clean());
    }

    #[test]
    fn trace_replayer_detects_all_four_violation_variants_and_tracks_quiescence_resets_across_mutations() {
        let r1 = rid(0x11);
        let d1 = did(0x12);
        let r2 = rid(0x21);
        let d2 = did(0x22);
        let sc = sid(0x31);
        let en = eid(0x41);
        let dt = dtag(0x51);

        // 1. `NonMonotonicSeq` & `HlcRegression` detection:
        let regressed = vec![
            FabricTraceEvent {
                seq: TraceSeq::new(5),
                at: hlc(500, 2),
                observer_root: r1,
                observer_device: d1,
                kind: FabricTraceKind::PeerLinkUp {
                    peer_device: d2,
                    peer_root: r2,
                    medium: TraceMediumKind::DirectIp,
                    mode: PairModeKind::StandingContact,
                },
            },
            FabricTraceEvent {
                seq: TraceSeq::new(5), // duplicate / non-monotonic seq!
                at: hlc(499, 9),       // HLC physical regression!
                observer_root: r1,
                observer_device: d1,
                kind: FabricTraceKind::PeerLinkDown { peer_device: d2 },
            },
        ];
        let rep_reg = TraceReplayer::audit(&regressed);
        assert!(!rep_reg.is_clean());
        assert!(
            rep_reg
                .violations
                .iter()
                .any(|v| matches!(v, TraceAuditViolation::NonMonotonicSeq { .. }))
        );
        assert!(
            rep_reg
                .violations
                .iter()
                .any(|v| matches!(v, TraceAuditViolation::HlcRegression { .. }))
        );
        assert!(replay_and_audit_trace(&regressed).is_err());

        // 2. `QuiescentDemandBurst`: emitting `IbltSyncEmitted` to `d2` immediately after a zero-delta
        //    clean peel (`peeled_cleanly: true, local_only: 0, remote_only: 0`) WITHOUT any intervening
        //    record seal/admit/custody/epoch/link-up event MUST flag `QuiescentDemandBurst`!
        let quiescent_burst = vec![
            FabricTraceEvent {
                seq: TraceSeq::new(1),
                at: hlc(1_000, 0),
                observer_root: r1,
                observer_device: d1,
                kind: FabricTraceKind::IbltPeelResolved {
                    peer_device: d2,
                    peeled_cleanly: true,
                    local_only: SymbolCount::ZERO,
                    remote_only: SymbolCount::ZERO,
                },
            },
            FabricTraceEvent {
                seq: TraceSeq::new(2),
                at: hlc(1_005, 0),
                observer_root: r1,
                observer_device: d1,
                kind: FabricTraceKind::IbltSyncEmitted {
                    peer_device: d2,
                    cell_count: SymbolCount::new(64),
                    wire_bytes: ByteCount::new(1_200),
                },
            },
        ];
        let rep_qburst = TraceReplayer::audit(&quiescent_burst);
        assert_eq!(
            rep_qburst.violations,
            vec![TraceAuditViolation::QuiescentDemandBurst {
                observer_device: d1,
                peer_device: d2,
                seq: TraceSeq::new(2),
            }]
        );

        // Conversely, if a local `RecordSealed` (or `ScopeEpochAdvanced`) occurs after zero-delta peel,
        // quiescence clears legitimately and the subsequent `IbltSyncEmitted` audits cleanly!
        let legitimate_wake = vec![
            quiescent_burst[0].clone(),
            FabricTraceEvent {
                seq: TraceSeq::new(2),
                at: hlc(1_002, 0),
                observer_root: r1,
                observer_device: d1,
                kind: FabricTraceKind::ScopeEpochAdvanced {
                    scope: sc,
                    epoch: EpochNum::new(2),
                    member_count: PeerCount::new(3),
                },
            },
            FabricTraceEvent {
                seq: TraceSeq::new(3),
                at: hlc(1_005, 0),
                ..quiescent_burst[1].clone()
            },
        ];
        assert!(replay_and_audit_trace(&legitimate_wake).is_ok());

        // 3. `PostNullifierReadmission`: storing a custody drop OR admitting a cloaked custody record
        //    after `(dt, en)` has already been nullified on the same observer MUST flag `PostNullifierReadmission`!
        let post_null_custody = vec![
            FabricTraceEvent {
                seq: TraceSeq::new(1),
                at: hlc(2_000, 0),
                observer_root: r1,
                observer_device: d1,
                kind: FabricTraceKind::CustodyNullified {
                    drop_tag: dt,
                    entity: en,
                    delivery_rtt: RetentionSecs::new(4),
                },
            },
            FabricTraceEvent {
                seq: TraceSeq::new(2),
                at: hlc(2_010, 0),
                observer_root: r1,
                observer_device: d1,
                kind: FabricTraceKind::CustodyStored {
                    drop_tag: dt,
                    entity: en,
                    quota: SprayQuota::new_clamped(2),
                    payload_bytes: ByteCount::new(512),
                    burden_ewma: BurdenEwmaBps::new(100),
                },
            },
            FabricTraceEvent {
                seq: TraceSeq::new(3),
                at: hlc(2_020, 0),
                observer_root: r1,
                observer_device: d1,
                kind: FabricTraceKind::RecordAdmitted {
                    scope: sc,
                    entity: en,
                    author: r2,
                    from_cloaked_custody: true,
                    wire_bytes: ByteCount::new(512),
                },
            },
        ];
        let rep_pnull = TraceReplayer::audit(&post_null_custody);
        assert_eq!(rep_pnull.violations.len(), 2);
        assert!(
            rep_pnull
                .violations
                .iter()
                .all(|v| matches!(v, TraceAuditViolation::PostNullifierReadmission { entity, .. } if *entity == en))
        );
    }
}
