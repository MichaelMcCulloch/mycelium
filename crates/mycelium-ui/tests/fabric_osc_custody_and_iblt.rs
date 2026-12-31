// SPDX-License-Identifier: AGPL-3.0-or-later
#![forbid(unsafe_code)]
#![allow(clippy::too_many_arguments)]

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use mycelium_caps::{DeterministicScopeSeed, ScopeRatchetManager};
use mycelium_data::spacetime_capsule::{
    CAPSULE_FLAG_CLOAKED_CUSTODY, CAPSULE_FLAG_CUSTODY_NULLIFIER, CAPSULE_FLAG_EDITED,
    CAPSULE_FLAG_TOMBSTONE, IncrementalRatelessStore, L2_BEACON_MAGIC, L2_CAP_BLE5_EXT_ADV,
    L2_CAP_LINK_UNICAST, L2_CAP_WIFI_AWARE_NAN, rateless_symbol_maps_digest,
};
use mycelium_data::verified_frontier_data::RATELESS_INITIAL_PREFIX_CELLS;
use mycelium_data::{
    L2CustodyBeacon64, RatelessPeelOutcome, ScopePolicy, SpacetimeCapsule,
    SpacetimeCapsuleHeader, peel_rateless_difference,
};
use mycelium_ui::fabric::{
    AppVisibility, CapsuleDigest, ClockSkewMs, CustodyAckTracking, EndpointSpec, EntityId,
    FabricEvent, FabricHandle, FabricRecord, FabricTraceEvent, FabricTraceKind, FabricTraceSink,
    FeedRing, MulticastPermission, OpaqueRecordPayload, PairModeKind, ParentFold, PeerCount,
    PutRecordRequest, RecordCount, RecordEditKind, RootId, ScopeId, ScopeTier, VaultDirPath,
    replay_and_audit_trace,
};
use mycelium_ui::verified_kernels::{
    compute_cumulative_rateless_demand_window, compute_quiescent_sync_action,
    select_cloaked_dyadic_tier_bytes,
};
use mycelium_ui::{
    ClientServerSpacetimeBackend, MeshSpacetimeBackend, MeshSyncFrame, SpacetimeBackend,
    SpacetimeHubServer, UiError,
};

// ============================================================================
// Shared P+T+T-DD Integration Test Harness (Zero-Fluff, NVMe-Backed Temp Vaults)
// ============================================================================

static TEST_VAULT_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempVaultDir {
    path: PathBuf,
}

impl TempVaultDir {
    fn new(tag: &str) -> Self {
        let seq = TEST_VAULT_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = PathBuf::from("/var/tmp").join(format!(
            "myc-osc-ptt-{tag}-{}-{seq}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create /var/tmp test vault dir");
        Self { path }
    }

    fn vault_dir(&self) -> VaultDirPath {
        VaultDirPath::from_path(&self.path)
    }
}

impl Drop for TempVaultDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

async fn wait_until_line<F, Fut>(timeout_ms: u64, line: u32, mut pred: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let start = std::time::Instant::now();
    while !pred().await {
        assert!(
            start.elapsed().as_millis() < u128::from(timeout_ms),
            "timed out after {timeout_ms}ms at line {line} waiting for condition"
        );
        tokio::time::sleep(Duration::from_millis(12)).await;
    }
}

macro_rules! wait_until {
    ($timeout_ms:expr, $pred:expr) => {
        wait_until_line($timeout_ms, line!(), $pred)
    };
}

async fn wait_until_pulsing_line<F, Fut>(
    timeout_ms: u64,
    line: u32,
    nodes: &[&Arc<dyn SpacetimeBackend>],
    mut pred: F,
) where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let start = std::time::Instant::now();
    let mut iter = 0u64;
    while !pred().await {
        assert!(
            start.elapsed().as_millis() < u128::from(timeout_ms),
            "timed out after {timeout_ms}ms at line {line} waiting for pulsing condition (iters={iter})"
        );
        iter += 1;
        if iter == 1 || iter % 4 == 0 {
            for node in nodes {
                let _ = node.trigger_reconciliation_pulse().await;
            }
        }
        tokio::time::sleep(Duration::from_millis(12)).await;
    }
}

macro_rules! wait_until_pulsing {
    ($timeout_ms:expr, $nodes:expr, $pred:expr) => {
        wait_until_pulsing_line($timeout_ms, line!(), $nodes, $pred)
    };
}

fn handle(name: &str) -> FabricHandle {
    FabricHandle::normalize(name).expect("valid fabric handle")
}

fn ep_loopback() -> EndpointSpec {
    EndpointSpec::try_from_str("127.0.0.1:0").expect("valid loopback endpoint")
}

fn make_eid(tag: &str, idx: usize) -> EntityId {
    let mut h = blake3::Hasher::new_derive_key("mycelium-osc-ptt-entity");
    h.update(tag.as_bytes());
    h.update(&(idx as u64).to_le_bytes());
    EntityId::from_raw_bytes(*h.finalize().as_bytes())
}

fn make_digest(tag: &str, idx: usize) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key("mycelium-osc-ptt-digest");
    h.update(tag.as_bytes());
    h.update(&(idx as u64).to_le_bytes());
    *h.finalize().as_bytes()
}

fn make_req(
    scope_id: ScopeId,
    entity_id: EntityId,
    edit_kind: RecordEditKind,
    policy: ScopePolicy,
    payload: &[u8],
    custody_targets: Vec<RootId>,
    custody_ack: CustodyAckTracking,
) -> PutRecordRequest {
    PutRecordRequest {
        scope_id,
        entity_id,
        parent_fold: ParentFold::zero(),
        edit_kind,
        policy,
        payload: OpaqueRecordPayload::from_slice(payload),
        custody_targets,
        extra_direct_peers: Vec::new(),
        custody_ack,
    }
}

async fn spawn_mesh_node(
    dir: &TempVaultDir,
    name: &str,
) -> (Arc<MeshSpacetimeBackend>, Arc<dyn SpacetimeBackend>) {
    let b = MeshSpacetimeBackend::new_in_dir_with_options(&dir.vault_dir(), &ep_loopback(), &handle(name))
        .await
        .expect("spawn mesh node in dir");
    let dyn_b: Arc<dyn SpacetimeBackend> = b.clone();
    (b, dyn_b)
}

async fn pair_backends(a: &Arc<dyn SpacetimeBackend>, b: &Arc<dyn SpacetimeBackend>) {
    let (ticket, _) = b.mint_pair_ticket().await.expect("mint pair ticket");
    a.connect_pair_ticket(&ticket, PairModeKind::StandingContact)
        .await
        .expect("connect pair ticket");
    let a_rid = a.local_root_id().await;
    let b_rid = b.local_root_id().await;
    wait_until!(8_000, || async {
        let ap = a.presence_snapshot().await;
        let bp = b.presence_snapshot().await;
        ap.get(&b_rid).is_some_and(|p| p.online.is_online())
            && bp.get(&a_rid).is_some_and(|p| p.online.is_online())
    })
    .await;
}

async fn wait_for_custody_acked_events(
    rx: &mut tokio::sync::broadcast::Receiver<FabricEvent>,
    expected: &[EntityId],
) {
    let mut remaining: BTreeSet<EntityId> = expected.iter().copied().collect();
    tokio::time::timeout(Duration::from_secs(4), async {
        while !remaining.is_empty() {
            match rx.recv().await {
                Ok(FabricEvent::CustodyAcked { entity_id }) => {
                    remaining.remove(&entity_id);
                }
                Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                    panic!(
                        "fabric event channel closed before CustodyAcked({remaining:?})"
                    );
                }
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for FabricEvent::CustodyAcked({remaining:?})"));
}

async fn wait_for_pair_convergence_and_quiesce(
    nodes: &[&Arc<dyn SpacetimeBackend>],
    sink: &Arc<FabricTraceSink>,
) {
    // Wait until every directed peer pair agrees on its rateless prefix cells.
    wait_until_pulsing!(10_000, nodes, || async {
        for (i, ni) in nodes.iter().enumerate() {
            for (j, nj) in nodes.iter().enumerate() {
                if i == j {
                    continue;
                }
                let j_pid = nj.local_peer_id();
                let i_pid = ni.local_peer_id();
                let presence = ni.presence_snapshot().await;
                if !presence
                    .values()
                    .any(|p| p.online.is_online() && (p.primary_device_id == j_pid || p.device_ids.contains(&j_pid)))
                {
                    continue;
                }
                let ci = ni.peer_rateless_prefix_cells(j_pid).await;
                let cj = nj.peer_rateless_prefix_cells(i_pid).await;
                let peel = peel_rateless_difference(&ci, &cj);
                if !(peel.origin_equal && peel.complete && peel.local_only.is_empty() && peel.remote_only.is_empty()) {
                    return false;
                }
            }
        }
        true
    })
    .await;
    // Trigger synchronized rounds until at least one clean zero-delta IbltPeelResolved is recorded.
    wait_until!(8_000, || async {
        for n in nodes {
            let _ = n.trigger_reconciliation_pulse().await;
        }
        tokio::time::sleep(Duration::from_millis(60)).await;
        count_clean_zero_peels(&sink.snapshot()) >= 1
    })
    .await;
}

fn is_active_sync_trace(e: &FabricTraceEvent) -> bool {
    matches!(
        e.kind,
        FabricTraceKind::RecordAdmitted { .. }
            | FabricTraceKind::IbltPeelResolved {
                peeled_cleanly: false,
                ..
            }
    ) || matches!(
        e.kind,
        FabricTraceKind::IbltPeelResolved {
            local_only,
            remote_only,
            ..
        } if local_only.get() > 0 || remote_only.get() > 0
    ) || matches!(
        e.kind,
        FabricTraceKind::IbltSyncEmitted { cell_count, .. }
            if cell_count.get() > RATELESS_INITIAL_PREFIX_CELLS
    )
}

async fn assert_quiescent_silence(
    nodes: &[&Arc<dyn SpacetimeBackend>],
    sink: &Arc<FabricTraceSink>,
    require_zero_sketches: bool,
) {
    for n in nodes {
        let _ = n.trigger_reconciliation_pulse().await;
    }
    let consecutive_clean = std::sync::atomic::AtomicU8::new(0);
    wait_until!(15_000, || async {
        tokio::time::sleep(Duration::from_millis(180)).await;
        sink.clear();
        let mut all_zero = true;
        for n in nodes {
            if n.trigger_reconciliation_pulse().await.unwrap_or(PeerCount::ZERO) != PeerCount::ZERO {
                all_zero = false;
            }
        }
        tokio::time::sleep(Duration::from_millis(120)).await;
        let round = sink.snapshot();
        if round.iter().any(is_active_sync_trace) {
            consecutive_clean.store(0, Ordering::Relaxed);
            return false;
        }
        if require_zero_sketches {
            let any_sync_or_peel = round.iter().any(|e| {
                matches!(
                    e.kind,
                    FabricTraceKind::IbltSyncEmitted { .. } | FabricTraceKind::IbltPeelResolved { .. }
                )
            });
            if !(all_zero && !any_sync_or_peel) {
                consecutive_clean.store(0, Ordering::Relaxed);
                return false;
            }
        }
        let next = consecutive_clean.fetch_add(1, Ordering::Relaxed) + 1;
        next >= 3
    })
    .await;
    sink.clear();
    for _ in 0..3 {
        tokio::time::sleep(Duration::from_millis(180)).await;
        for n in nodes {
            let emitted = n
                .trigger_reconciliation_pulse()
                .await
                .expect("reconciliation pulse succeeds in quiescence");
            if require_zero_sketches {
                assert_eq!(
                    emitted,
                    PeerCount::ZERO,
                    "quiescent peer must emit 0 sync frames on pulse"
                );
            }
        }
    }
    tokio::time::sleep(Duration::from_millis(120)).await;
    let post_events = sink.snapshot();
    let sync_emitted_count = post_events
        .iter()
        .filter(|e| matches!(e.kind, FabricTraceKind::IbltSyncEmitted { .. }))
        .count();
    let expanded_sync_count = post_events
        .iter()
        .filter(|e| {
            matches!(
                e.kind,
                FabricTraceKind::IbltSyncEmitted { cell_count, .. }
                    if cell_count.get() > RATELESS_INITIAL_PREFIX_CELLS
            )
        })
        .count();
    let non_zero_peel_count = post_events
        .iter()
        .filter(|e| {
            matches!(
                e.kind,
                FabricTraceKind::IbltPeelResolved {
                    peeled_cleanly,
                    local_only,
                    remote_only,
                    ..
                } if !peeled_cleanly || local_only.get() > 0 || remote_only.get() > 0
            )
        })
        .count();
    let peel_resolved_count = post_events
        .iter()
        .filter(|e| matches!(e.kind, FabricTraceKind::IbltPeelResolved { .. }))
        .count();
    let admitted_count = post_events
        .iter()
        .filter(|e| matches!(e.kind, FabricTraceKind::RecordAdmitted { .. }))
        .count();
    assert_eq!(
        expanded_sync_count, 0,
        "expected 0 expanded RatelessDemandFrame syncs during quiescence, saw {expanded_sync_count}"
    );
    assert_eq!(
        non_zero_peel_count, 0,
        "expected 0 non-zero/incomplete IbltPeelResolved (0 demand frames) during quiescence, saw {non_zero_peel_count}"
    );
    assert_eq!(
        admitted_count, 0,
        "expected 0 RecordAdmitted (0 capsule retransmissions) during quiescent silence, saw {admitted_count}"
    );
    if require_zero_sketches {
        assert_eq!(
            sync_emitted_count, 0,
            "expected 0 IbltSyncEmitted during quiescent silence, saw {sync_emitted_count}"
        );
        assert_eq!(
            peel_resolved_count, 0,
            "expected 0 IbltPeelResolved during quiescent silence, saw {peel_resolved_count}"
        );
    }
}

fn count_iblt_sync_events(events: &[FabricTraceEvent]) -> (usize, usize) {
    let mut count = 0usize;
    let mut max_cells = 0usize;
    for ev in events {
        if let FabricTraceKind::IbltSyncEmitted { cell_count, .. } = ev.kind {
            count += 1;
            max_cells = max_cells.max(cell_count.get());
        }
    }
    (count, max_cells)
}

fn count_clean_zero_peels(events: &[FabricTraceEvent]) -> usize {
    events
        .iter()
        .filter(|ev| {
            matches!(
                ev.kind,
                FabricTraceKind::IbltPeelResolved {
                    peeled_cleanly: true,
                    local_only,
                    remote_only,
                    ..
                } if local_only.get() == 0 && remote_only.get() == 0
            )
        })
        .count()
}

fn author_records_out_of_band_spec(
    scope_id: ScopeId,
    tag: &str,
    count: usize,
    policy: ScopePolicy,
) -> Vec<(EntityId, Vec<u8>)> {
    (0..count)
        .map(|i| {
            let eid = make_eid(tag, i);
            let payload = format!("oob-{tag}-record-{i:04}-payload-material").into_bytes();
            (eid, payload)
        })
        .map(|(eid, p)| {
            let _ = (&scope_id, &policy);
            (eid, p)
        })
        .collect()
}

async fn seed_out_of_band_records(
    author: &Arc<dyn SpacetimeBackend>,
    scope_id: ScopeId,
    tag: &str,
    count: usize,
    policy: ScopePolicy,
) -> Vec<(EntityId, Vec<u8>)> {
    let items = author_records_out_of_band_spec(scope_id, tag, count, policy.clone());
    for (eid, payload) in &items {
        author
            .put_record(make_req(
                scope_id,
                *eid,
                RecordEditKind::Genesis,
                policy.clone(),
                payload,
                Vec::new(),
                CustodyAckTracking::Untracked,
            ))
            .await
            .expect("seed out-of-band record");
    }
    items
}

async fn verify_all_records_converged(
    nodes: &[&Arc<dyn SpacetimeBackend>],
    scope_id: ScopeId,
    expected: &[(EntityId, Vec<u8>)],
) {
    for (idx, node) in nodes.iter().enumerate() {
        for (eid, expected_bytes) in expected {
            let rec = node
                .get_record(scope_id, *eid)
                .await
                .unwrap_or_else(|| panic!("node {idx} missing record {eid:?}"));
            assert_eq!(
                rec.payload.as_bytes(),
                expected_bytes.as_slice(),
                "node {idx} payload mismatch for {eid:?}"
            );
            assert!(!rec.is_tombstone);
        }
    }
}

fn generate_all_permutations<T: Clone>(items: &[T]) -> Vec<Vec<T>> {
    if items.len() <= 1 {
        return vec![items.to_vec()];
    }
    let mut out = Vec::new();
    for i in 0..items.len() {
        let mut rest = Vec::with_capacity(items.len() - 1);
        rest.extend_from_slice(&items[..i]);
        rest.extend_from_slice(&items[i + 1..]);
        for mut sub in generate_all_permutations(&rest) {
            let mut perm = Vec::with_capacity(items.len());
            perm.push(items[i].clone());
            perm.append(&mut sub);
            out.push(perm);
        }
    }
    out
}

// ============================================================================
// SECTION 1: Rateless GF(2^64) IBLT Reconciliation & Zero-Delta Quiescent Silence
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn iblt_2node_reconciles_0_1_8_32_95_out_of_band_records_and_quiesces() {
    for &record_count in &[0usize, 1, 8, 32, 95] {
        let dir_a = TempVaultDir::new("iblt2-a");
        let dir_b = TempVaultDir::new("iblt2-b");
        let (_ma, alice) = spawn_mesh_node(&dir_a, "@alice2.myc").await;
        let (_mb, bob) = spawn_mesh_node(&dir_b, "@bob2.myc").await;

        let sink = Arc::new(FabricTraceSink::new_enabled(RecordCount::new(8192)));
        alice.attach_trace_sink(Some(Arc::clone(&sink)));
        bob.attach_trace_sink(Some(Arc::clone(&sink)));

        let alice_rid = alice.local_root_id().await;
        let scope = ScopeId::feed(alice_rid, FeedRing::new(1));
        let tag = format!("2node-{record_count}");
        let expected = seed_out_of_band_records(
            &alice,
            scope,
            &tag,
            record_count,
            ScopePolicy::AuthorContacts1Hop,
        )
        .await;

        // Pair Alice and Bob after records were authored out-of-band.
        pair_backends(&alice, &bob).await;
        let nodes = [&alice, &bob];

        wait_until_pulsing!(12_000, &nodes, || async {
            for (eid, _) in &expected {
                if bob.get_record(scope, *eid).await.is_none() {
                    return false;
                }
            }
            true
        })
        .await;

        verify_all_records_converged(&nodes, scope, &expected).await;
        wait_for_pair_convergence_and_quiesce(&nodes, &sink).await;

        // Verify evaluate_algebraic_diff_for_peer & peer_rateless_prefix_cells on both sides.
        let bob_pid = bob.local_peer_id();
        let alice_pid = alice.local_peer_id();
        let (eq_ab, cnt_ab, lo_ab, ro_ab) = alice
            .evaluate_algebraic_diff_for_peer(bob_pid)
            .await
            .expect("algebraic diff present for Bob");
        let (eq_ba, cnt_ba, lo_ba, ro_ba) = bob
            .evaluate_algebraic_diff_for_peer(alice_pid)
            .await
            .expect("algebraic diff present for Alice");
        assert!(eq_ab && eq_ba);
        assert!(lo_ab.is_empty() && ro_ab.is_empty());
        assert!(lo_ba.is_empty() && ro_ba.is_empty());
        assert_eq!(cnt_ab, cnt_ba);
        assert!(
            cnt_ab.get() >= record_count,
            "rateless store count {} must include all {record_count} records",
            cnt_ab.get()
        );

        let cells_a = alice.peer_rateless_prefix_cells(bob_pid).await;
        let cells_b = bob.peer_rateless_prefix_cells(alice_pid).await;
        assert_eq!(cells_a.len(), RATELESS_INITIAL_PREFIX_CELLS);
        assert_eq!(cells_b.len(), RATELESS_INITIAL_PREFIX_CELLS);
        let peel = peel_rateless_difference(&cells_a, &cells_b);
        assert!(peel.origin_equal && peel.complete);
        assert!(peel.local_only.is_empty() && peel.remote_only.is_empty());

        let events = sink.snapshot();
        let (_syncs, max_cells) = count_iblt_sync_events(&events);
        assert!(
            count_clean_zero_peels(&events) >= 1,
            "expected at least one clean zero-delta IbltPeelResolved for count={record_count}"
        );
        if record_count == 95 {
            assert!(
                max_cells > RATELESS_INITIAL_PREFIX_CELLS,
                "95 records must exceed {RATELESS_INITIAL_PREFIX_CELLS}-cell initial prefix and trigger cumulative RatelessDemandFrame expansion (max_cells={max_cells})"
            );
            let saw_failed_initial_peel = events.iter().any(|ev| {
                matches!(
                    ev.kind,
                    FabricTraceKind::IbltPeelResolved {
                        peeled_cleanly: false,
                        ..
                    }
                )
            });
            assert!(
                saw_failed_initial_peel,
                "95 records must trigger initial partial peel -> RatelessDemandFrame cumulative extension"
            );
        }

        // Empirical confirmation of Verus Scaling Theorem 1: 0 demand frames / 0 retransmissions once converged.
        assert_quiescent_silence(&nodes, &sink, true).await;
        let report = replay_and_audit_trace(&events).expect("trace audit clean");
        assert!(report.is_clean());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn iblt_2node_bidirectional_disjoint_95_records_peels_cumulatively_and_quiesces() {
    let dir_a = TempVaultDir::new("iblt-bidir-a");
    let dir_b = TempVaultDir::new("iblt-bidir-b");
    let (_ma, alice) = spawn_mesh_node(&dir_a, "@alice-bi.myc").await;
    let (_mb, bob) = spawn_mesh_node(&dir_b, "@bob-bi.myc").await;

    let sink = Arc::new(FabricTraceSink::new_enabled(RecordCount::new(8192)));
    alice.attach_trace_sink(Some(Arc::clone(&sink)));
    bob.attach_trace_sink(Some(Arc::clone(&sink)));

    let alice_rid = alice.local_root_id().await;
    let bob_rid = bob.local_root_id().await;
    let scope_a = ScopeId::feed(alice_rid, FeedRing::new(1));
    let scope_b = ScopeId::feed(bob_rid, FeedRing::new(1));

    // 48 from Alice + 47 from Bob = 95 symmetric difference across both nodes.
    let exp_a = seed_out_of_band_records(
        &alice,
        scope_a,
        "bidir-a",
        48,
        ScopePolicy::AuthorContacts1Hop,
    )
    .await;
    let exp_b = seed_out_of_band_records(
        &bob,
        scope_b,
        "bidir-b",
        47,
        ScopePolicy::AuthorContacts1Hop,
    )
    .await;

    pair_backends(&alice, &bob).await;
    let nodes = [&alice, &bob];

    wait_until_pulsing!(12_000, &nodes, || async {
        exp_a.iter().all(|_| true)
            && alice.list_records().await.len() >= 95
            && bob.list_records().await.len() >= 95
    })
    .await;

    verify_all_records_converged(&nodes, scope_a, &exp_a).await;
    verify_all_records_converged(&nodes, scope_b, &exp_b).await;
    wait_for_pair_convergence_and_quiesce(&nodes, &sink).await;

    let events = sink.snapshot();
    let (_syncs, max_cells) = count_iblt_sync_events(&events);
    assert!(
        max_cells > RATELESS_INITIAL_PREFIX_CELLS,
        "95 symmetric-diff records must trigger cumulative RatelessDemandFrame > {RATELESS_INITIAL_PREFIX_CELLS} cells (got {max_cells})"
    );
    assert_quiescent_silence(&nodes, &sink, true).await;
    assert!(replay_and_audit_trace(&events).is_ok());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn iblt_3node_line_reconciles_0_1_8_32_95_foaf_records_and_quiesces() {
    for &record_count in &[0usize, 1, 8, 32, 95] {
        let dir_a = TempVaultDir::new("line3-a");
        let dir_b = TempVaultDir::new("line3-b");
        let dir_c = TempVaultDir::new("line3-c");
        let (_ma, alice) = spawn_mesh_node(&dir_a, "@line-a.myc").await;
        let (_mb, bob) = spawn_mesh_node(&dir_b, "@line-b.myc").await;
        let (_mc, carol) = spawn_mesh_node(&dir_c, "@line-c.myc").await;

        let sink = Arc::new(FabricTraceSink::new_enabled(RecordCount::new(16384)));
        alice.attach_trace_sink(Some(Arc::clone(&sink)));
        bob.attach_trace_sink(Some(Arc::clone(&sink)));
        carol.attach_trace_sink(Some(Arc::clone(&sink)));

        let alice_rid = alice.local_root_id().await;
        let scope = ScopeId::feed(alice_rid, FeedRing::new(2));
        let expected = seed_out_of_band_records(
            &alice,
            scope,
            &format!("line3-{record_count}"),
            record_count,
            ScopePolicy::Contacts2HopFoaf,
        )
        .await;

        // Line topology: Alice <-> Bob <-> Carol (Alice & Carol are 2 hops apart).
        pair_backends(&alice, &bob).await;
        pair_backends(&bob, &carol).await;
        let nodes = [&alice, &bob, &carol];

        wait_until_pulsing!(15_000, &nodes, || async {
            for (eid, _) in &expected {
                if bob.get_record(scope, *eid).await.is_none()
                    || carol.get_record(scope, *eid).await.is_none()
                {
                    return false;
                }
            }
            true
        })
        .await;

        verify_all_records_converged(&nodes, scope, &expected).await;
        wait_for_pair_convergence_and_quiesce(&nodes, &sink).await;

        let (eq_ab, cnt_ab, lo_ab, ro_ab) = alice
            .evaluate_algebraic_diff_for_peer(bob.local_peer_id())
            .await
            .unwrap();
        let (eq_bc, cnt_bc, lo_bc, ro_bc) = bob
            .evaluate_algebraic_diff_for_peer(carol.local_peer_id())
            .await
            .unwrap();
        assert!(eq_ab && eq_bc);
        assert!(lo_ab.is_empty() && ro_ab.is_empty());
        assert!(lo_bc.is_empty() && ro_bc.is_empty());
        assert!(cnt_ab.get() >= record_count && cnt_bc.get() >= record_count);

        let events = sink.snapshot();
        if record_count == 95 {
            let (_syncs, max_cells) = count_iblt_sync_events(&events);
            assert!(
                max_cells > RATELESS_INITIAL_PREFIX_CELLS,
                "3-node line 95-record FOAF sync must expand beyond {RATELESS_INITIAL_PREFIX_CELLS} cells (got {max_cells})"
            );
        }
        assert_quiescent_silence(&nodes, &sink, false).await;
        assert!(replay_and_audit_trace(&events).is_ok());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn iblt_4node_ring_reconciles_0_1_8_32_95_records_and_quiesces() {
    for &record_count in &[0usize, 1, 8, 32, 95] {
        let dir_a = TempVaultDir::new("ring4-a");
        let dir_b = TempVaultDir::new("ring4-b");
        let dir_c = TempVaultDir::new("ring4-c");
        let dir_d = TempVaultDir::new("ring4-d");
        let (_ma, a) = spawn_mesh_node(&dir_a, "@ring-a.myc").await;
        let (_mb, b) = spawn_mesh_node(&dir_b, "@ring-b.myc").await;
        let (_mc, c) = spawn_mesh_node(&dir_c, "@ring-c.myc").await;
        let (_md, d) = spawn_mesh_node(&dir_d, "@ring-d.myc").await;

        let sink = Arc::new(FabricTraceSink::new_enabled(RecordCount::new(16384)));
        a.attach_trace_sink(Some(Arc::clone(&sink)));
        b.attach_trace_sink(Some(Arc::clone(&sink)));
        c.attach_trace_sink(Some(Arc::clone(&sink)));
        d.attach_trace_sink(Some(Arc::clone(&sink)));

        let a_rid = a.local_root_id().await;
        let c_rid = c.local_root_id().await;
        let scope_a = ScopeId::feed(a_rid, FeedRing::new(2));
        let scope_c = ScopeId::feed(c_rid, FeedRing::new(2));
        let half_a = record_count.div_ceil(2);
        let half_c = record_count / 2;

        let exp_a = seed_out_of_band_records(
            &a,
            scope_a,
            &format!("ring4-a-{record_count}"),
            half_a,
            ScopePolicy::Contacts2HopFoaf,
        )
        .await;
        let exp_c = seed_out_of_band_records(
            &c,
            scope_c,
            &format!("ring4-c-{record_count}"),
            half_c,
            ScopePolicy::Contacts2HopFoaf,
        )
        .await;

        // 4-node ring: A <-> B <-> C <-> D <-> A
        pair_backends(&a, &b).await;
        pair_backends(&b, &c).await;
        pair_backends(&c, &d).await;
        pair_backends(&d, &a).await;
        let nodes = [&a, &b, &c, &d];

        wait_until_pulsing!(16_000, &nodes, || async {
            for n in &nodes {
                if n.list_records().await.len() < record_count {
                    return false;
                }
            }
            true
        })
        .await;

        verify_all_records_converged(&nodes, scope_a, &exp_a).await;
        verify_all_records_converged(&nodes, scope_c, &exp_c).await;
        wait_for_pair_convergence_and_quiesce(&nodes, &sink).await;

        let events = sink.snapshot();
        if record_count == 95 {
            let (_syncs, max_cells) = count_iblt_sync_events(&events);
            assert!(
                max_cells > RATELESS_INITIAL_PREFIX_CELLS || count_clean_zero_peels(&events) >= 4,
                "4-node ring 95-record convergence must peel cleanly (max_cells={max_cells})"
            );
        }
        assert_quiescent_silence(&nodes, &sink, false).await;
        assert!(replay_and_audit_trace(&events).is_ok());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn iblt_5node_star_reconciles_0_1_8_32_95_records_and_quiesces() {
    for &record_count in &[0usize, 1, 8, 32, 95] {
        let dir_h = TempVaultDir::new("star5-hub");
        let dir_1 = TempVaultDir::new("star5-l1");
        let dir_2 = TempVaultDir::new("star5-l2");
        let dir_3 = TempVaultDir::new("star5-l3");
        let dir_4 = TempVaultDir::new("star5-l4");
        let (_mh, hub) = spawn_mesh_node(&dir_h, "@star-hub.myc").await;
        let (_m1, l1) = spawn_mesh_node(&dir_1, "@star-l1.myc").await;
        let (_m2, l2) = spawn_mesh_node(&dir_2, "@star-l2.myc").await;
        let (_m3, l3) = spawn_mesh_node(&dir_3, "@star-l3.myc").await;
        let (_m4, l4) = spawn_mesh_node(&dir_4, "@star-l4.myc").await;

        let sink = Arc::new(FabricTraceSink::new_enabled(RecordCount::new(16384)));
        hub.attach_trace_sink(Some(Arc::clone(&sink)));
        l1.attach_trace_sink(Some(Arc::clone(&sink)));
        l2.attach_trace_sink(Some(Arc::clone(&sink)));
        l3.attach_trace_sink(Some(Arc::clone(&sink)));
        l4.attach_trace_sink(Some(Arc::clone(&sink)));

        let l1_rid = l1.local_root_id().await;
        let scope = ScopeId::feed(l1_rid, FeedRing::new(2));
        let expected = seed_out_of_band_records(
            &l1,
            scope,
            &format!("star5-{record_count}"),
            record_count,
            ScopePolicy::Contacts2HopFoaf,
        )
        .await;

        // 5-node star: Hub <-> L1, L2, L3, L4 (leaves only talk to Hub; FOAF bridges L1 -> Hub -> L2..L4).
        pair_backends(&hub, &l1).await;
        pair_backends(&hub, &l2).await;
        pair_backends(&hub, &l3).await;
        pair_backends(&hub, &l4).await;
        let nodes = [&hub, &l1, &l2, &l3, &l4];

        wait_until_pulsing!(18_000, &nodes, || async {
            for n in &nodes {
                if n.list_records().await.len() < record_count {
                    return false;
                }
            }
            true
        })
        .await;

        verify_all_records_converged(&nodes, scope, &expected).await;
        wait_for_pair_convergence_and_quiesce(&nodes, &sink).await;

        for leaf in [&l1, &l2, &l3, &l4] {
            let (eq, cnt, lo, ro) = hub
                .evaluate_algebraic_diff_for_peer(leaf.local_peer_id())
                .await
                .unwrap();
            assert!(eq && lo.is_empty() && ro.is_empty());
            assert!(cnt.get() >= record_count);
        }

        let events = sink.snapshot();
        if record_count == 95 {
            let (_syncs, max_cells) = count_iblt_sync_events(&events);
            assert!(
                max_cells > RATELESS_INITIAL_PREFIX_CELLS,
                "5-node star 95-record sync must trigger cumulative RatelessDemandFrame > {RATELESS_INITIAL_PREFIX_CELLS} cells (got {max_cells})"
            );
        }
        assert_quiescent_silence(&nodes, &sink, false).await;
        assert!(replay_and_audit_trace(&events).is_ok());
    }
}

#[test]
fn iblt_pure_algebraic_peel_and_cumulative_demand_scaling_theorem_1_invariants() {
    // Verify incremental O(1) prefix store equivalence, replace() consistency,
    // cumulative 0..N demand window doubling, and zero-delta quiescent silence across delta sizes.
    for &delta in &[0usize, 1, 8, 16, 17, 32, 64, 65, 95, 150, 220] {
        let mut store_a = IncrementalRatelessStore::new();
        let mut store_b = IncrementalRatelessStore::new();
        let mut expected_a_only = BTreeSet::new();
        let mut expected_b_only = BTreeSet::new();

        // Shared baseline of 40 items
        for i in 0..40 {
            let d = make_digest("shared", i);
            assert!(store_a.insert(d));
            assert!(store_b.insert(d));
        }
        // Symmetric delta split across A and B
        for i in 0..delta {
            if i % 2 == 0 {
                let d = make_digest("delta-a", i);
                store_a.insert(d);
                expected_a_only.insert(d);
            } else {
                let d = make_digest("delta-b", i);
                store_b.insert(d);
                expected_b_only.insert(d);
            }
        }

        // Verify incremental store matches fresh construction from digests.
        let rebuilt_a = IncrementalRatelessStore::from_digests(store_a.digests().iter().copied());
        assert_eq!(store_a.prefix_cells(), rebuilt_a.prefix_cells());

        // Simulate cumulative 0..N RatelessDemandFrame peeling starting at 16 cells (or 64 prefix).
        let mut sym_count = 16usize;
        let mut final_peel = RatelessPeelOutcome::default();
        let mut rounds = 0usize;
        while sym_count <= 512 {
            rounds += 1;
            let ca = store_a.encode_symbols(0, sym_count);
            let cb = store_b.encode_symbols(0, sym_count);
            assert_eq!(ca.len(), sym_count);
            assert_eq!(cb.len(), sym_count);
            let peel = peel_rateless_difference(&ca, &cb);
            let (demand, push_cap) = compute_quiescent_sync_action(
                peel.complete,
                peel.local_only.len(),
                peel.remote_only.len(),
                sym_count,
                512,
            );
            if delta == 0 {
                assert!(peel.origin_equal && peel.complete);
                assert_eq!((demand, push_cap), (0, 0));
                final_peel = peel;
                break;
            }
            if peel.complete {
                assert_eq!(demand, 0);
                assert_eq!(push_cap, peel.local_only.len());
                final_peel = peel;
                break;
            }
            assert_eq!(push_cap, 0);
            assert!(demand > 0, "incomplete peel for delta={delta} must demand more symbols");
            let (start_sym, next_cells, wire_bytes) =
                compute_cumulative_rateless_demand_window(sym_count, 512, demand, 44);
            assert_eq!(start_sym, 0);
            assert!(next_cells > sym_count);
            assert!(wire_bytes <= 512 * 44);
            sym_count = next_cells;
        }
        assert!(rounds >= 1);
        assert!(final_peel.complete, "delta={delta} must peel completely within 512 cells");
        let got_a: BTreeSet<[u8; 32]> = final_peel.local_only.into_iter().collect();
        let got_b: BTreeSet<[u8; 32]> = final_peel.remote_only.into_iter().collect();
        assert_eq!(got_a, expected_a_only);
        assert_eq!(got_b, expected_b_only);

        // Once reconciled (store_b adopts expected_a_only, store_a adopts expected_b_only),
        // subsequent prefix-cell subtraction must emit (0, 0) quiescent silence.
        for d in expected_a_only {
            store_b.insert(d);
        }
        for d in expected_b_only {
            store_a.insert(d);
        }
        let eq_peel = peel_rateless_difference(store_a.prefix_cells(), store_b.prefix_cells());
        assert!(eq_peel.origin_equal && eq_peel.complete);
        assert_eq!(
            compute_quiescent_sync_action(true, eq_peel.local_only.len(), eq_peel.remote_only.len(), 64, 512),
            (0, 0)
        );
    }

    // Verify O(1) replace() & remove() preserve rateless symbol mapping invariants.
    let mut store = IncrementalRatelessStore::new();
    let d1 = make_digest("rep", 1);
    let d2 = make_digest("rep", 2);
    let d3 = make_digest("rep", 3);
    store.insert(d1);
    store.insert(d2);
    store.replace(Some(d1), d3);
    assert!(!store.contains(&d1));
    assert!(store.contains(&d2));
    assert!(store.contains(&d3));
    let expected = IncrementalRatelessStore::from_digests([d2, d3]);
    assert_eq!(store.prefix_cells(), expected.prefix_cells());
    assert!(rateless_symbol_maps_digest(0, &d2));
}

// ============================================================================
// SECTION 2: Universal CRDT Lattice Convergence (Edits, Tombstones, Purges, Skew)
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn crdt_all_24_permutations_of_genesis_edit1_edit2_tombstone_converge_mesh_and_hub() {
    // Produce authentic (Genesis, Edit_t1, Edit_t2, Tombstone) capsules on Alice.
    let dir_src = TempVaultDir::new("crdt-perm-src");
    let (_ma, alice) = spawn_mesh_node(&dir_src, "@perm-alice.myc").await;
    let alice_rid = alice.local_root_id().await;
    let scope = ScopeId::feed(alice_rid, FeedRing::new(2));
    let eid = make_eid("crdt-perm-entity", 1);

    let r_gen = alice
        .put_record(make_req(
            scope,
            eid,
            RecordEditKind::Genesis,
            ScopePolicy::Contacts2HopFoaf,
            b"state-0-genesis",
            Vec::new(),
            CustodyAckTracking::Untracked,
        ))
        .await
        .expect("put genesis");
    let cap_gen = alice.get_capsule(scope, eid).await.expect("genesis capsule");

    let r_e1 = alice
        .put_record(make_req(
            scope,
            eid,
            RecordEditKind::Edit,
            ScopePolicy::Contacts2HopFoaf,
            b"state-1-edit-alpha",
            Vec::new(),
            CustodyAckTracking::Untracked,
        ))
        .await
        .expect("put edit 1");
    let cap_e1 = alice.get_capsule(scope, eid).await.expect("edit 1 capsule");

    let r_e2 = alice
        .put_record(make_req(
            scope,
            eid,
            RecordEditKind::Edit,
            ScopePolicy::Contacts2HopFoaf,
            b"state-2-edit-beta",
            Vec::new(),
            CustodyAckTracking::Untracked,
        ))
        .await
        .expect("put edit 2");
    let cap_e2 = alice.get_capsule(scope, eid).await.expect("edit 2 capsule");

    let r_tomb = alice
        .delete_record(
            scope,
            eid,
            ParentFold::zero(),
            ScopePolicy::Contacts2HopFoaf,
            Vec::new(),
        )
        .await
        .expect("delete tombstone");
    let cap_tomb = alice.get_capsule(scope, eid).await.expect("tombstone capsule");

    assert!(r_gen.hlc < r_e1.hlc && r_e1.hlc < r_e2.hlc && r_e2.hlc < r_tomb.hlc);
    assert!(cap_tomb.header.is_tombstone());
    assert!(cap_tomb.encrypted_payload.is_empty());
    assert_eq!(cap_tomb.bao_payload_root, [0u8; 32]);

    let all_four = [
        ("Genesis", cap_gen.clone()),
        ("Edit1", cap_e1.clone()),
        ("Edit2", cap_e2.clone()),
        ("Tombstone", cap_tomb.clone()),
    ];
    let perms_24 = generate_all_permutations(&all_four);
    assert_eq!(perms_24.len(), 24);

    // 1. Verify all 24 (4!) permutations on MeshSpacetimeBackend converge identically.
    for (p_idx, perm) in perms_24.iter().enumerate() {
        let dir_rx = TempVaultDir::new(&format!("crdt-mesh-p{p_idx}"));
        let (_mr, rx) = spawn_mesh_node(&dir_rx, &format!("@rxm{p_idx}.myc")).await;
        for (_label, cap) in perm {
            let _ = rx.ingest_external_capsule(cap.clone()).await;
        }
        let final_rec = rx
            .get_record(scope, eid)
            .await
            .unwrap_or_else(|| panic!("mesh perm {p_idx} missing final record"));
        assert!(
            final_rec.is_tombstone,
            "mesh perm {p_idx} must converge to absorbing tombstone"
        );
        assert!(
            final_rec.payload.is_empty(),
            "mesh perm {p_idx} tombstone must shed payload to 0 bytes"
        );
        assert_eq!(final_rec.hlc, r_tomb.hlc, "mesh perm {p_idx} HLC mismatch");
        let stored_cap = rx.get_capsule(scope, eid).await.unwrap();
        assert_eq!(stored_cap.state_digest(), cap_tomb.state_digest());
        assert!(stored_cap.encrypted_payload.is_empty());
    }

    // 2. Verify all 24 (4!) permutations on ClientServerSpacetimeBackend converge identically.
    let hub = SpacetimeHubServer::new();
    for (p_idx, perm) in perms_24.iter().enumerate() {
        let rx: Arc<dyn SpacetimeBackend> = ClientServerSpacetimeBackend::connect(
            Arc::clone(&hub),
            &handle(&format!("@rxh{p_idx}.myc")),
        )
        .unwrap();
        for (_label, cap) in perm {
            let _ = rx.ingest_external_capsule(cap.clone()).await;
        }
        let final_rec = rx
            .get_record(scope, eid)
            .await
            .unwrap_or_else(|| panic!("hub perm {p_idx} missing final record"));
        assert!(final_rec.is_tombstone);
        assert!(final_rec.payload.is_empty());
        assert_eq!(final_rec.hlc, r_tomb.hlc);
    }

    // 3. Verify all 6 (3!) live-only permutations (Genesis, Edit1, Edit2) converge to Edit2.
    let live_three = [
        ("Genesis", cap_gen),
        ("Edit1", cap_e1),
        ("Edit2", cap_e2.clone()),
    ];
    let perms_6 = generate_all_permutations(&live_three);
    assert_eq!(perms_6.len(), 6);
    for (p_idx, perm) in perms_6.iter().enumerate() {
        let dir_rx = TempVaultDir::new(&format!("crdt-live-p{p_idx}"));
        let (_mr, rx) = spawn_mesh_node(&dir_rx, &format!("@rxl{p_idx}.myc")).await;
        for (_label, cap) in perm {
            let _ = rx.ingest_external_capsule(cap.clone()).await;
        }
        let final_rec = rx.get_record(scope, eid).await.unwrap();
        assert!(!final_rec.is_tombstone);
        assert!(final_rec.is_edited);
        assert_eq!(final_rec.payload.as_bytes(), b"state-2-edit-beta");
        assert_eq!(final_rec.hlc, r_e2.hlc);
        assert_eq!(
            rx.get_capsule(scope, eid).await.unwrap().state_digest(),
            cap_e2.state_digest()
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn crdt_live_edit_after_tombstone_rejected_locally_and_across_mesh() {
    let dir_a = TempVaultDir::new("tomb-rej-a");
    let dir_b = TempVaultDir::new("tomb-rej-b");
    let (_ma, alice) = spawn_mesh_node(&dir_a, "@tomb-alice.myc").await;
    let (_mb, bob) = spawn_mesh_node(&dir_b, "@tomb-bob.myc").await;
    pair_backends(&alice, &bob).await;
    let nodes = [&alice, &bob];

    let alice_rid = alice.local_root_id().await;
    let scope = ScopeId::feed(alice_rid, FeedRing::new(1));
    let eid = make_eid("tomb-rej", 1);

    alice
        .put_record(make_req(
            scope,
            eid,
            RecordEditKind::Genesis,
            ScopePolicy::AuthorContacts1Hop,
            b"initial-live-body",
            Vec::new(),
            CustodyAckTracking::Untracked,
        ))
        .await
        .unwrap();
    wait_until_pulsing!(8_000, &nodes, || async {
        bob.get_record(scope, eid).await.is_some()
    })
    .await;

    // Delete on Alice -> tombstone propagates to Bob and sheds payload on both.
    let tomb_rec = alice
        .delete_record(
            scope,
            eid,
            ParentFold::zero(),
            ScopePolicy::AuthorContacts1Hop,
            Vec::new(),
        )
        .await
        .unwrap();
    assert!(tomb_rec.is_tombstone && tomb_rec.payload.is_empty());

    wait_until_pulsing!(8_000, &nodes, || async {
        bob.get_record(scope, eid)
            .await
            .is_some_and(|r| r.is_tombstone && r.payload.is_empty())
    })
    .await;
    let bob_cap = bob.get_capsule(scope, eid).await.unwrap();
    assert!(bob_cap.header.is_tombstone());
    assert!(bob_cap.encrypted_payload.is_empty());
    assert_eq!(bob_cap.bao_payload_root, [0u8; 32]);

    // Local live edit after tombstone must fail closed.
    let err = alice
        .put_record(make_req(
            scope,
            eid,
            RecordEditKind::Edit,
            ScopePolicy::AuthorContacts1Hop,
            b"resurrection-attempt",
            Vec::new(),
            CustodyAckTracking::Untracked,
        ))
        .await
        .unwrap_err();
    assert!(matches!(err, UiError::InvalidIpcRequest(_)));

    // Craft a live Edit capsule from a cloned ratchet with higher HLC and try to ingest on Bob.
    let mut forged_scope = ScopeRatchetManager::new();
    let secret = mycelium_data::SpacetimeScope::feed(alice_rid.as_bytes(), 1);
    let seed = DeterministicScopeSeed::from_bytes(blake3::derive_key("mycelium-scope-feed-epoch0", &secret));
    let _ = forged_scope.grant_deterministic_writer(*scope.as_bytes(), &seed, *alice_rid.as_bytes());
    // Note: use an independent node with Alice's same scope (or Bob itself via AuthorContacts1Hop)
    // to test lattice rejection of live Edit with higher HLC against existing Tombstone.
    let dir_c = TempVaultDir::new("tomb-rej-c");
    let (_mc, charlie) = spawn_mesh_node(&dir_c, "@tomb-charlie.myc").await;
    let charlie_rid = charlie.local_root_id().await;
    let c_scope = ScopeId::feed(charlie_rid, FeedRing::new(1));
    let c_eid = make_eid("tomb-rej-higher-hlc", 2);

    // On Charlie, create a live edit at T_high, then on a fresh node create Tombstone at T_low < T_high.
    charlie
        .put_record(make_req(
            c_scope,
            c_eid,
            RecordEditKind::Genesis,
            ScopePolicy::Contacts2HopFoaf,
            b"v0",
            Vec::new(),
            CustodyAckTracking::Untracked,
        ))
        .await
        .unwrap();
    charlie.set_simulated_clock_skew_ms(ClockSkewMs::new(15_000)).await;
    let high_edit = charlie
        .put_record(make_req(
            c_scope,
            c_eid,
            RecordEditKind::Edit,
            ScopePolicy::Contacts2HopFoaf,
            b"future-edit-cannot-revive",
            Vec::new(),
            CustodyAckTracking::Untracked,
        ))
        .await
        .unwrap();
    let high_edit_cap = charlie.get_capsule(c_scope, c_eid).await.unwrap();

    // Charlie now deletes c_eid -> tombstones it.
    let tomb = charlie
        .delete_record(
            c_scope,
            c_eid,
            ParentFold::zero(),
            ScopePolicy::Contacts2HopFoaf,
            Vec::new(),
        )
        .await
        .unwrap();
    let tomb_cap = charlie.get_capsule(c_scope, c_eid).await.unwrap();
    assert!(tomb.hlc > high_edit.hlc);

    // Even if Bob receives Tombstone first and THEN receives an unconsumed live Edit,
    // Bob remains tombstoned with empty payload.
    let res_tomb = bob.ingest_external_capsule(tomb_cap).await.unwrap();
    assert!(res_tomb.is_some_and(|r| r.is_tombstone && r.payload.is_empty()));
    let res_edit = bob.ingest_external_capsule(high_edit_cap).await;
    assert!(
        matches!(res_edit, Ok(None) | Err(_)),
        "live edit after tombstone must never revive entity"
    );
    let after = bob.get_record(c_scope, c_eid).await.unwrap();
    assert!(after.is_tombstone && after.payload.is_empty());
}

#[test]
fn crdt_idempotence_commutativity_associativity_and_tiebreak_lattice_laws() {
    let scope = [0x11u8; 32];
    let entity = [0x22u8; 32];
    let fold = [0u8; 16];
    let author = [0x33u8; 32];
    let dev = [0x44u8; 32];

    let cap_gen = SpacetimeCapsule::new_live(
        scope,
        entity,
        fold,
        1_000,
        0,
        false,
        author,
        dev,
        *blake3::hash(b"gen").as_bytes(),
        b"gen".to_vec(),
        [0x01; 56],
    );
    let cap_e1 = SpacetimeCapsule::new_live(
        scope,
        entity,
        fold,
        2_000,
        0,
        true,
        author,
        dev,
        *blake3::hash(b"e1").as_bytes(),
        b"e1".to_vec(),
        [0x02; 56],
    );
    let cap_e2_tie_a = SpacetimeCapsule::new_live(
        scope,
        entity,
        fold,
        2_000,
        1,
        true,
        author,
        dev,
        *blake3::hash(b"e2a").as_bytes(),
        b"e2a".to_vec(),
        [0x03; 56],
    );
    let cap_e2_tie_b = SpacetimeCapsule::new_live(
        scope,
        entity,
        fold,
        2_000,
        1,
        true,
        author,
        dev,
        *blake3::hash(b"e2b").as_bytes(),
        b"e2b".to_vec(),
        [0x04; 56],
    );
    let mut cap_tomb = SpacetimeCapsule::new_live(
        scope,
        entity,
        fold,
        1_500, // Even with earlier HLC, tombstone absorbs live capsules!
        0,
        false,
        author,
        dev,
        [0u8; 32],
        vec![0xAA, 0xBB],
        [0x05; 56],
    );
    cap_tomb.into_tombstone(1_500, 0, [0x05; 56]);
    assert!(cap_tomb.header.is_tombstone());
    assert!(cap_tomb.encrypted_payload.is_empty());

    let set = [
        cap_gen,
        cap_e1,
        cap_e2_tie_a,
        cap_e2_tie_b,
        cap_tomb,
    ];

    // 1. Idempotence: join(a, a) == a and returns false.
    for a in &set {
        let mut cur = a.clone();
        assert!(!cur.join_in_place(a.clone()));
        assert_eq!(cur.state_digest(), a.state_digest());
    }

    // 2. Commutativity: join(a, b) == join(b, a) for all pairs.
    for a in &set {
        for b in &set {
            let mut ab = a.clone();
            let _ = ab.join_in_place(b.clone());
            let mut ba = b.clone();
            let _ = ba.join_in_place(a.clone());
            assert_eq!(ab.state_digest(), ba.state_digest());
            assert_eq!(ab.header.is_tombstone(), ba.header.is_tombstone());
            assert_eq!(ab.encrypted_payload, ba.encrypted_payload);
        }
    }

    // 3. Associativity: join(join(a, b), c) == join(a, join(b, c)) for all triples.
    for a in &set {
        for b in &set {
            for c in &set {
                let mut lhs = a.clone();
                let _ = lhs.join_in_place(b.clone());
                let _ = lhs.join_in_place(c.clone());

                let mut bc = b.clone();
                let _ = bc.join_in_place(c.clone());
                let mut rhs = a.clone();
                let _ = rhs.join_in_place(bc);

                assert_eq!(lhs.state_digest(), rhs.state_digest());
            }
        }
    }

    // 4. Capsule ingestion replay check: re-ingesting same ratchet_seq via ScopeRatchetManager fails closed.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let dir_1 = TempVaultDir::new("idemp-a");
        let dir_2 = TempVaultDir::new("idemp-b");
        let (_m1, n1) = spawn_mesh_node(&dir_1, "@idemp1.myc").await;
        let (_m2, n2) = spawn_mesh_node(&dir_2, "@idemp2.myc").await;
        let n1_rid = n1.local_root_id().await;
        let sc = ScopeId::feed(n1_rid, FeedRing::new(1));
        let ei = make_eid("idemp", 1);
        n1.put_record(make_req(
            sc,
            ei,
            RecordEditKind::Genesis,
            ScopePolicy::AuthorContacts1Hop,
            b"once",
            Vec::new(),
            CustodyAckTracking::Untracked,
        ))
        .await
        .unwrap();
        let cap = n1.get_capsule(sc, ei).await.unwrap();
        assert!(n2.ingest_external_capsule(cap.clone()).await.unwrap().is_some());
        // Replay of the exact same external capsule is rejected by ratchet replay protection.
        assert!(n2.ingest_external_capsule(cap).await.is_err());
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn purge_local_records_prevents_reingestion_across_external_and_live_mesh_pulses() {
    let dir_a = TempVaultDir::new("purge-a");
    let dir_b = TempVaultDir::new("purge-b");
    let (_ma, alice) = spawn_mesh_node(&dir_a, "@purge-alice.myc").await;
    let (_mb, bob) = spawn_mesh_node(&dir_b, "@purge-bob.myc").await;
    pair_backends(&alice, &bob).await;
    let nodes = [&alice, &bob];

    let alice_rid = alice.local_root_id().await;
    let scope1 = ScopeId::feed(alice_rid, FeedRing::new(1));
    let scope2 = ScopeId::feed(alice_rid, FeedRing::new(2));

    let eid_key_purge = make_eid("purge-key", 1);
    let eid_survive = make_eid("purge-survive", 2);
    let eid_entity_exclude = make_eid("purge-entity-exclude", 3);

    alice
        .put_record(make_req(
            scope1,
            eid_key_purge,
            RecordEditKind::Genesis,
            ScopePolicy::AuthorContacts1Hop,
            b"will-purge-by-key",
            Vec::new(),
            CustodyAckTracking::Untracked,
        ))
        .await
        .unwrap();
    alice
        .put_record(make_req(
            scope1,
            eid_survive,
            RecordEditKind::Genesis,
            ScopePolicy::AuthorContacts1Hop,
            b"will-survive-v1",
            Vec::new(),
            CustodyAckTracking::Untracked,
        ))
        .await
        .unwrap();
    alice
        .put_record(make_req(
            scope1,
            eid_entity_exclude,
            RecordEditKind::Genesis,
            ScopePolicy::AuthorContacts1Hop,
            b"will-exclude-scope1",
            Vec::new(),
            CustodyAckTracking::Untracked,
        ))
        .await
        .unwrap();
    alice
        .put_record(make_req(
            scope2,
            eid_entity_exclude,
            RecordEditKind::Genesis,
            ScopePolicy::Contacts2HopFoaf,
            b"will-exclude-scope2",
            Vec::new(),
            CustodyAckTracking::Untracked,
        ))
        .await
        .unwrap();

    wait_until_pulsing!(8_000, &nodes, || async {
        bob.get_record(scope1, eid_key_purge).await.is_some()
            && bob.get_record(scope1, eid_survive).await.is_some()
            && bob.get_record(scope1, eid_entity_exclude).await.is_some()
            && bob.get_record(scope2, eid_entity_exclude).await.is_some()
    })
    .await;

    // Purge (scope1, eid_key_purge) by key, and eid_entity_exclude across ALL scopes!
    bob.purge_local_records(vec![(scope1, eid_key_purge)], vec![eid_entity_exclude])
        .await;

    assert!(bob.get_record(scope1, eid_key_purge).await.is_none());
    assert!(bob.get_record(scope1, eid_entity_exclude).await.is_none());
    assert!(bob.get_record(scope2, eid_entity_exclude).await.is_none());
    assert!(bob.get_record(scope1, eid_survive).await.is_some());
    assert_eq!(bob.list_records().await.len(), 1);

    // Attempt external re-ingestion of purged records -> Ok(None) (permanently excluded).
    let cap_k = alice.get_capsule(scope1, eid_key_purge).await.unwrap();
    let cap_e1 = alice.get_capsule(scope1, eid_entity_exclude).await.unwrap();
    let cap_e2 = alice.get_capsule(scope2, eid_entity_exclude).await.unwrap();
    assert!(bob.ingest_external_capsule(cap_k).await.unwrap().is_none());
    assert!(bob.ingest_external_capsule(cap_e1).await.unwrap().is_none());
    assert!(bob.ingest_external_capsule(cap_e2).await.unwrap().is_none());

    // Alice edits all 3; only eid_survive updates on Bob, purged ones NEVER reappear!
    alice
        .put_record(make_req(
            scope1,
            eid_key_purge,
            RecordEditKind::Edit,
            ScopePolicy::AuthorContacts1Hop,
            b"edited-key-purged",
            Vec::new(),
            CustodyAckTracking::Untracked,
        ))
        .await
        .unwrap();
    alice
        .put_record(make_req(
            scope1,
            eid_entity_exclude,
            RecordEditKind::Edit,
            ScopePolicy::AuthorContacts1Hop,
            b"edited-entity-excluded",
            Vec::new(),
            CustodyAckTracking::Untracked,
        ))
        .await
        .unwrap();
    alice
        .put_record(make_req(
            scope1,
            eid_survive,
            RecordEditKind::Edit,
            ScopePolicy::AuthorContacts1Hop,
            b"will-survive-v2",
            Vec::new(),
            CustodyAckTracking::Untracked,
        ))
        .await
        .unwrap();

    wait_until_pulsing!(8_000, &nodes, || async {
        bob.get_record(scope1, eid_survive)
            .await
            .is_some_and(|r| r.payload.as_bytes() == b"will-survive-v2")
    })
    .await;

    for _ in 0..4 {
        let _ = alice.trigger_reconciliation_pulse().await;
        let _ = bob.trigger_reconciliation_pulse().await;
        tokio::time::sleep(Duration::from_millis(40)).await;
    }

    assert!(bob.get_record(scope1, eid_key_purge).await.is_none());
    assert!(bob.get_record(scope1, eid_entity_exclude).await.is_none());
    assert!(bob.get_record(scope2, eid_entity_exclude).await.is_none());
    assert_eq!(bob.list_records().await.len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn clock_skew_plus_minus_30s_preserves_causal_hlc_monotonicity_across_edits() {
    let dir_a = TempVaultDir::new("skew-a");
    let dir_b = TempVaultDir::new("skew-b");
    let (_ma, alice) = spawn_mesh_node(&dir_a, "@skew-alice.myc").await;
    let (_mb, bob) = spawn_mesh_node(&dir_b, "@skew-bob.myc").await;

    let sink = Arc::new(FabricTraceSink::new_enabled(RecordCount::new(4096)));
    alice.attach_trace_sink(Some(Arc::clone(&sink)));
    bob.attach_trace_sink(Some(Arc::clone(&sink)));

    // Alice +30s ahead, Bob -30s behind (60 seconds physical clock divergence!).
    alice.set_simulated_clock_skew_ms(ClockSkewMs::new(30_000)).await;
    bob.set_simulated_clock_skew_ms(ClockSkewMs::new(-30_000)).await;

    pair_backends(&alice, &bob).await;
    let nodes = [&alice, &bob];

    let alice_rid = alice.local_root_id().await;
    let bob_rid = bob.local_root_id().await;
    let pair_scope = ScopeId::pair(alice_rid, bob_rid);
    let eid = make_eid("skew-ping-pong", 1);

    // Note: DefaultSingleAuthorAdmission only lets the original author edit an entity;
    // install a symmetric pair admission hook for shared ping-pong editing!
    #[derive(Clone, Copy)]
    struct PairSharedDocAdmission;
    impl mycelium_ui::RecordAdmissionHook for PairSharedDocAdmission {
        fn validate_inbound(
            &self,
            existing: Option<&FabricRecord>,
            incoming: &FabricRecord,
            _local_root_id: RootId,
        ) -> mycelium_ui::RecordAdmissionDecision {
            match (existing, &incoming.policy) {
                (Some(_), ScopePolicy::Pair(a, b))
                    if *incoming.author_root_id.as_bytes() == *a
                        || *incoming.author_root_id.as_bytes() == *b =>
                {
                    mycelium_ui::RecordAdmissionDecision::Accept
                }
                (Some(cur), _) if cur.author_root_id == incoming.author_root_id => {
                    mycelium_ui::RecordAdmissionDecision::Accept
                }
                (Some(_), _) => mycelium_ui::RecordAdmissionDecision::Reject,
                (None, _) => mycelium_ui::RecordAdmissionDecision::Accept,
            }
        }
    }
    let hook: Arc<dyn mycelium_ui::RecordAdmissionHook> = Arc::new(PairSharedDocAdmission);
    alice.set_record_admission_hook(Arc::clone(&hook)).await;
    bob.set_record_admission_hook(hook).await;

    // 1. Alice (+30s) creates Genesis.
    let r0 = alice
        .put_record(make_req(
            pair_scope,
            eid,
            RecordEditKind::Genesis,
            ScopePolicy::Pair(*alice_rid.as_bytes(), *bob_rid.as_bytes()),
            b"turn-0-alice",
            Vec::new(),
            CustodyAckTracking::Untracked,
        ))
        .await
        .unwrap();
    wait_until_pulsing!(8_000, &nodes, || async {
        bob.get_record(pair_scope, eid).await.is_some()
    })
    .await;

    // 2. Bob (-30s) edits -> causal HLC must surpass r0.hlc despite -60s relative wall clock!
    let r1 = bob
        .put_record(make_req(
            pair_scope,
            eid,
            RecordEditKind::Edit,
            ScopePolicy::Pair(*alice_rid.as_bytes(), *bob_rid.as_bytes()),
            b"turn-1-bob-skewed",
            Vec::new(),
            CustodyAckTracking::Untracked,
        ))
        .await
        .unwrap();
    assert!(
        r1.hlc > r0.hlc,
        "Bob's causal HLC {:?} must strictly exceed Alice's {:?} despite -30s vs +30s skew",
        r1.hlc,
        r0.hlc
    );
    wait_until_pulsing!(8_000, &nodes, || async {
        alice
            .get_record(pair_scope, eid)
            .await
            .is_some_and(|r| r.payload.as_bytes() == b"turn-1-bob-skewed")
    })
    .await;

    // 3. Alice (+30s) edits -> strictly exceeds r1.hlc.
    let r2 = alice
        .put_record(make_req(
            pair_scope,
            eid,
            RecordEditKind::Edit,
            ScopePolicy::Pair(*alice_rid.as_bytes(), *bob_rid.as_bytes()),
            b"turn-2-alice",
            Vec::new(),
            CustodyAckTracking::Untracked,
        ))
        .await
        .unwrap();
    assert!(r2.hlc > r1.hlc, "r2.hlc {:?} <= r1.hlc {:?}", r2.hlc, r1.hlc);
    wait_until_pulsing!(8_000, &nodes, || async {
        bob.get_record(pair_scope, eid)
            .await
            .is_some_and(|r| r.payload.as_bytes() == b"turn-2-alice")
    })
    .await;

    // 4. Bob (-30s) edits again -> strictly exceeds r2.hlc.
    let r3 = bob
        .put_record(make_req(
            pair_scope,
            eid,
            RecordEditKind::Edit,
            ScopePolicy::Pair(*alice_rid.as_bytes(), *bob_rid.as_bytes()),
            b"turn-3-bob",
            Vec::new(),
            CustodyAckTracking::Untracked,
        ))
        .await
        .unwrap();
    assert!(r3.hlc > r2.hlc, "r3.hlc {:?} <= r2.hlc {:?}", r3.hlc, r2.hlc);
    wait_until_pulsing!(8_000, &nodes, || async {
        alice
            .get_record(pair_scope, eid)
            .await
            .is_some_and(|r| r.payload.as_bytes() == b"turn-3-bob")
    })
    .await;

    // 5. Alice deletes -> tombstone strictly exceeds r3.hlc and converges.
    let r4 = alice
        .delete_record(
            pair_scope,
            eid,
            ParentFold::zero(),
            ScopePolicy::Pair(*alice_rid.as_bytes(), *bob_rid.as_bytes()),
            Vec::new(),
        )
        .await
        .unwrap();
    assert!(r4.hlc > r3.hlc);
    wait_until_pulsing!(8_000, &nodes, || async {
        bob.get_record(pair_scope, eid)
            .await
            .is_some_and(|r| r.is_tombstone && r.payload.is_empty())
    })
    .await;

    // Confirm trace audit has ZERO HlcRegression violations.
    let events = sink.snapshot();
    let report = replay_and_audit_trace(&events).expect("skew trace audit clean");
    assert!(report.is_clean());
}

// ============================================================================
// SECTION 3: Oblivious Spacetime Custodianship (OSC), Multi-Hop & L2 Beacons
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn osc_offline_recipient_blind_custodian_stores_cloaked_dyadic_zero_metadata_zero_plaintext() {
    let dir_a = TempVaultDir::new("osc-off-a");
    let dir_b = TempVaultDir::new("osc-off-b");
    let dir_c = TempVaultDir::new("osc-off-c");

    let (_ma, alice) = spawn_mesh_node(&dir_a, "@osc-alice.myc").await;
    let (_mb, bob) = spawn_mesh_node(&dir_b, "@osc-bob.myc").await;
    let (mc, carol) = spawn_mesh_node(&dir_c, "@osc-carol.myc").await;

    let alice_rid = alice.local_root_id().await;
    let carol_rid = carol.local_root_id().await;

    // Pair Alice <-> Bob and Bob <-> Carol (Alice & Carol are NOT directly paired,
    // so Alice learns Carol's KEM EK transitively and uses 0x02 ML-KEM cloaked custody).
    pair_backends(&alice, &bob).await;
    pair_backends(&bob, &carol).await;

    let init_nodes = [&alice, &bob, &carol];
    wait_until_pulsing!(10_000, &init_nodes, || async {
        alice.has_known_root_kem_or_manifest(carol_rid).await
    })
    .await;

    // Take Carol completely offline before Alice authors custody records!
    mc.flush_pending_persistence().await;
    drop(carol);
    drop(mc);

    // 1. Pair(Alice, Carol) with short (16B) and medium (180B) payloads -> both pad to identical dyadic tier.
    let pair_scope = ScopeId::pair(alice_rid, carol_rid);
    let eid_short = make_eid("osc-pair-short", 1);
    let eid_med = make_eid("osc-pair-med", 2);
    let short_pt = b"short-16b-secret";
    let med_pt = vec![0x5Au8; 180];

    alice
        .put_record(make_req(
            pair_scope,
            eid_short,
            RecordEditKind::Genesis,
            ScopePolicy::Pair(*alice_rid.as_bytes(), *carol_rid.as_bytes()),
            short_pt,
            vec![carol_rid],
            CustodyAckTracking::Tracked,
        ))
        .await
        .unwrap();
    alice
        .put_record(make_req(
            pair_scope,
            eid_med,
            RecordEditKind::Genesis,
            ScopePolicy::Pair(*alice_rid.as_bytes(), *carol_rid.as_bytes()),
            &med_pt,
            vec![carol_rid],
            CustodyAckTracking::Tracked,
        ))
        .await
        .unwrap();

    // 2. ExplicitRatchetMembers scope for [Alice, Carol] while Carol is offline.
    let exp_scope = ScopeId::group(
        CapsuleDigest::from_raw_bytes(*blake3::hash(b"osc-explicit-group").as_bytes()),
        ScopeTier::new(0),
    );
    assert!(
        alice
            .ensure_explicit_ratchet_scope(exp_scope, vec![alice_rid, carol_rid], Vec::new())
            .await
            .unwrap()
            .is_changed()
    );
    let eid_exp = make_eid("osc-explicit", 3);
    alice
        .put_record(make_req(
            exp_scope,
            eid_exp,
            RecordEditKind::Genesis,
            ScopePolicy::ExplicitRatchetMembers,
            b"explicit-ratchet-offline-custody",
            vec![carol_rid],
            CustodyAckTracking::Tracked,
        ))
        .await
        .unwrap();

    // Blind custodian Bob receives all 3 cloaked custody capsules.
    wait_until_pulsing!(8_000, &[&alice, &bob], || async {
        bob.custodian_capsules_snapshot().await.len() == 3
    })
    .await;

    let cust_caps = bob.custodian_capsules_snapshot().await;
    assert_eq!(cust_caps.len(), 3);
    for c in &cust_caps {
        assert!(c.header.is_cloaked_custody(), "must be cloaked custody");
        assert!(!c.header.is_tombstone(), "must not be nullified yet");
        assert!(!c.header.is_custody_nullifier());
        assert_eq!(c.author_root_id, [0u8; 32], "author_root_id must be zeroed");
        assert_eq!(c.sender_device_id, [0u8; 32], "sender_device_id must be zeroed");
        assert_eq!(c.policy, ScopePolicy::BlindCustody);
        assert_eq!(c.encrypted_payload.first().copied(), Some(0x02));
        // 0x02 format: 1B version + 2B kem_len + kem_ct + dyadic_plain + 16B Poly1305 tag
        let kem_len = u16::from_le_bytes([c.encrypted_payload[1], c.encrypted_payload[2]]) as usize;
        let inner_ct_len = c.encrypted_payload.len() - 3 - kem_len;
        let plain_padded_len = inner_ct_len - 16;
        assert!(
            matches!(plain_padded_len, 512 | 2048 | 8192 | 32768 | 131_072),
            "padded bundle length {plain_padded_len} must be a dyadic tier"
        );
    }

    // Both short (16B) and medium (180B) Pair payloads produce identical outer ciphertext lengths!
    let mut pair_lens: Vec<usize> = cust_caps
        .iter()
        .map(|c| c.encrypted_payload.len())
        .collect();
    pair_lens.sort_unstable();
    assert_eq!(
        pair_lens[0], pair_lens[1],
        "16B and 180B payloads must pad to identical dyadic ciphertext size"
    );

    // Blind custodian Bob MUST see 0 plaintext records!
    assert!(
        bob.list_records().await.is_empty(),
        "blind custodian must expose 0 plaintext records in list_records()"
    );
    assert!(bob.get_record(pair_scope, eid_short).await.is_none());
    assert!(bob.get_record(pair_scope, eid_med).await.is_none());
    assert!(bob.get_record(exp_scope, eid_exp).await.is_none());

    // Alice has NOT received custody acks while Carol is still offline.
    assert!(!alice.is_custody_acked(eid_short).await);
    assert!(!alice.is_custody_acked(eid_med).await);
    assert!(!alice.is_custody_acked(eid_exp).await);

    // Verify dyadic tier helper across boundary sizes.
    for &(raw, expected) in &[
        (1usize, 512usize),
        (512, 512),
        (513, 2_048),
        (2_048, 2_048),
        (2_049, 8_192),
        (8_192, 8_192),
        (8_193, 32_768),
        (32_768, 32_768),
        (32_769, 131_072),
        (131_072, 131_072),
        (131_073, 196_608),
    ] {
        assert_eq!(select_cloaked_dyadic_tier_bytes(raw), expected);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn osc_multihop_sneakernet_alice_bob_dave_carol_alice_offline_and_symmetric_roundtrip() {
    let dir_a = TempVaultDir::new("sneak-a");
    let dir_b = TempVaultDir::new("sneak-b");
    let dir_d = TempVaultDir::new("sneak-d");
    let dir_c = TempVaultDir::new("sneak-c");

    let (ma, alice) = spawn_mesh_node(&dir_a, "@sneak-alice.myc").await;
    let (_mb, bob) = spawn_mesh_node(&dir_b, "@sneak-bob.myc").await;
    let (_md, dave) = spawn_mesh_node(&dir_d, "@sneak-dave.myc").await;
    let (mc, carol) = spawn_mesh_node(&dir_c, "@sneak-carol.myc").await;

    let sink = Arc::new(FabricTraceSink::new_enabled(RecordCount::new(16384)));
    alice.attach_trace_sink(Some(Arc::clone(&sink)));
    bob.attach_trace_sink(Some(Arc::clone(&sink)));
    dave.attach_trace_sink(Some(Arc::clone(&sink)));
    carol.attach_trace_sink(Some(Arc::clone(&sink)));

    let alice_rid = alice.local_root_id().await;
    let carol_rid = carol.local_root_id().await;

    // 4-node linear sneakernet chain: Alice <-> Bob <-> Dave <-> Carol
    pair_backends(&alice, &bob).await;
    pair_backends(&bob, &dave).await;
    pair_backends(&dave, &carol).await;

    // Propagate Carol's DeviceManifest / KEM EK across Dave -> Bob -> Alice.
    let all_init = [&alice, &bob, &dave, &carol];
    wait_until_pulsing!(12_000, &all_init, || async {
        alice.has_known_root_kem_or_manifest(carol_rid).await
    })
    .await;

    // Phase 1: Carol goes completely offline!
    mc.flush_pending_persistence().await;
    drop(carol);
    drop(mc);

    // Phase 2: Alice authors both Pair and ExplicitRatchetMembers records for offline Carol.
    let pair_scope = ScopeId::pair(alice_rid, carol_rid);
    let eid_pair = make_eid("sneak-pair-1", 1);
    let exp_scope = ScopeId::group(
        CapsuleDigest::from_raw_bytes(*blake3::hash(b"sneak-exp-grp").as_bytes()),
        ScopeTier::new(1),
    );
    let _ = alice
        .ensure_explicit_ratchet_scope(exp_scope, vec![alice_rid, carol_rid], Vec::new())
        .await
        .unwrap();
    let eid_exp = make_eid("sneak-exp-1", 2);

    alice
        .put_record(make_req(
            pair_scope,
            eid_pair,
            RecordEditKind::Genesis,
            ScopePolicy::Pair(*alice_rid.as_bytes(), *carol_rid.as_bytes()),
            b"sneakernet-0x02-pair-message",
            vec![carol_rid],
            CustodyAckTracking::Tracked,
        ))
        .await
        .unwrap();
    alice
        .put_record(make_req(
            exp_scope,
            eid_exp,
            RecordEditKind::Genesis,
            ScopePolicy::ExplicitRatchetMembers,
            b"sneakernet-0x02-explicit-message",
            vec![carol_rid],
            CustodyAckTracking::Tracked,
        ))
        .await
        .unwrap();

    // Verify cloaked 0x02 ML-KEM bundles propagate Alice -> Bob -> Dave.
    let chain_mid = [&alice, &bob, &dave];
    wait_until_pulsing!(10_000, &chain_mid, || async {
        bob.custodian_capsules_snapshot().await.len() == 2
            && dave.custodian_capsules_snapshot().await.len() == 2
    })
    .await;

    for cust in [&bob, &dave] {
        assert!(
            cust.list_records().await.is_empty(),
            "blind custodians Bob & Dave must hold 0 plaintext records"
        );
        for cap in cust.custodian_capsules_snapshot().await {
            assert!(cap.header.is_cloaked_custody());
            assert!(!cap.header.is_tombstone());
            assert_eq!(cap.author_root_id, [0u8; 32]);
            assert_eq!(cap.sender_device_id, [0u8; 32]);
            assert_eq!(cap.encrypted_payload.first().copied(), Some(0x02));
        }
    }

    // Phase 3: Alice goes completely offline BEFORE Carol boots back!
    ma.flush_pending_persistence().await;
    drop(alice);
    drop(ma);

    // Phase 4: Carol boots from persisted vault and connects to Dave (Alice is offline!).
    let (mc2, carol2) = spawn_mesh_node(&dir_c, "@sneak-carol.myc").await;
    carol2.attach_trace_sink(Some(Arc::clone(&sink)));
    assert_eq!(carol2.local_root_id().await, carol_rid);
    let (dave_ticket, _) = dave.mint_pair_ticket().await.unwrap();
    carol2
        .connect_pair_ticket(&dave_ticket, PairModeKind::StandingContact)
        .await
        .unwrap();

    let live_bdc = [&bob, &dave, &carol2];
    wait_until_pulsing!(12_000, &live_bdc, || async {
        carol2.get_record(pair_scope, eid_pair).await.is_some()
            && carol2.get_record(exp_scope, eid_exp).await.is_some()
    })
    .await;

    assert_eq!(
        carol2
            .get_record(pair_scope, eid_pair)
            .await
            .unwrap()
            .payload
            .as_bytes(),
        b"sneakernet-0x02-pair-message"
    );
    assert_eq!(
        carol2
            .get_record(exp_scope, eid_exp)
            .await
            .unwrap()
            .payload
            .as_bytes(),
        b"sneakernet-0x02-explicit-message"
    );

    // Nullifiers propagate backward Carol -> Dave -> Bob, shedding payloads to 0 bytes & updating SRTT!
    wait_until_pulsing!(10_000, &live_bdc, || async {
        let d_caps = dave.custodian_capsules_snapshot().await;
        let b_caps = bob.custodian_capsules_snapshot().await;
        d_caps.len() == 2
            && b_caps.len() == 2
            && d_caps
                .iter()
                .all(|c| c.has_valid_custody_nullifier() && c.encrypted_payload.is_empty())
            && b_caps
                .iter()
                .all(|c| c.has_valid_custody_nullifier() && c.encrypted_payload.is_empty())
    })
    .await;
    assert!(dave.custody_srtt_deliv_s().await.get() >= 1);
    assert!(bob.custody_srtt_deliv_s().await.get() >= 1);

    // Phase 5: Alice boots back online, subscribes BEFORE reconnecting to Bob, and receives CustodyAcked!
    let (ma2, alice2) = spawn_mesh_node(&dir_a, "@sneak-alice.myc").await;
    alice2.attach_trace_sink(Some(Arc::clone(&sink)));
    assert_eq!(alice2.local_root_id().await, alice_rid);
    let mut alice_events = alice2.subscribe_fabric_events();

    let (bob_ticket, _) = bob.mint_pair_ticket().await.unwrap();
    alice2
        .connect_pair_ticket(&bob_ticket, PairModeKind::StandingContact)
        .await
        .unwrap();

    let live_abdc = [&alice2, &bob, &dave, &carol2];
    wait_until_pulsing!(10_000, &live_abdc, || async {
        alice2.is_custody_acked(eid_pair).await && alice2.is_custody_acked(eid_exp).await
    })
    .await;

    // Note: wake_known_friends_once() inside spawn_mesh_node may already receive Bob's nullifiers
    // before subscribe_fabric_events() attaches, so verify durable is_custody_acked() on Alice2,
    // while Carol2 (already online & subscribed before Alice3 boots) deterministically observes FabricEvent::CustodyAcked.
    assert!(alice2.is_custody_acked(eid_pair).await);
    assert!(alice2.is_custody_acked(eid_exp).await);
    let _ = &mut alice_events;

    // Phase 6: Alice goes offline again; Carol sends a 0x01 SYMMETRIC cloaked custody reply!
    // (Carol adopted pair_osc_secret & confirmed_osc_roots[alice_rid] when unwrapping Alice's 0x02 bundle.)
    ma2.flush_pending_persistence().await;
    drop(alice2);
    drop(ma2);

    let eid_reply = make_eid("sneak-sym-0x01-reply", 3);
    carol2
        .put_record(make_req(
            pair_scope,
            eid_reply,
            RecordEditKind::Genesis,
            ScopePolicy::Pair(*alice_rid.as_bytes(), *carol_rid.as_bytes()),
            b"sneakernet-0x01-symmetric-reply",
            vec![alice_rid],
            CustodyAckTracking::Tracked,
        ))
        .await
        .unwrap();

    wait_until_pulsing!(15_000, &[&bob, &dave, &carol2], || async {
        bob.custodian_capsules_snapshot()
            .await
            .iter()
            .any(|c| c.header.is_cloaked_custody() && !c.header.is_tombstone())
    })
    .await;

    let sym_caps: Vec<SpacetimeCapsule> = bob
        .custodian_capsules_snapshot()
        .await
        .into_iter()
        .filter(|c| !c.header.is_tombstone())
        .collect();
    assert_eq!(sym_caps.len(), 1);
    assert_eq!(
        sym_caps[0].encrypted_payload.first().copied(),
        Some(0x01),
        "Carol's reply after adopting pair_osc_secret must use 0x01 symmetric cloaked custody"
    );
    // 0x01 symmetric format: 1B version + dyadic_plain + 16B Poly1305 tag
    let sym_plain_len = sym_caps[0].encrypted_payload.len() - 1 - 16;
    assert!(matches!(sym_plain_len, 512 | 2048 | 8192 | 32768 | 131_072));

    // Subscribe to Carol's events BEFORE Alice3 boots (wake_known_friends_once connects immediately!).
    assert!(
        !carol2.is_custody_acked(eid_reply).await,
        "eid_reply must not be acked while Alice is still offline"
    );
    let carol_events = std::sync::Mutex::new(carol2.subscribe_fabric_events());
    let (_ma3, alice3) = spawn_mesh_node(&dir_a, "@sneak-alice.myc").await;
    alice3.attach_trace_sink(Some(Arc::clone(&sink)));
    alice3
        .connect_pair_ticket(&bob_ticket, PairModeKind::StandingContact)
        .await
        .unwrap();

    let live_final = [&alice3, &bob, &dave, &carol2];
    let saw_carol_ack_event = std::sync::atomic::AtomicBool::new(false);
    wait_until_pulsing!(18_000, &live_final, || async {
        if let Ok(mut rx) = carol_events.lock() {
            loop {
                match rx.try_recv() {
                    Ok(FabricEvent::CustodyAcked { entity_id }) if entity_id == eid_reply => {
                        saw_carol_ack_event.store(true, Ordering::Relaxed);
                    }
                    Ok(_) | Err(tokio::sync::broadcast::error::TryRecvError::Lagged(_)) => {}
                    Err(
                        tokio::sync::broadcast::error::TryRecvError::Empty
                        | tokio::sync::broadcast::error::TryRecvError::Closed,
                    ) => break,
                }
            }
        }
        alice3
            .get_record(pair_scope, eid_reply)
            .await
            .is_some_and(|r| r.payload.as_bytes() == b"sneakernet-0x01-symmetric-reply")
            && carol2.is_custody_acked(eid_reply).await
            && saw_carol_ack_event.load(Ordering::Relaxed)
    })
    .await;
    assert!(saw_carol_ack_event.load(Ordering::Relaxed));

    // Verify all custodian capsules on Bob and Dave are now nullified with 0 payload bytes.
    for cust in [&bob, &dave] {
        for c in cust.custodian_capsules_snapshot().await {
            assert!(c.has_valid_custody_nullifier());
            assert!(c.encrypted_payload.is_empty());
        }
    }

    let events = sink.snapshot();
    let stored_count = events
        .iter()
        .filter(|e| matches!(e.kind, FabricTraceKind::CustodyStored { .. }))
        .count();
    let nullified_count = events
        .iter()
        .filter(|e| matches!(e.kind, FabricTraceKind::CustodyNullified { .. }))
        .count();
    assert!(stored_count >= 3);
    assert!(nullified_count >= 3);
    let report = replay_and_audit_trace(&events).expect("OSC multi-hop trace audit must be clean");
    assert!(report.is_clean());
    drop(mc2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn osc_multiple_custody_targets_selective_delivery_and_independent_nullification() {
    let dir_a = TempVaultDir::new("osc-multi-a");
    let dir_b = TempVaultDir::new("osc-multi-b");
    let dir_c = TempVaultDir::new("osc-multi-c");
    let dir_e = TempVaultDir::new("osc-multi-e");

    let (_ma, alice) = spawn_mesh_node(&dir_a, "@multi-alice.myc").await;
    let (_mb, bob) = spawn_mesh_node(&dir_b, "@multi-bob.myc").await;
    let (mc, carol) = spawn_mesh_node(&dir_c, "@multi-carol.myc").await;
    let (me, erin) = spawn_mesh_node(&dir_e, "@multi-erin.myc").await;

    let alice_rid = alice.local_root_id().await;
    let carol_rid = carol.local_root_id().await;
    let erin_rid = erin.local_root_id().await;

    pair_backends(&alice, &bob).await;
    pair_backends(&bob, &carol).await;
    pair_backends(&bob, &erin).await;

    let all_init = [&alice, &bob, &carol, &erin];
    wait_until_pulsing!(12_000, &all_init, || async {
        alice.has_known_root_kem_or_manifest(carol_rid).await
            && alice.has_known_root_kem_or_manifest(erin_rid).await
    })
    .await;

    // Both Carol and Erin go offline.
    mc.flush_pending_persistence().await;
    me.flush_pending_persistence().await;
    drop(carol);
    drop(mc);
    drop(erin);
    drop(me);

    let grp_scope = ScopeId::group(
        CapsuleDigest::from_raw_bytes(*blake3::hash(b"multi-custody-grp").as_bytes()),
        ScopeTier::new(0),
    );
    let _ = alice
        .ensure_explicit_ratchet_scope(grp_scope, vec![alice_rid, carol_rid, erin_rid], Vec::new())
        .await
        .unwrap();
    let eid = make_eid("multi-target-rec", 1);
    alice
        .put_record(make_req(
            grp_scope,
            eid,
            RecordEditKind::Genesis,
            ScopePolicy::ExplicitRatchetMembers,
            b"secret-for-carol-and-erin",
            vec![carol_rid, erin_rid],
            CustodyAckTracking::Tracked,
        ))
        .await
        .unwrap();

    wait_until_pulsing!(8_000, &[&alice, &bob], || async {
        bob.custodian_capsules_snapshot().await.len() == 2
    })
    .await;

    // Only Carol boots back online; Erin remains offline.
    let (_mc2, carol2) = spawn_mesh_node(&dir_c, "@multi-carol.myc").await;
    let (bob_ticket, _) = bob.mint_pair_ticket().await.unwrap();
    carol2
        .connect_pair_ticket(&bob_ticket, PairModeKind::StandingContact)
        .await
        .unwrap();

    wait_until_pulsing!(10_000, &[&alice, &bob, &carol2], || async {
        carol2.get_record(grp_scope, eid).await.is_some()
            && bob
                .custodian_capsules_snapshot()
                .await
                .iter()
                .filter(|c| c.has_valid_custody_nullifier())
                .count()
                == 1
    })
    .await;

    // Exactly 1 capsule on Bob is nullified (Carol's); Erin's capsule remains intact and non-nullified!
    let bob_mid = bob.custodian_capsules_snapshot().await;
    assert_eq!(bob_mid.len(), 2);
    assert_eq!(
        bob_mid.iter().filter(|c| c.has_valid_custody_nullifier()).count(),
        1
    );
    assert_eq!(
        bob_mid
            .iter()
            .filter(|c| !c.header.is_tombstone() && !c.encrypted_payload.is_empty())
            .count(),
        1
    );

    // Now Erin boots back online and unwraps her own capsule -> both capsules nullified!
    let (_me2, erin2) = spawn_mesh_node(&dir_e, "@multi-erin.myc").await;
    erin2
        .connect_pair_ticket(&bob_ticket, PairModeKind::StandingContact)
        .await
        .unwrap();

    wait_until_pulsing!(10_000, &[&alice, &bob, &erin2], || async {
        erin2.get_record(grp_scope, eid).await.is_some()
            && bob
                .custodian_capsules_snapshot()
                .await
                .iter()
                .all(|c| c.has_valid_custody_nullifier() && c.encrypted_payload.is_empty())
    })
    .await;
    assert_eq!(
        erin2.get_record(grp_scope, eid).await.unwrap().payload.as_bytes(),
        b"secret-for-carol-and-erin"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn osc_l2_custody_beacon64_wake_sleep_and_app_foreground_battery_gate() {
    let dir_a = TempVaultDir::new("l2b-a");
    let dir_b = TempVaultDir::new("l2b-b");
    let dir_c = TempVaultDir::new("l2b-c");

    let (_ma, alice) = spawn_mesh_node(&dir_a, "@l2b-alice.myc").await;
    let (_mb, bob) = spawn_mesh_node(&dir_b, "@l2b-bob.myc").await;
    let (mc, carol) = spawn_mesh_node(&dir_c, "@l2b-carol.myc").await;

    // 1. Background/Foreground MulticastPermission battery gate on Mesh + ClientServer backends.
    let snap_init = bob.identity_snapshot().await;
    assert_eq!(snap_init.l2_multicast, MulticastPermission::Denied);
    assert!(!snap_init.l2_multicast.is_permitted());

    bob.set_app_foreground(AppVisibility::Foreground).await;
    let snap_fg = bob.identity_snapshot().await;
    assert_eq!(snap_fg.l2_multicast, MulticastPermission::Permitted);
    assert!(snap_fg.l2_multicast.is_permitted());

    bob.set_app_foreground(AppVisibility::Background).await;
    let snap_bg = bob.identity_snapshot().await;
    assert_eq!(snap_bg.l2_multicast, MulticastPermission::Denied);

    // Also verify identical battery gate on ClientServerSpacetimeBackend.
    let hub = SpacetimeHubServer::new();
    let cs_node: Arc<dyn SpacetimeBackend> =
        ClientServerSpacetimeBackend::connect(hub, &handle("@l2b-cs.myc")).unwrap();
    assert_eq!(cs_node.identity_snapshot().await.l2_multicast, MulticastPermission::Denied);
    cs_node.set_app_foreground(AppVisibility::Foreground).await;
    assert_eq!(
        cs_node.identity_snapshot().await.l2_multicast,
        MulticastPermission::Permitted
    );
    cs_node.set_app_foreground(AppVisibility::Background).await;
    assert_eq!(cs_node.identity_snapshot().await.l2_multicast, MulticastPermission::Denied);

    // 2. L2CustodyBeacon64 initial empty state.
    let empty_beacon = snap_bg.l2_custody_beacon;
    assert_eq!(empty_beacon.iblt_root_8b, [0u8; 8]);
    assert_eq!(empty_beacon.mailbox_bloom_40b, [0u8; 40]);
    assert_eq!(
        empty_beacon.cap_flags & (L2_CAP_LINK_UNICAST | L2_CAP_WIFI_AWARE_NAN | L2_CAP_BLE5_EXT_ADV),
        L2_CAP_LINK_UNICAST | L2_CAP_WIFI_AWARE_NAN | L2_CAP_BLE5_EXT_ADV
    );
    let empty_bytes = empty_beacon.to_bytes();
    assert_eq!(&empty_bytes[0..2], &L2_BEACON_MAGIC);
    assert_eq!(L2CustodyBeacon64::from_bytes(&empty_bytes), Some(empty_beacon));
    assert!(L2CustodyBeacon64::from_bytes(&[0u8; 63]).is_none());
    assert!(L2CustodyBeacon64::from_bytes(&[0u8; 64]).is_none());

    // 3. Store cloaked custody on Bob while Carol is offline -> L2 beacon Bloom tag + IBLT root activate.
    let alice_rid = alice.local_root_id().await;
    let carol_rid = carol.local_root_id().await;
    pair_backends(&alice, &bob).await;
    pair_backends(&bob, &carol).await;
    wait_until_pulsing!(10_000, &[&alice, &bob, &carol], || async {
        alice.has_known_root_kem_or_manifest(carol_rid).await
    })
    .await;

    mc.flush_pending_persistence().await;
    drop(carol);
    drop(mc);

    let pair_scope = ScopeId::pair(alice_rid, carol_rid);
    let eid = make_eid("l2-beacon-wake", 1);
    alice
        .put_record(make_req(
            pair_scope,
            eid,
            RecordEditKind::Genesis,
            ScopePolicy::Pair(*alice_rid.as_bytes(), *carol_rid.as_bytes()),
            b"wake-on-bloom-hint",
            vec![carol_rid],
            CustodyAckTracking::Tracked,
        ))
        .await
        .unwrap();

    wait_until_pulsing!(8_000, &[&alice, &bob], || async {
        bob.custodian_capsules_snapshot().await.len() == 1
    })
    .await;

    let drop_tag = bob.custodian_capsules_snapshot().await[0].header.scope_id;
    let loaded_beacon = bob.identity_snapshot().await.l2_custody_beacon;
    assert_ne!(loaded_beacon.iblt_root_8b, [0u8; 8]);
    assert!(loaded_beacon.might_contain_tag(&drop_tag));

    // Exact 64-byte wire serialization roundtrip preserves Bloom & IBLT fields.
    let wire64 = loaded_beacon.to_bytes();
    assert_eq!(L2CustodyBeacon64::from_bytes(&wire64), Some(loaded_beacon));

    // Wake behavior: matching watched tag or differing IBLT root wakes node.
    let matching_root_peer = L2CustodyBeacon64 {
        iblt_root_8b: loaded_beacon.iblt_root_8b,
        ..Default::default()
    };
    assert!(matching_root_peer.should_wake_for_peer(&loaded_beacon, &[drop_tag]));

    // Sleep behavior: deterministic unwatched tag that does not collide in 320-bit Bloom filter.
    let unwatched_tag = (1usize..10_000)
        .map(|i| make_digest("unwatched-l2-sleep", i))
        .find(|t| !loaded_beacon.might_contain_tag(t))
        .expect("find non-colliding unwatched drop tag");
    assert!(!matching_root_peer.should_wake_for_peer(&loaded_beacon, &[unwatched_tag]));

    // Differing IBLT root wakes even without watched tag match.
    assert!(empty_beacon.should_wake_for_peer(&loaded_beacon, &[unwatched_tag]));

    // 4. After Carol unwraps & nullifies, Bob's L2 beacon clears the delivered drop_tag hint!
    let (_mc2, carol2) = spawn_mesh_node(&dir_c, "@l2b-carol.myc").await;
    let (bob_ticket, _) = bob.mint_pair_ticket().await.unwrap();
    carol2
        .connect_pair_ticket(&bob_ticket, PairModeKind::StandingContact)
        .await
        .unwrap();
    wait_until_pulsing!(10_000, &[&bob, &carol2], || async {
        bob.custodian_capsules_snapshot()
            .await
            .first()
            .is_some_and(SpacetimeCapsule::has_valid_custody_nullifier)
    })
    .await;

    let post_null_beacon = bob.identity_snapshot().await.l2_custody_beacon;
    assert!(!post_null_beacon.might_contain_tag(&drop_tag));
    assert_ne!(post_null_beacon.iblt_root_8b, loaded_beacon.iblt_root_8b);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn osc_nullifier_prevents_stale_cloaked_capsule_resurrection_over_wire() {
    let dir_a = TempVaultDir::new("null-res-a");
    let dir_b = TempVaultDir::new("null-res-b");
    let dir_c = TempVaultDir::new("null-res-c");

    let (_ma, alice) = spawn_mesh_node(&dir_a, "@nres-alice.myc").await;
    let (_mb, bob) = spawn_mesh_node(&dir_b, "@nres-bob.myc").await;
    let (mc, carol) = spawn_mesh_node(&dir_c, "@nres-carol.myc").await;

    let sink = Arc::new(FabricTraceSink::new_enabled(RecordCount::new(4096)));
    bob.attach_trace_sink(Some(Arc::clone(&sink)));

    let alice_rid = alice.local_root_id().await;
    let carol_rid = carol.local_root_id().await;

    pair_backends(&alice, &bob).await;
    pair_backends(&bob, &carol).await;
    wait_until_pulsing!(10_000, &[&alice, &bob, &carol], || async {
        alice.has_known_root_kem_or_manifest(carol_rid).await
    })
    .await;

    mc.flush_pending_persistence().await;
    drop(carol);
    drop(mc);

    let pair_scope = ScopeId::pair(alice_rid, carol_rid);
    let eid = make_eid("null-resurrect", 1);
    alice
        .put_record(make_req(
            pair_scope,
            eid,
            RecordEditKind::Genesis,
            ScopePolicy::Pair(*alice_rid.as_bytes(), *carol_rid.as_bytes()),
            b"do-not-resurrect-after-nullifier",
            vec![carol_rid],
            CustodyAckTracking::Tracked,
        ))
        .await
        .unwrap();

    wait_until_pulsing!(8_000, &[&alice, &bob], || async {
        bob.custodian_capsules_snapshot().await.len() == 1
    })
    .await;
    let stale_cloaked = bob.custodian_capsules_snapshot().await[0].clone();
    assert!(!stale_cloaked.encrypted_payload.is_empty());

    // Carol comes online, delivers, and nullifies Bob's custody slot.
    let (_mc2, carol2) = spawn_mesh_node(&dir_c, "@nres-carol.myc").await;
    let (bob_ticket, _) = bob.mint_pair_ticket().await.unwrap();
    carol2
        .connect_pair_ticket(&bob_ticket, PairModeKind::StandingContact)
        .await
        .unwrap();
    wait_until_pulsing!(10_000, &[&alice, &bob, &carol2], || async {
        bob.custodian_capsules_snapshot()
            .await
            .first()
            .is_some_and(|c| c.has_valid_custody_nullifier() && c.encrypted_payload.is_empty())
    })
    .await;

    // Replay the stale cloaked custody capsule over the wire from Alice to Bob!
    let bob_pid = bob.local_peer_id();
    alice
        .transport_opt()
        .unwrap()
        .send_frame_to(
            *bob_pid.as_bytes(),
            &MeshSyncFrame::SpacetimeCapsuleFrame(Box::new(stale_cloaked.clone())),
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(120)).await;

    // Bob MUST keep the nullifier and 0 payload bytes!
    let bob_after = bob.custodian_capsules_snapshot().await;
    assert_eq!(bob_after.len(), 1);
    assert!(bob_after[0].has_valid_custody_nullifier());
    assert!(bob_after[0].encrypted_payload.is_empty());

    // TraceReplayer must verify ZERO PostNullifierReadmission violations!
    let events = sink.snapshot();
    let report = replay_and_audit_trace(&events).expect("no post-nullifier readmission");
    assert!(report.is_clean());
}

// ============================================================================
// SECTION 4: Adversarial Capsule & Custody Tampering (Strict Fail-Closed)
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn adversarial_forged_author_mismatched_device_flipped_envelope_and_payload_fail_closed() {
    let dir_a = TempVaultDir::new("adv-auth-a");
    let dir_e = TempVaultDir::new("adv-auth-e");
    let (_ma, alice) = spawn_mesh_node(&dir_a, "@adv-alice.myc").await;
    let (_me, eve) = spawn_mesh_node(&dir_e, "@adv-eve.myc").await;

    let alice_rid = alice.local_root_id().await;
    let eve_rid = eve.local_root_id().await;
    let scope = ScopeId::feed(alice_rid, FeedRing::new(1));
    let eid = make_eid("adv-capsule-1", 1);

    alice
        .put_record(make_req(
            scope,
            eid,
            RecordEditKind::Genesis,
            ScopePolicy::AuthorContacts1Hop,
            b"authentic-signed-aead-payload-0123456789",
            Vec::new(),
            CustodyAckTracking::Untracked,
        ))
        .await
        .unwrap();
    let valid_cap = alice.get_capsule(scope, eid).await.unwrap();

    // Helper to assert any mutated capsule fails closed on a clean receiver.
    async fn assert_tampered_rejected(label: &str, tampered: SpacetimeCapsule, scope: ScopeId, eid: EntityId) {
        let dir_rx = TempVaultDir::new("adv-rx");
        let (_mr, rx) = spawn_mesh_node(&dir_rx, "@adv-rx.myc").await;
        let res = rx.ingest_external_capsule(tampered).await;
        assert!(
            res.is_err(),
            "tampered vector `{label}` must fail closed with Err, got {res:?}"
        );
        assert!(
            rx.get_record(scope, eid).await.is_none(),
            "tampered vector `{label}` must not store record"
        );
        assert!(
            rx.list_records().await.is_empty(),
            "tampered vector `{label}` must leave list_records() empty"
        );
    }

    // 1. Forged author_root_id (flipped byte and Eve's RootId).
    let mut forged_author_flip = valid_cap.clone();
    forged_author_flip.author_root_id[0] ^= 0x01;
    assert_tampered_rejected("forged-author-bitflip", forged_author_flip, scope, eid).await;

    let mut forged_author_eve = valid_cap.clone();
    forged_author_eve.author_root_id = *eve_rid.as_bytes();
    assert_tampered_rejected("forged-author-eve", forged_author_eve, scope, eid).await;

    // 2. Mismatched sender_device_id (AAD & ratchet key derivation bound).
    let mut forged_device = valid_cap.clone();
    forged_device.sender_device_id[31] ^= 0x80;
    assert_tampered_rejected("mismatched-sender-device", forged_device, scope, eid).await;

    let mut eve_device = valid_cap.clone();
    eve_device.sender_device_id = *eve.local_peer_id().as_bytes();
    assert_tampered_rejected("eve-sender-device", eve_device, scope, eid).await;

    // 3. Bit-flipped auth_envelope_56 across epoch_tag (0..8), ratchet_seq (8..16), nonce (16..40), aead_tag (40..56).
    for &(region, idx) in &[
        ("envelope-epoch-tag", 0usize),
        ("envelope-ratchet-seq", 8),
        ("envelope-nonce", 16),
        ("envelope-aead-tag", 40),
        ("envelope-aead-tag-end", 55),
    ] {
        let mut flipped_env = valid_cap.clone();
        flipped_env.auth_envelope_56[idx] ^= 0x01;
        assert_tampered_rejected(region, flipped_env, scope, eid).await;
    }

    // 4. Bit-flipped encrypted_payload (start, middle, end) & truncated/extended payload.
    let ct_len = valid_cap.encrypted_payload.len();
    for &(label, pos) in &[
        ("payload-flip-first", 0usize),
        ("payload-flip-mid", ct_len / 2),
        ("payload-flip-last", ct_len - 1),
    ] {
        let mut flipped_ct = valid_cap.clone();
        flipped_ct.encrypted_payload[pos] ^= 0x40;
        assert_tampered_rejected(label, flipped_ct, scope, eid).await;
    }
    let mut truncated_ct = valid_cap.clone();
    truncated_ct.encrypted_payload.pop();
    assert_tampered_rejected("payload-truncated", truncated_ct, scope, eid).await;

    // 5. Tampered header fields bound into the 156-byte AAD (hlc_ms, hlc_logical, entity_id, scope_id).
    let mut bad_hlc = valid_cap.clone();
    bad_hlc.header.hlc_ms = bad_hlc.header.hlc_ms.wrapping_add(1);
    assert_tampered_rejected("header-hlc-ms", bad_hlc, scope, eid).await;

    let mut bad_log = valid_cap.clone();
    bad_log.header.hlc_logical = bad_log.header.hlc_logical.wrapping_add(1);
    assert_tampered_rejected("header-hlc-logical", bad_log, scope, eid).await;

    let mut bad_eid = valid_cap.clone();
    bad_eid.header.entity_id[0] ^= 0xFF;
    assert_tampered_rejected("header-entity-id", bad_eid, scope, eid).await;

    let mut bad_sid = valid_cap.clone();
    bad_sid.header.scope_id[0] ^= 0xFF;
    assert_tampered_rejected("header-scope-id", bad_sid, scope, eid).await;

    // 6. Control check: untampered original capsule succeeds cleanly on a fresh node!
    let dir_ok = TempVaultDir::new("adv-ok");
    let (_mok, rx_ok) = spawn_mesh_node(&dir_ok, "@adv-ok.myc").await;
    let ingested = rx_ok
        .ingest_external_capsule(valid_cap)
        .await
        .expect("untampered capsule must succeed")
        .expect("untampered capsule must be admitted");
    assert_eq!(
        ingested.payload.as_bytes(),
        b"authentic-signed-aead-payload-0123456789"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn adversarial_unauthorized_external_system_control_and_cloaked_custody_rejected() {
    let dir_a = TempVaultDir::new("adv-sys-a");
    let dir_b = TempVaultDir::new("adv-sys-b");
    let (_ma, alice) = spawn_mesh_node(&dir_a, "@sys-alice.myc").await;
    let (_mb, bob) = spawn_mesh_node(&dir_b, "@sys-bob.myc").await;

    let alice_rid = alice.local_root_id().await;

    // 1. put_record with ScopePolicy::SystemControl is forbidden.
    let err_put = alice
        .put_record(make_req(
            ScopeId::system_control(alice_rid),
            make_eid("forged-sysctrl", 1),
            RecordEditKind::Genesis,
            ScopePolicy::SystemControl,
            b"evil-control",
            Vec::new(),
            CustodyAckTracking::Untracked,
        ))
        .await
        .unwrap_err();
    assert!(matches!(err_put, UiError::InvalidIpcRequest(_)));

    // 2. Real SystemControl manifest capsule injected via ingest_external_capsule must be rejected.
    let sys_scope = ScopeId::system_control(alice_rid);
    let manifest_eid = EntityId::from_raw_bytes(blake3::derive_key(
        "mycelium-sysctrl-manifest",
        alice_rid.as_bytes(),
    ));
    let real_sys_cap = alice
        .get_capsule(sys_scope, manifest_eid)
        .await
        .expect("manifest capsule exists");
    assert_eq!(real_sys_cap.policy, ScopePolicy::SystemControl);
    let err_ext_sys = bob.ingest_external_capsule(real_sys_cap).await.unwrap_err();
    assert!(matches!(err_ext_sys, UiError::InvalidIpcRequest(_)));

    // 3. Synthetic SystemControl capsule rejected.
    let synth_sys = SpacetimeCapsule::new_live(
        *sys_scope.as_bytes(),
        *make_eid("synth-sys", 1).as_bytes(),
        [0u8; 16],
        10_000,
        0,
        false,
        *alice_rid.as_bytes(),
        *alice.local_peer_id().as_bytes(),
        [0u8; 32],
        b"fake-sysctrl".to_vec(),
        [0u8; 56],
    )
    .with_policy(ScopePolicy::SystemControl);
    assert!(matches!(
        bob.ingest_external_capsule(synth_sys).await,
        Err(UiError::InvalidIpcRequest(_))
    ));

    // 4. Cloaked custody capsule injected via ingest_external_capsule must be rejected.
    let cloaked_cap = SpacetimeCapsule::new_cloaked_custody(
        [0xAA; 32],
        [0xBB; 32],
        [0u8; 16],
        60_000,
        4,
        vec![0x01; 529],
        [0u8; 56],
    );
    assert!(matches!(
        bob.ingest_external_capsule(cloaked_cap).await,
        Err(UiError::InvalidIpcRequest(_))
    ));

    // 5. Cloaked custody nullifier injected via ingest_external_capsule must be rejected.
    let null_cap = SpacetimeCapsule::new_custody_nullifier([0xAA; 32], [0xCC; 32], [0u8; 16], 60_000);
    assert!(matches!(
        bob.ingest_external_capsule(null_cap).await,
        Err(UiError::InvalidIpcRequest(_))
    ));

    // 6. Also verify ClientServerSpacetimeBackend enforces identical external rejection.
    let hub = SpacetimeHubServer::new();
    let cs: Arc<dyn SpacetimeBackend> =
        ClientServerSpacetimeBackend::connect(hub, &handle("@sys-cs.myc")).unwrap();
    let cloaked_cs = SpacetimeCapsule::new_cloaked_custody(
        [0x11; 32],
        [0x22; 32],
        [0u8; 16],
        60_000,
        2,
        vec![0x01; 529],
        [0u8; 56],
    );
    assert!(matches!(
        cs.ingest_external_capsule(cloaked_cs).await,
        Err(UiError::InvalidIpcRequest(_))
    ));

    // 7. Header well-formedness invariants reject invalid flag combinations & tombstone payloads.
    let bad_tomb_with_payload = SpacetimeCapsule {
        header: SpacetimeCapsuleHeader {
            scope_id: [1u8; 32],
            entity_id: [2u8; 32],
            parent_fold: [0u8; 16],
            hlc_ms: 1000,
            hlc_logical: 0,
            flags: CAPSULE_FLAG_TOMBSTONE,
        },
        author_root_id: [3u8; 32],
        sender_device_id: [4u8; 32],
        bao_payload_root: [0u8; 32],
        encrypted_payload: vec![1, 2, 3],
        auth_envelope_56: [0u8; 56],
        policy: ScopePolicy::AuthorContacts1Hop,
    };
    assert!(!bad_tomb_with_payload.is_well_formed(1_048_576));

    let bad_edited_tomb = SpacetimeCapsuleHeader {
        flags: CAPSULE_FLAG_TOMBSTONE | CAPSULE_FLAG_EDITED | CAPSULE_FLAG_CUSTODY_NULLIFIER,
        ..Default::default()
    };
    assert!(!bad_edited_tomb.is_well_formed(0, 1_048_576));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn adversarial_forged_nullifier_preimage_and_corrupted_custody_fail_closed_over_wire() {
    let dir_a = TempVaultDir::new("adv-null-a");
    let dir_b = TempVaultDir::new("adv-null-b");
    let dir_c = TempVaultDir::new("adv-null-c");

    let (_ma, alice) = spawn_mesh_node(&dir_a, "@anull-alice.myc").await;
    let (mb, bob) = spawn_mesh_node(&dir_b, "@anull-bob.myc").await;
    let (mc, carol) = spawn_mesh_node(&dir_c, "@anull-carol.myc").await;

    let alice_rid = alice.local_root_id().await;
    let carol_rid = carol.local_root_id().await;

    pair_backends(&alice, &bob).await;
    pair_backends(&bob, &carol).await;
    wait_until_pulsing!(10_000, &[&alice, &bob, &carol], || async {
        alice.has_known_root_kem_or_manifest(carol_rid).await
    })
    .await;

    mc.flush_pending_persistence().await;
    drop(carol);
    drop(mc);

    let pair_scope = ScopeId::pair(alice_rid, carol_rid);
    let eid = make_eid("adv-nullifier-entity", 1);
    alice
        .put_record(make_req(
            pair_scope,
            eid,
            RecordEditKind::Genesis,
            ScopePolicy::Pair(*alice_rid.as_bytes(), *carol_rid.as_bytes()),
            b"protected-custody-payload",
            vec![carol_rid],
            CustodyAckTracking::Tracked,
        ))
        .await
        .unwrap();

    wait_until_pulsing!(8_000, &[&alice, &bob], || async {
        bob.custodian_capsules_snapshot().await.len() == 1
    })
    .await;

    let real_cloaked = bob.custodian_capsules_snapshot().await[0].clone();
    let drop_tag = real_cloaked.header.scope_id;
    let outer_eid = real_cloaked.header.entity_id;

    // 1. Pure check: forged nullifier preimage (BLAKE3(preimage) != outer_entity_id) fails closed.
    let mut forged_null = SpacetimeCapsule {
        header: SpacetimeCapsuleHeader {
            scope_id: drop_tag,
            entity_id: outer_eid,
            parent_fold: [0u8; 16],
            hlc_ms: real_cloaked.header.hlc_ms + 60_000,
            hlc_logical: 0,
            flags: CAPSULE_FLAG_TOMBSTONE | CAPSULE_FLAG_CLOAKED_CUSTODY | CAPSULE_FLAG_CUSTODY_NULLIFIER,
        },
        author_root_id: [0xDEu8; 32], // BLAKE3([0xDE; 32]) != outer_eid
        sender_device_id: [0u8; 32],
        bao_payload_root: [0u8; 32],
        encrypted_payload: Vec::new(),
        auth_envelope_56: [0u8; 56],
        policy: ScopePolicy::BlindCustody,
    };
    assert_ne!(*blake3::hash(&forged_null.author_root_id).as_bytes(), outer_eid);
    assert!(!forged_null.has_valid_custody_nullifier());
    let mut clone_cloaked = real_cloaked.clone();
    assert!(!clone_cloaked.apply_custody_nullifier([0xDEu8; 32], real_cloaked.header.hlc_ms + 60_000));
    assert!(!clone_cloaked.join_in_place(forged_null.clone()));
    assert!(!clone_cloaked.encrypted_payload.is_empty());

    // 2. Wire check: send forged nullifier to blind custodian Bob over live transport -> Bob MUST reject!
    let bob_pid = bob.local_peer_id();
    alice
        .transport_opt()
        .unwrap()
        .send_frame_to(
            *bob_pid.as_bytes(),
            &MeshSyncFrame::SpacetimeCapsuleFrame(Box::new(forged_null.clone())),
        )
        .await
        .unwrap();
    // Also send a valid-looking nullifier for a wrong outer_eid with mismatched preimage.
    forged_null.author_root_id[0] ^= 0x01;
    alice
        .transport_opt()
        .unwrap()
        .send_frame_to(
            *bob_pid.as_bytes(),
            &MeshSyncFrame::SpacetimeCapsuleFrame(Box::new(forged_null)),
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(120)).await;

    let bob_after_forge = bob.custodian_capsules_snapshot().await;
    assert_eq!(bob_after_forge.len(), 1);
    assert!(!bob_after_forge[0].has_valid_custody_nullifier());
    assert!(!bob_after_forge[0].header.is_tombstone());
    assert_eq!(
        bob_after_forge[0].encrypted_payload.len(),
        real_cloaked.encrypted_payload.len()
    );
    assert!(!alice.is_custody_acked(eid).await);

    // 3. Wire check: send corrupted 0x02 ML-KEM and 0x01 symmetric cloaked capsules to Carol -> fail closed!
    // Temporarily shut down Bob before booting Carol2 so wake_known_friends_once() cannot deliver real_cloaked yet.
    mb.flush_pending_persistence().await;
    drop(bob);
    drop(mb);

    let (_mc2, carol2) = spawn_mesh_node(&dir_c, "@anull-carol.myc").await;
    let carol_pid = carol2.local_peer_id();
    let dir_d = TempVaultDir::new("adv-null-dave");
    let (_md, dave) = spawn_mesh_node(&dir_d, "@anull-dave.myc").await;
    pair_backends(&dave, &carol2).await;

    // Craft bit-flipped 0x02 bundle (corrupted ciphertext byte) and send via Dave -> Carol2.
    let mut bad_0x02 = real_cloaked.clone();
    let last_idx = bad_0x02.encrypted_payload.len() - 1;
    bad_0x02.encrypted_payload[last_idx] ^= 0xFF;
    bad_0x02.header.entity_id[0] ^= 0x01; // different slot so it won't clash with real one
    bad_0x02.bao_payload_root = *blake3::hash(&bad_0x02.encrypted_payload).as_bytes();

    // Craft truncated 0x02 bundle and bad version 0xFF bundle and corrupted 0x01 bundle.
    let mut bad_0x02_trunc = real_cloaked.clone();
    bad_0x02_trunc.encrypted_payload = vec![0x02, 0xFF, 0x7F, 0x01, 0x02];
    bad_0x02_trunc.header.entity_id[1] ^= 0x01;
    bad_0x02_trunc.bao_payload_root = *blake3::hash(&bad_0x02_trunc.encrypted_payload).as_bytes();

    let mut bad_0x01 = real_cloaked.clone();
    bad_0x01.encrypted_payload = vec![0x01; 529];
    bad_0x01.header.entity_id[2] ^= 0x01;
    bad_0x01.bao_payload_root = *blake3::hash(&bad_0x01.encrypted_payload).as_bytes();

    let mut bad_ver = real_cloaked.clone();
    bad_ver.encrypted_payload[0] = 0xFE;
    bad_ver.header.entity_id[3] ^= 0x01;
    bad_ver.bao_payload_root = *blake3::hash(&bad_ver.encrypted_payload).as_bytes();

    for bad in [bad_0x02, bad_0x02_trunc, bad_0x01, bad_ver] {
        dave.transport_opt()
            .unwrap()
            .send_frame_to(
                *carol_pid.as_bytes(),
                &MeshSyncFrame::SpacetimeCapsuleFrame(Box::new(bad)),
            )
            .await
            .unwrap();
    }
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert!(
        carol2.list_records().await.is_empty(),
        "corrupted 0x01/0x02/0xFE cloaked capsules must never decrypt or admit plaintext records"
    );
    assert!(!alice.is_custody_acked(eid).await);

    // 4. Now reboot Bob from dir_b and connect Carol2 & Alice -> real_cloaked flows Bob2 -> Carol2 -> Alice acked!
    let (_mb2, bob2) = spawn_mesh_node(&dir_b, "@anull-bob.myc").await;
    let (bob2_ticket, _) = bob2.mint_pair_ticket().await.unwrap();
    carol2
        .connect_pair_ticket(&bob2_ticket, PairModeKind::StandingContact)
        .await
        .unwrap();
    alice
        .connect_pair_ticket(&bob2_ticket, PairModeKind::StandingContact)
        .await
        .unwrap();
    wait_until_pulsing!(10_000, &[&alice, &bob2, &carol2], || async {
        carol2.get_record(pair_scope, eid).await.is_some()
            && alice.is_custody_acked(eid).await
    })
    .await;
    assert_eq!(
        carol2.get_record(pair_scope, eid).await.unwrap().payload.as_bytes(),
        b"protected-custody-payload"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn adversarial_cross_author_overwrite_and_blocked_peer_and_explicit_revocation_fail_closed() {
    let dir_a = TempVaultDir::new("adv-pol-a");
    let dir_b = TempVaultDir::new("adv-pol-b");
    let dir_e = TempVaultDir::new("adv-pol-e");

    let (_ma, alice) = spawn_mesh_node(&dir_a, "@pol-alice.myc").await;
    let (_mb, bob) = spawn_mesh_node(&dir_b, "@pol-bob.myc").await;
    let (_me, eve) = spawn_mesh_node(&dir_e, "@pol-eve.myc").await;

    let sink = Arc::new(FabricTraceSink::new_enabled(RecordCount::new(4096)));
    bob.attach_trace_sink(Some(Arc::clone(&sink)));

    let alice_rid = alice.local_root_id().await;
    let bob_rid = bob.local_root_id().await;
    let eve_rid = eve.local_root_id().await;

    pair_backends(&alice, &bob).await;

    // 1. Cross-author overwrite attempt on Pair(Alice, Bob) or ExplicitRoots fails under DefaultSingleAuthorAdmission.
    let pair_scope = ScopeId::pair(alice_rid, bob_rid);
    let shared_eid = make_eid("single-author-lock", 1);
    alice
        .put_record(make_req(
            pair_scope,
            shared_eid,
            RecordEditKind::Genesis,
            ScopePolicy::Pair(*alice_rid.as_bytes(), *bob_rid.as_bytes()),
            b"alice-original-author",
            Vec::new(),
            CustodyAckTracking::Untracked,
        ))
        .await
        .unwrap();
    wait_until_pulsing!(8_000, &[&alice, &bob], || async {
        bob.get_record(pair_scope, shared_eid).await.is_some()
    })
    .await;

    // On honest Bob, local AuthorizationGate (DefaultSingleAuthorAdmission) rejects cross-author overwrite;
    // even if a compromised Bob strips his local hook to emit it, Alice's DefaultSingleAuthorAdmission rejects it!
    assert!(
        bob.put_record(make_req(
            pair_scope,
            shared_eid,
            RecordEditKind::Edit,
            ScopePolicy::Pair(*alice_rid.as_bytes(), *bob_rid.as_bytes()),
            b"bob-unauthorized-overwrite",
            Vec::new(),
            CustodyAckTracking::Untracked,
        ))
        .await
        .is_err(),
        "local AuthorizationGate must reject Bob cross-author overwrite"
    );
    struct CompromisedAcceptAllHook;
    impl mycelium_ui::RecordAdmissionHook for CompromisedAcceptAllHook {
        fn validate_inbound(
            &self,
            _existing: Option<&FabricRecord>,
            _incoming: &FabricRecord,
            _local_root_id: RootId,
        ) -> mycelium_ui::RecordAdmissionDecision {
            mycelium_ui::RecordAdmissionDecision::Accept
        }
    }
    bob.set_record_admission_hook(Arc::new(CompromisedAcceptAllHook))
        .await;
    let _bob_overwrite = bob
        .put_record(make_req(
            pair_scope,
            shared_eid,
            RecordEditKind::Edit,
            ScopePolicy::Pair(*alice_rid.as_bytes(), *bob_rid.as_bytes()),
            b"bob-unauthorized-overwrite",
            Vec::new(),
            CustodyAckTracking::Untracked,
        ))
        .await
        .unwrap();
    bob.set_record_admission_hook(Arc::new(mycelium_ui::DefaultSingleAuthorAdmission))
        .await;
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(
        alice.get_record(pair_scope, shared_eid).await.unwrap().payload.as_bytes(),
        b"alice-original-author"
    );

    // Check Eve forging into an ExplicitRoots([Alice, Eve]) scope for alice_post_eid on Bob
    // (before pairing Eve <-> Bob so Eve's capsule is evaluated directly by ingest_external_capsule):
    let shared_roots_policy = ScopePolicy::ExplicitRoots(vec![
        *alice_rid.as_bytes(),
        *bob_rid.as_bytes(),
        *eve_rid.as_bytes(),
    ]);
    let pub_scope = ScopeId::group(
        CapsuleDigest::from_raw_bytes(*blake3::hash(b"explicit-roots-shared").as_bytes()),
        ScopeTier::new(0),
    );
    let alice_post_eid = make_eid("alice-post", 2);
    alice
        .put_record(make_req(
            pub_scope,
            alice_post_eid,
            RecordEditKind::Genesis,
            shared_roots_policy.clone(),
            b"alice-canonical-post",
            Vec::new(),
            CustodyAckTracking::Untracked,
        ))
        .await
        .unwrap();
    wait_until_pulsing!(8_000, &[&alice, &bob], || async {
        bob.get_record(pub_scope, alice_post_eid).await.is_some()
    })
    .await;

    // Eve seals a record with the same (pub_scope, alice_post_eid) using ExplicitRoots and tries to overwrite on Bob.
    eve.put_record(make_req(
        pub_scope,
        alice_post_eid,
        RecordEditKind::Edit,
        shared_roots_policy,
        b"eve-hijack-post",
        Vec::new(),
        CustodyAckTracking::Untracked,
    ))
    .await
    .unwrap();
    let eve_cap = eve.get_capsule(pub_scope, alice_post_eid).await.unwrap();
    let ext_res = bob.ingest_external_capsule(eve_cap).await.unwrap();
    assert!(
        ext_res.is_none(),
        "cross-author overwrite must be rejected by DefaultSingleAuthorAdmission"
    );
    assert_eq!(
        bob.get_record(pub_scope, alice_post_eid)
            .await
            .unwrap()
            .payload
            .as_bytes(),
        b"alice-canonical-post"
    );
    assert!(
        sink.snapshot()
            .iter()
            .any(|e| matches!(e.kind, FabricTraceKind::RecordRejected { entity, .. } if entity == alice_post_eid))
    );

    // 2. Pair Eve <-> Bob, then block Eve via disconnect_or_purge_peer(..., BlockRoot)!
    pair_backends(&eve, &bob).await;
    let eve_pid = eve.local_peer_id();
    bob.disconnect_or_purge_peer(eve_pid, mycelium_ui::fabric::PurgeDisposition::BlockRoot)
        .await;
    let eve_scope = ScopeId::feed(eve_rid, FeedRing::new(1));
    let eve_eid = make_eid("after-block", 3);
    eve.put_record(make_req(
        eve_scope,
        eve_eid,
        RecordEditKind::Genesis,
        ScopePolicy::AuthorContacts1Hop,
        b"blocked-sender-payload",
        Vec::new(),
        CustodyAckTracking::Untracked,
    ))
    .await
    .unwrap();
    let blocked_cap = eve.get_capsule(eve_scope, eve_eid).await.unwrap();
    assert!(bob.ingest_external_capsule(blocked_cap).await.unwrap().is_none());
    assert!(bob.get_record(eve_scope, eve_eid).await.is_none());

    // 3. ExplicitRatchetMembers revocation: revoking Bob excludes Bob from post-revocation epochs!
    let exp_scope = ScopeId::group(
        CapsuleDigest::from_raw_bytes(*blake3::hash(b"adv-exp-rev").as_bytes()),
        ScopeTier::new(0),
    );
    assert!(
        alice
            .ensure_explicit_ratchet_scope(exp_scope, vec![alice_rid, bob_rid], Vec::new())
            .await
            .unwrap()
            .is_changed()
    );
    let e_before = make_eid("before-rev", 4);
    alice
        .put_record(make_req(
            exp_scope,
            e_before,
            RecordEditKind::Genesis,
            ScopePolicy::ExplicitRatchetMembers,
            b"epoch-0-member-ok",
            Vec::new(),
            CustodyAckTracking::Untracked,
        ))
        .await
        .unwrap();
    wait_until_pulsing!(8_000, &[&alice, &bob], || async {
        bob.get_record(exp_scope, e_before).await.is_some()
    })
    .await;

    // Revoke Bob from the explicit group!
    assert!(
        alice
            .ensure_explicit_ratchet_scope(exp_scope, vec![alice_rid], vec![bob_rid])
            .await
            .unwrap()
            .is_changed()
    );
    assert!(alice.is_root_authorized_in_scope(exp_scope, alice_rid).await);
    assert!(!alice.is_root_authorized_in_scope(exp_scope, bob_rid).await);

    let e_after = make_eid("after-rev", 5);
    alice
        .put_record(make_req(
            exp_scope,
            e_after,
            RecordEditKind::Genesis,
            ScopePolicy::ExplicitRatchetMembers,
            b"epoch-1-secret-bob-revoked",
            vec![bob_rid], // Even if targeted, revoked root is filtered out!
            CustodyAckTracking::Tracked,
        ))
        .await
        .unwrap();
    let after_cap = alice.get_capsule(exp_scope, e_after).await.unwrap();
    // Even direct external injection onto Bob MUST fail closed because Bob lacks the rotated epoch key!
    assert!(bob.ingest_external_capsule(after_cap).await.is_err());
    assert!(bob.get_record(exp_scope, e_after).await.is_none());
}

// ============================================================================
// SECTION 5: Custodian Crash-Restart Persistence & Scope-Bounded IBLT Isolation
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn osc_persisted_custodian_survives_full_network_reboot_and_delivers_after_restart() {
    let dir_a = TempVaultDir::new("rebt-a");
    let dir_b = TempVaultDir::new("rebt-b");
    let dir_c = TempVaultDir::new("rebt-c");

    let (ma, alice) = spawn_mesh_node(&dir_a, "@rebt-alice.myc").await;
    let (mb, bob) = spawn_mesh_node(&dir_b, "@rebt-bob.myc").await;
    let (mc, carol) = spawn_mesh_node(&dir_c, "@rebt-carol.myc").await;

    let alice_rid = alice.local_root_id().await;
    let carol_rid = carol.local_root_id().await;

    pair_backends(&alice, &bob).await;
    pair_backends(&bob, &carol).await;
    wait_until_pulsing!(10_000, &[&alice, &bob, &carol], || async {
        alice.has_known_root_kem_or_manifest(carol_rid).await
    })
    .await;

    // Carol goes offline before message authoring.
    mc.flush_pending_persistence().await;
    drop(carol);
    drop(mc);

    let pair_scope = ScopeId::pair(alice_rid, carol_rid);
    let eid = make_eid("custodian-reboot-survive", 1);
    alice
        .put_record(make_req(
            pair_scope,
            eid,
            RecordEditKind::Genesis,
            ScopePolicy::Pair(*alice_rid.as_bytes(), *carol_rid.as_bytes()),
            b"persisted-across-custodian-reboot",
            vec![carol_rid],
            CustodyAckTracking::Tracked,
        ))
        .await
        .unwrap();

    wait_until_pulsing!(8_000, &[&alice, &bob], || async {
        bob.custodian_capsules_snapshot().await.len() == 1
    })
    .await;

    let orig_cloaked = bob.custodian_capsules_snapshot().await[0].clone();
    let orig_drop_tag = orig_cloaked.header.scope_id;

    // Flush and shut down BOTH Alice AND custodian Bob! (Complete network blackout.)
    ma.flush_pending_persistence().await;
    mb.flush_pending_persistence().await;
    drop(alice);
    drop(ma);
    drop(bob);
    drop(mb);

    // Reboot ONLY custodian Bob from encrypted vault on disk.
    let (_mb2, bob2) = spawn_mesh_node(&dir_b, "@rebt-bob.myc").await;
    let persisted_caps = bob2.custodian_capsules_snapshot().await;
    assert_eq!(persisted_caps.len(), 1);
    assert_eq!(persisted_caps[0].state_digest(), orig_cloaked.state_digest());
    assert!(!persisted_caps[0].header.is_tombstone());
    assert!(bob2.list_records().await.is_empty());
    assert!(
        bob2.identity_snapshot()
            .await
            .l2_custody_beacon
            .might_contain_tag(&orig_drop_tag),
        "rebooted custodian must immediately restore L2 beacon Bloom tag from encrypted vault"
    );

    // Carol boots and connects to rebooted Bob (Alice still offline!).
    let (_mc2, carol2) = spawn_mesh_node(&dir_c, "@rebt-carol.myc").await;
    let (bob2_ticket, _) = bob2.mint_pair_ticket().await.unwrap();
    carol2
        .connect_pair_ticket(&bob2_ticket, PairModeKind::StandingContact)
        .await
        .unwrap();

    wait_until_pulsing!(10_000, &[&bob2, &carol2], || async {
        carol2.get_record(pair_scope, eid).await.is_some()
            && bob2
                .custodian_capsules_snapshot()
                .await
                .first()
                .is_some_and(|c| c.has_valid_custody_nullifier() && c.encrypted_payload.is_empty())
    })
    .await;
    assert_eq!(
        carol2.get_record(pair_scope, eid).await.unwrap().payload.as_bytes(),
        b"persisted-across-custodian-reboot"
    );

    // Alice reboots from encrypted vault, subscribes, connects to Bob2, and receives CustodyAcked!
    let (_ma2, alice2) = spawn_mesh_node(&dir_a, "@rebt-alice.myc").await;
    let mut alice2_events = alice2.subscribe_fabric_events();
    alice2
        .connect_pair_ticket(&bob2_ticket, PairModeKind::StandingContact)
        .await
        .unwrap();
    wait_until_pulsing!(10_000, &[&alice2, &bob2], || async {
        alice2.is_custody_acked(eid).await
    })
    .await;

    wait_for_custody_acked_events(&mut alice2_events, &[eid]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn iblt_scope_policy_isolation_prevents_unauthorized_soft_bridge_or_close_leakage() {
    let dir_a = TempVaultDir::new("scope-iso-a");
    let dir_b = TempVaultDir::new("scope-iso-b");
    let dir_c = TempVaultDir::new("scope-iso-c");

    let (_ma, alice) = spawn_mesh_node(&dir_a, "@iso-alice.myc").await;
    let (_mb, bob_bridge) = spawn_mesh_node(&dir_b, "@iso-bridge.myc").await;
    let (_mc, carol_close) = spawn_mesh_node(&dir_c, "@iso-carol.myc").await;

    let sink = Arc::new(FabricTraceSink::new_enabled(RecordCount::new(8192)));
    alice.attach_trace_sink(Some(Arc::clone(&sink)));
    bob_bridge.attach_trace_sink(Some(Arc::clone(&sink)));
    carol_close.attach_trace_sink(Some(Arc::clone(&sink)));

    let alice_rid = alice.local_root_id().await;
    let carol_rid = carol_close.local_root_id().await;

    // Pair Alice <-> Bob as SoftBridge, and Alice <-> Carol as StandingContact + CloseContact.
    let (bob_ticket, _) = bob_bridge.mint_pair_ticket().await.unwrap();
    alice
        .connect_pair_ticket(&bob_ticket, PairModeKind::SoftBridge)
        .await
        .unwrap();
    wait_until!(8_000, || async {
        bob_bridge
            .presence_snapshot()
            .await
            .get(&alice_rid)
            .is_some_and(|p| p.online.is_online())
    })
    .await;
    pair_backends(&alice, &carol_close).await;

    let bob_rid = bob_bridge.local_root_id().await;
    let mut close_roots = BTreeSet::new();
    close_roots.insert(carol_rid);
    let mut soft_roots = BTreeSet::new();
    soft_roots.insert(bob_rid);
    alice
        .update_contact_policy(ContactPolicyStateStub::close_and_soft(close_roots, soft_roots))
        .await;

    let scope_self = ScopeId::self_root(alice_rid);
    let scope_close = ScopeId::feed(alice_rid, FeedRing::new(10));
    let scope_1hop = ScopeId::feed(alice_rid, FeedRing::new(1));
    let scope_bridge = ScopeId::feed(alice_rid, FeedRing::new(3));

    let e_self = make_eid("iso-self", 1);
    let e_close = make_eid("iso-close", 2);
    let e_1hop = make_eid("iso-1hop", 3);
    let e_bridge = make_eid("iso-bridge", 4);

    alice
        .put_record(make_req(
            scope_self,
            e_self,
            RecordEditKind::Genesis,
            ScopePolicy::SelfOnly,
            b"only-alice",
            Vec::new(),
            CustodyAckTracking::Untracked,
        ))
        .await
        .unwrap();
    alice
        .put_record(make_req(
            scope_close,
            e_close,
            RecordEditKind::Genesis,
            ScopePolicy::CloseContacts,
            b"only-carol-close",
            Vec::new(),
            CustodyAckTracking::Untracked,
        ))
        .await
        .unwrap();
    alice
        .put_record(make_req(
            scope_1hop,
            e_1hop,
            RecordEditKind::Genesis,
            ScopePolicy::AuthorContacts1Hop,
            b"standing-contacts-only",
            Vec::new(),
            CustodyAckTracking::Untracked,
        ))
        .await
        .unwrap();
    alice
        .put_record(make_req(
            scope_bridge,
            e_bridge,
            RecordEditKind::Genesis,
            ScopePolicy::ContactsOrSoftBridge,
            b"bridge-and-standing-allowed",
            Vec::new(),
            CustodyAckTracking::Untracked,
        ))
        .await
        .unwrap();

    let nodes = [&alice, &bob_bridge, &carol_close];
    wait_until_pulsing!(10_000, &nodes, || async {
        carol_close.get_record(scope_close, e_close).await.is_some()
            && carol_close.get_record(scope_1hop, e_1hop).await.is_some()
            && carol_close.get_record(scope_bridge, e_bridge).await.is_some()
            && bob_bridge.get_record(scope_bridge, e_bridge).await.is_some()
    })
    .await;

    for _ in 0..3 {
        let _ = alice.trigger_reconciliation_pulse().await;
        let _ = bob_bridge.trigger_reconciliation_pulse().await;
        let _ = carol_close.trigger_reconciliation_pulse().await;
        tokio::time::sleep(Duration::from_millis(40)).await;
    }

    // Strict zero-leakage checks:
    // - SelfOnly never leaks to Carol or Bob
    // - CloseContacts and AuthorContacts1Hop never leak to SoftBridge Bob
    assert!(carol_close.get_record(scope_self, e_self).await.is_none());
    assert!(bob_bridge.get_record(scope_self, e_self).await.is_none());
    assert!(bob_bridge.get_record(scope_close, e_close).await.is_none());
    assert!(bob_bridge.get_record(scope_1hop, e_1hop).await.is_none());
    assert_eq!(bob_bridge.list_records().await.len(), 1);
    assert_eq!(carol_close.list_records().await.len(), 3);

    // Check IBLT store counts reflect exact scoped authorization:
    let (_, alice_for_bob_cnt, _, _) = alice
        .evaluate_algebraic_diff_for_peer(bob_bridge.local_peer_id())
        .await
        .unwrap();
    let (_, alice_for_carol_cnt, _, _) = alice
        .evaluate_algebraic_diff_for_peer(carol_close.local_peer_id())
        .await
        .unwrap();
    assert!(
        alice_for_carol_cnt.get() > alice_for_bob_cnt.get(),
        "Alice's scoped rateless store for Carol ({}) must hold more authorized capsules than for SoftBridge Bob ({})",
        alice_for_carol_cnt.get(),
        alice_for_bob_cnt.get()
    );

    // Verify scoped rateless store for SoftBridge Bob is completely converged with 0 diff:
    wait_until_pulsing!(8_000, &nodes, || async {
        let ca = alice.peer_rateless_prefix_cells(bob_bridge.local_peer_id()).await;
        let cb = bob_bridge.peer_rateless_prefix_cells(alice.local_peer_id()).await;
        let peel = peel_rateless_difference(&ca, &cb);
        peel.origin_equal && peel.complete && peel.local_only.is_empty() && peel.remote_only.is_empty()
    })
    .await;
    // Verify SoftBridge Bob <-> Alice achieves zero-delta quiescent silence (0 RecordAdmitted, 0 demand frames),
    // while Carol <-> Alice retains the 1-way CloseContacts outbound exclusion cleanly without retransmission.
    sink.clear();
    for _ in 0..4 {
        let _ = bob_bridge.trigger_reconciliation_pulse().await;
        let _ = alice.trigger_reconciliation_pulse().await;
        let _ = carol_close.trigger_reconciliation_pulse().await;
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let post = sink.snapshot();
    assert_eq!(
        post.iter()
            .filter(|e| matches!(e.kind, FabricTraceKind::RecordAdmitted { .. }))
            .count(),
        0,
        "settled scope-policy isolation must emit 0 capsule retransmissions"
    );
    assert_eq!(bob_bridge.list_records().await.len(), 1);
    assert_eq!(carol_close.list_records().await.len(), 3);
    assert!(replay_and_audit_trace(&post).is_ok());
}

struct ContactPolicyStateStub;

impl ContactPolicyStateStub {
    fn close_and_soft(
        close_contact_roots: BTreeSet<RootId>,
        soft_bridge_roots: BTreeSet<RootId>,
    ) -> mycelium_ui::ContactPolicyState {
        mycelium_ui::ContactPolicyState {
            close_contact_roots,
            soft_bridge_roots,
            ..Default::default()
        }
    }
}

// ============================================================================
// Silent Indictment Purge Over Blind Custody, Opted-Out
// `ProximityBlindCustody`, Rateless IBLT Sync, Vault Custody Persistence,
// Tier-3 Custody Excision & 5-Rung Unfriend vs Block Mesh Dynamics
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn osc_custody_silent_indictment_purge_evicts_blind_and_proximity_blind_drops_and_persists_vault()
{
    use mycelium_ui::fabric::{
        BaoRootDigest, DeterministicEpochSeed, IndictmentSilentPurge, LocalBoardOptIn,
    };

    let dir_alice = TempVaultDir::new("osc-purge-alice");
    let dir_carrier = TempVaultDir::new("osc-purge-carrier");
    let dir_carol = TempVaultDir::new("osc-purge-carol");
    let dir_civic = TempVaultDir::new("osc-purge-civic");
    let dir_local_author = TempVaultDir::new("osc-purge-locauth");

    let (alice_m, alice) = spawn_mesh_node(&dir_alice, "osc_alice.myc").await;
    let (carrier_m, carrier) = spawn_mesh_node(&dir_carrier, "osc_carrier.myc").await;
    let (carol_m, carol) = spawn_mesh_node(&dir_carol, "osc_carol.myc").await;
    let (civic_m, civic) = spawn_mesh_node(&dir_civic, "osc_civic.myc").await;
    let (locauth_m, locauth) = spawn_mesh_node(&dir_local_author, "osc_locauth.myc").await;

    let alice_rid = alice.local_root_id().await;
    let carol_rid = carol.local_root_id().await;

    // 1. Pair Alice <-> Carrier <-> Carol so Alice learns Carol's static KEM/manifest via Carrier,
    //    then shut Carol down cleanly so Carol is physically offline while Alice sprays cloaked custody drops!
    pair_backends(&alice, &carrier).await;
    pair_backends(&carrier, &carol).await;
    let triad = [&alice, &carrier, &carol];
    wait_until_pulsing!(8_000, &triad, || async {
        alice.has_known_root_kem_or_manifest(carol_rid).await
    })
    .await;

    let ac_pair_scope = ScopeId::pair(alice_rid, carol_rid);
    let ac_seed = DeterministicEpochSeed::from_raw_bytes(ac_pair_scope.into_bytes());
    alice
        .ensure_deterministic_scope(ac_pair_scope, ac_seed, vec![alice_rid, carol_rid])
        .await;
    carol
        .ensure_deterministic_scope(ac_pair_scope, ac_seed, vec![alice_rid, carol_rid])
        .await;

    carol_m.flush_pending_persistence().await;
    drop(carol);
    drop(carol_m);
    tokio::time::sleep(Duration::from_millis(60)).await;

    let eid_bad_custody = make_eid("bad-cloaked-custody", 1);
    let eid_good_custody = make_eid("good-cloaked-custody", 2);
    let ac_policy = ScopePolicy::Pair(alice_rid.into_bytes(), carol_rid.into_bytes());

    alice
        .put_record(make_req(
            ac_pair_scope,
            eid_bad_custody,
            RecordEditKind::Genesis,
            ac_policy.clone(),
            b"indicted-cloaked-payload-for-offline-carol",
            vec![carol_rid],
            CustodyAckTracking::Tracked,
        ))
        .await
        .expect("seal bad custody drop");

    wait_until_pulsing!(8_000, &[&alice, &carrier], || async {
        !carrier.custodian_capsules_snapshot().await.is_empty()
    })
    .await;
    let bad_outer_cap = carrier
        .custodian_capsules_snapshot()
        .await
        .into_iter()
        .next()
        .expect("carrier holds first outer cloaked custody capsule");
    let bad_outer_eid = EntityId::from_raw_bytes(bad_outer_cap.header.entity_id);
    let bad_outer_bao = BaoRootDigest::from_raw_bytes(bad_outer_cap.bao_payload_root);
    assert!(!bad_outer_bao.is_zero());
    // Carrier is cryptographically blind: it cannot materialize Alice->Carol record plaintext!
    assert!(
        carrier
            .get_record(ac_pair_scope, eid_bad_custody)
            .await
            .is_none()
    );

    alice
        .put_record(make_req(
            ac_pair_scope,
            eid_good_custody,
            RecordEditKind::Genesis,
            ac_policy,
            b"innocent-cloaked-payload-for-offline-carol",
            vec![carol_rid],
            CustodyAckTracking::Tracked,
        ))
        .await
        .expect("seal good custody drop");

    wait_until_pulsing!(8_000, &[&alice, &carrier], || async {
        carrier.custodian_capsules_snapshot().await.len() >= 2
    })
    .await;

    // 3. Fresh nodes default to OPTED_IN; explicitly opt `civic` OUT to test `CivicRelay`
    //    carrying unmaterialized `ProximityBlindCustody` capsules!
    assert_eq!(civic.local_board_opted_in().await, LocalBoardOptIn::OPTED_IN);
    assert_eq!(locauth.local_board_opted_in().await, LocalBoardOptIn::OPTED_IN);
    civic
        .set_local_board_opted_in(LocalBoardOptIn::OPTED_OUT)
        .await;
    assert_eq!(civic.local_board_opted_in().await, LocalBoardOptIn::OPTED_OUT);
    pair_backends(&locauth, &civic).await;

    let local_board_scope = ScopeId::local_board();
    let eid_prox_bad_by_entity = make_eid("prox-blind-indicted-by-entity", 10);
    let eid_prox_bad_by_bao = make_eid("prox-blind-indicted-by-bao", 11);
    let eid_prox_innocent = make_eid("prox-blind-innocent", 12);

    for (eid, body) in [
        (eid_prox_bad_by_entity, &b"prox-indicted-by-eid"[..]),
        (eid_prox_bad_by_bao, &b"prox-indicted-by-bao-root"[..]),
        (eid_prox_innocent, &b"prox-innocent-civic-post"[..]),
    ] {
        locauth
            .put_record(make_req(
                local_board_scope,
                eid,
                RecordEditKind::Genesis,
                ScopePolicy::ProximityIsland,
                body,
                Vec::new(),
                CustodyAckTracking::Untracked,
            ))
            .await
            .expect("locauth put ProximityIsland record");
    }

    wait_until_pulsing!(8_000, &[&locauth, &civic], || async {
        let snap = civic.custodian_capsules_snapshot().await;
        snap.iter()
            .any(|c| EntityId::from_raw_bytes(c.header.entity_id) == eid_prox_bad_by_entity)
            && snap
                .iter()
                .any(|c| EntityId::from_raw_bytes(c.header.entity_id) == eid_prox_bad_by_bao)
            && snap
                .iter()
                .any(|c| EntityId::from_raw_bytes(c.header.entity_id) == eid_prox_innocent)
    })
    .await;

    // Confirm opted-out `civic` NEVER materialized any of the 3 `ProximityIsland` records,
    // holding them strictly as `ScopePolicy::ProximityBlindCustody` in `OscCustodyStore`!
    assert!(
        civic
            .get_record(local_board_scope, eid_prox_bad_by_entity)
            .await
            .is_none()
    );
    assert!(
        civic
            .get_record(local_board_scope, eid_prox_bad_by_bao)
            .await
            .is_none()
    );
    assert!(
        civic
            .get_record(local_board_scope, eid_prox_innocent)
            .await
            .is_none()
    );

    let civic_snap_before = civic.custodian_capsules_snapshot().await;
    let prox_bao_cap = civic_snap_before
        .iter()
        .find(|c| EntityId::from_raw_bytes(c.header.entity_id) == eid_prox_bad_by_bao)
        .cloned()
        .expect("civic holds prox_bad_by_bao custody capsule");
    let prox_ent_cap = civic_snap_before
        .iter()
        .find(|c| EntityId::from_raw_bytes(c.header.entity_id) == eid_prox_bad_by_entity)
        .cloned()
        .expect("civic holds prox_bad_by_entity custody capsule");
    assert_eq!(prox_bao_cap.policy, ScopePolicy::ProximityBlindCustody);
    assert_eq!(prox_ent_cap.policy, ScopePolicy::ProximityBlindCustody);
    let prox_indicted_bao = BaoRootDigest::from_raw_bytes(prox_bao_cap.bao_payload_root);

    // Shut down `locauth` and `alice` before purging on `civic` & `carrier`, then respawn them
    // after purge to verify rateless IBLT re-sync anti-resurrection!
    alice_m.flush_pending_persistence().await;
    locauth_m.flush_pending_persistence().await;
    drop(alice);
    drop(alice_m);
    drop(locauth);
    drop(locauth_m);
    tokio::time::sleep(Duration::from_millis(60)).await;

    // 4. Execute `silent_indictment_purge` on BOTH `carrier` (purging `bad_outer_bao`) and
    //    `civic` (purging `eid_prox_bad_by_entity` + `prox_indicted_bao`) while listening for
    //    any spurious `FabricEvent`s!
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut carrier_rx = carrier.subscribe_fabric_events();
    let mut civic_rx = civic.subscribe_fabric_events();

    let carrier_evicted = carrier
        .silent_indictment_purge(IndictmentSilentPurge::new(
            Vec::new(),
            vec![bad_outer_bao],
        ))
        .await
        .expect("carrier silent_indictment_purge");
    assert_eq!(
        carrier_evicted,
        RecordCount::new(1),
        "carrier must evict exactly the 1 indicted outer BlindCustody capsule"
    );

    let civic_evicted = civic
        .silent_indictment_purge(IndictmentSilentPurge::new(
            vec![eid_prox_bad_by_entity],
            vec![prox_indicted_bao],
        ))
        .await
        .expect("civic silent_indictment_purge");
    assert_eq!(
        civic_evicted,
        RecordCount::new(2),
        "civic must evict BOTH unmaterialized ProximityBlindCustody capsules (by entity and by bao_root)"
    );

    tokio::time::sleep(Duration::from_millis(60)).await;
    for (label, rx) in [("carrier", &mut carrier_rx), ("civic", &mut civic_rx)] {
        loop {
            match rx.try_recv() {
                Ok(
                    mycelium_ui::fabric::FabricEvent::PresenceChanged
                    | mycelium_ui::fabric::FabricEvent::ContactsChanged,
                ) => {}
                Ok(ev) => panic!(
                    "{label} silent_indictment_purge must emit 0 record/custody/update FabricEvents (got {ev:?})"
                ),
                Err(tokio::sync::broadcast::error::TryRecvError::Lagged(n)) => {
                    panic!("{label} silent_indictment_purge lagged {n} FabricEvents");
                }
                Err(
                    tokio::sync::broadcast::error::TryRecvError::Empty
                    | tokio::sync::broadcast::error::TryRecvError::Closed,
                ) => break,
            }
        }
    }

    // Confirm evicted vs preserved custody drops on `carrier` and `civic`:
    let carrier_snap_after = carrier.custodian_capsules_snapshot().await;
    assert!(
        !carrier_snap_after
            .iter()
            .any(|c| EntityId::from_raw_bytes(c.header.entity_id) == bad_outer_eid),
        "indicted BlindCustody drop must be absent from carrier"
    );
    assert!(
        !carrier_snap_after.is_empty(),
        "innocent BlindCustody drop for Carol must remain on carrier"
    );

    let civic_snap_after = civic.custodian_capsules_snapshot().await;
    assert!(
        !civic_snap_after
            .iter()
            .any(|c| EntityId::from_raw_bytes(c.header.entity_id) == eid_prox_bad_by_entity)
    );
    assert!(
        !civic_snap_after
            .iter()
            .any(|c| EntityId::from_raw_bytes(c.header.entity_id) == eid_prox_bad_by_bao)
    );
    assert!(
        civic_snap_after
            .iter()
            .any(|c| EntityId::from_raw_bytes(c.header.entity_id) == eid_prox_innocent),
        "innocent ProximityBlindCustody drop must remain on civic relay"
    );

    // 5. Respawn `Alice` and `Locauth`, re-pair with `Carrier` and `Civic`, and run multiple
    //    rateless IBLT reconciliation pulses: purged custody capsules MUST NEVER be re-admitted!
    let (_alice_m2, alice) = spawn_mesh_node(&dir_alice, "osc_alice.myc").await;
    let (_locauth_m2, locauth) = spawn_mesh_node(&dir_local_author, "osc_locauth.myc").await;
    pair_backends(&alice, &carrier).await;
    pair_backends(&locauth, &civic).await;
    for _ in 0..5 {
        let _ = alice.trigger_reconciliation_pulse().await;
        let _ = carrier.trigger_reconciliation_pulse().await;
        let _ = locauth.trigger_reconciliation_pulse().await;
        let _ = civic.trigger_reconciliation_pulse().await;
        tokio::time::sleep(Duration::from_millis(35)).await;
    }
    assert!(
        !carrier
            .custodian_capsules_snapshot()
            .await
            .iter()
            .any(|c| EntityId::from_raw_bytes(c.header.entity_id) == bad_outer_eid),
        "purged BlindCustody capsule must never re-enter carrier via rateless IBLT sync"
    );
    let civic_snap_post_resync = civic.custodian_capsules_snapshot().await;
    assert!(
        !civic_snap_post_resync
            .iter()
            .any(|c| EntityId::from_raw_bytes(c.header.entity_id) == eid_prox_bad_by_entity)
    );
    assert!(
        !civic_snap_post_resync
            .iter()
            .any(|c| EntityId::from_raw_bytes(c.header.entity_id) == eid_prox_bad_by_bao)
    );

    // 6. Flush `MYC6` checkpoint on `carrier` and `civic`, restart both from disk, and verify
    //    `PersistedOscCustodyState` (`purged_bao_roots` & `purged_custody_entities`) survives
    //    `MYC6` reload AND still delivers the innocent custody drop when `Carol` comes online!
    carrier_m.flush_pending_persistence().await;
    civic_m.flush_pending_persistence().await;
    drop(carrier);
    drop(carrier_m);
    drop(civic);
    drop(civic_m);
    tokio::time::sleep(Duration::from_millis(80)).await;

    let (_carrier_m2, carrier2) = spawn_mesh_node(&dir_carrier, "osc_carrier.myc").await;
    let (_civic_m2, civic2) = spawn_mesh_node(&dir_civic, "osc_civic.myc").await;

    assert!(
        !carrier2
            .custodian_capsules_snapshot()
            .await
            .iter()
            .any(|c| EntityId::from_raw_bytes(c.header.entity_id) == bad_outer_eid)
    );
    assert!(
        civic2
            .custodian_capsules_snapshot()
            .await
            .iter()
            .any(|c| EntityId::from_raw_bytes(c.header.entity_id) == eid_prox_innocent)
    );

    // Re-pair `Locauth <-> Civic2` after MYC6 cold boot -> purged proximity drops STILL rejected!
    pair_backends(&locauth, &civic2).await;
    for _ in 0..4 {
        let _ = locauth.trigger_reconciliation_pulse().await;
        let _ = civic2.trigger_reconciliation_pulse().await;
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    let civic2_snap = civic2.custodian_capsules_snapshot().await;
    assert!(
        !civic2_snap
            .iter()
            .any(|c| EntityId::from_raw_bytes(c.header.entity_id) == eid_prox_bad_by_entity)
    );
    assert!(
        !civic2_snap
            .iter()
            .any(|c| EntityId::from_raw_bytes(c.header.entity_id) == eid_prox_bad_by_bao)
    );

    // Finally bring offline `Carol` back online connected ONLY to `Carrier2`:
    // `Carol` MUST receive `eid_good_custody` and MUST NOT receive `eid_bad_custody`!
    let (_carol_m2, carol) = spawn_mesh_node(&dir_carol, "osc_carol.myc").await;
    pair_backends(&carrier2, &carol).await;
    wait_until_pulsing!(8_000, &[&carrier2, &carol], || async {
        carol
            .get_record(ac_pair_scope, eid_good_custody)
            .await
            .is_some()
    })
    .await;
    assert_eq!(
        carol
            .get_record(ac_pair_scope, eid_good_custody)
            .await
            .unwrap()
            .payload
            .as_bytes(),
        b"innocent-cloaked-payload-for-offline-carol"
    );
    assert!(
        carol
            .get_record(ac_pair_scope, eid_bad_custody)
            .await
            .is_none(),
        "offline Carol must never receive the custody drop purged from Carrier"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tier3_slash_purges_accused_osc_custody_drops_severs_sessions_and_attenuates_voucher() {
    use mycelium_trust::Standing;
    use mycelium_ui::fabric::{
        DeterministicEpochSeed, EigenTrustQ32, NetworkTrustPort, PrincipalId, VoucherChain, WorkKib,
    };

    let dir_alice = TempVaultDir::new("t3-osc-alice");
    let dir_voucher = TempVaultDir::new("t3-osc-voucher");
    let dir_bystander = TempVaultDir::new("t3-osc-bystander");
    let dir_accused = TempVaultDir::new("t3-osc-accused");

    let (alice_m, alice) = spawn_mesh_node(&dir_alice, "t3_alice.myc").await;
    let (voucher_m, voucher) = spawn_mesh_node(&dir_voucher, "t3_voucher.myc").await;
    let (_bystander_m, bystander) = spawn_mesh_node(&dir_bystander, "t3_bystander.myc").await;
    let (accused_m, accused) = spawn_mesh_node(&dir_accused, "t3_accused.myc").await;

    let alice_rid = alice.local_root_id().await;
    let voucher_rid = voucher.local_root_id().await;
    let bystander_rid = bystander.local_root_id().await;
    let accused_rid = accused.local_root_id().await;
    let accused_pid = accused.local_peer_id();

    // Pair Alice <-> Voucher, Alice <-> Bystander, and Alice <-> Accused.
    pair_backends(&alice, &voucher).await;
    pair_backends(&alice, &bystander).await;
    pair_backends(&alice, &accused).await;
    for _ in 0..3 {
        let _ = alice.trigger_reconciliation_pulse().await;
        let _ = voucher.trigger_reconciliation_pulse().await;
        let _ = accused.trigger_reconciliation_pulse().await;
        tokio::time::sleep(Duration::from_millis(30)).await;
    }

    let av_scope = ScopeId::pair(alice_rid, voucher_rid);
    let aa_scope = ScopeId::pair(alice_rid, accused_rid);
    alice
        .ensure_deterministic_scope(
            av_scope,
            DeterministicEpochSeed::from_raw_bytes(av_scope.into_bytes()),
            vec![alice_rid, voucher_rid],
        )
        .await;
    voucher
        .ensure_deterministic_scope(
            av_scope,
            DeterministicEpochSeed::from_raw_bytes(av_scope.into_bytes()),
            vec![alice_rid, voucher_rid],
        )
        .await;
    alice
        .ensure_deterministic_scope(
            aa_scope,
            DeterministicEpochSeed::from_raw_bytes(aa_scope.into_bytes()),
            vec![alice_rid, accused_rid],
        )
        .await;

    // Take Voucher and Accused physically offline so neither can nullify the queued custody drops,
    // while Alice retains their verified sessions until Tier-3 slash severs Accused!
    voucher_m.flush_pending_persistence().await;
    accused_m.flush_pending_persistence().await;
    drop(voucher);
    drop(voucher_m);
    drop(accused);
    drop(accused_m);
    tokio::time::sleep(Duration::from_millis(60)).await;

    let eid_for_voucher = make_eid("custody-for-voucher", 21);
    let eid_for_accused = make_eid("custody-for-accused", 22);
    alice
        .put_record(make_req(
            av_scope,
            eid_for_voucher,
            RecordEditKind::Genesis,
            ScopePolicy::Pair(alice_rid.into_bytes(), voucher_rid.into_bytes()),
            b"voucher-offline-drop",
            vec![voucher_rid],
            CustodyAckTracking::Tracked,
        ))
        .await
        .expect("queue custody drop for voucher");
    alice
        .put_record(make_req(
            aa_scope,
            eid_for_accused,
            RecordEditKind::Genesis,
            ScopePolicy::Pair(alice_rid.into_bytes(), accused_rid.into_bytes()),
            b"accused-offline-drop",
            vec![accused_rid],
            CustodyAckTracking::Tracked,
        ))
        .await
        .expect("queue custody drop for accused");

    let custody_before = alice.custodian_capsules_snapshot().await;
    assert_eq!(
        custody_before.len(),
        2,
        "Alice must hold un-nullified local-origin custody drops for both Voucher and Accused before slash"
    );
    assert!(
        alice.presence_snapshot().await.contains_key(&accused_rid),
        "Accused verified session is still present on Alice prior to Tier-3 slash"
    );

    // Respawn & reconnect ONLY Voucher right before the Tier-3 indictment arrives
    // (Accused stays offline so Accused cannot emit a preimage nullifier before the slash!).
    let (_voucher_m2, voucher) = spawn_mesh_node(&dir_voucher, "t3_voucher.myc").await;
    pair_backends(&alice, &voucher).await;

    // Verify equal baseline scores for standing 1-hop `Voucher` and uninvolved standing 1-hop `Bystander`.
    let trust = alice.network_trust_opt().expect("mesh network trust");
    let local_p = trust.local_principal();
    let voucher_root_p = PrincipalId::from_root_id(voucher_rid);
    let bystander_p = PrincipalId::from_root_id(bystander_rid);
    let accused_root_p = PrincipalId::from_root_id(accused_rid);
    trust
        .record_verified_work(local_p, voucher_root_p, WorkKib::new(256))
        .unwrap();
    trust
        .record_verified_work(voucher_root_p, local_p, WorkKib::new(256))
        .unwrap();
    trust
        .record_verified_work(local_p, bystander_p, WorkKib::new(256))
        .unwrap();
    trust
        .record_verified_work(bystander_p, local_p, WorkKib::new(256))
        .unwrap();
    let voucher_score_pre = trust.score_q32(voucher_root_p).get();
    let bystander_score_pre = trust.score_q32(bystander_p).get();
    assert!(voucher_score_pre > 0 && bystander_score_pre > 0);
    assert!(
        voucher_score_pre.abs_diff(bystander_score_pre) <= 16,
        "pre-slash uniform seed scores must match within fixed-point rounding ({voucher_score_pre} vs {bystander_score_pre})"
    );

    // Apply Tier-3 indictment slash on `accused_rid` with `[voucher_rid]` as hop-0 introducer!
    let slashed = alice
        .apply_tier3_indictment_slash(accused_rid, VoucherChain::new(vec![voucher_rid]))
        .await
        .expect("tier3 slash on mesh");
    assert!(slashed.get() >= 1);

    // Verify:
    // 1. Accused's custody drop was evicted & zeroized from Alice's `OscCustodyStore`, while
    //    Voucher's custody drop (or nullified tombstone) remains untouched!
    let custody_after = alice.custodian_capsules_snapshot().await;
    assert!(
        custody_after.len() < custody_before.len(),
        "outbound custody drop targeting Tier-3 tombstoned Accused must be evicted ({} -> {})",
        custody_before.len(),
        custody_after.len()
    );

    // 2. Accused's session & rateless store on Alice are severed!
    assert!(
        !alice.presence_snapshot().await.contains_key(&accused_rid),
        "Accused must be immediately removed from Alice's presence"
    );
    assert!(
        alice
            .evaluate_algebraic_diff_for_peer(accused_pid)
            .await
            .is_none(),
        "Accused's rateless IBLT store must be removed on Tier-3 slash"
    );

    // 3. EigenTrust invariants: Accused is `Standing::Bad (0)`, device limb is `Standing::Bad (0)`,
    //    and `voucher_root_p` was attenuated below uninvolved `bystander_p` (NOT overwritten by uniform reseed!).
    let accused_dev_p = PrincipalId::from_device_id(accused_pid);
    assert!(trust.is_bad(accused_root_p));
    assert_eq!(trust.standing(accused_root_p), Some(Standing::Bad));
    assert_eq!(trust.score_q32(accused_root_p), EigenTrustQ32::ZERO);
    assert!(trust.is_bad(accused_dev_p));
    assert_eq!(trust.score_q32(accused_dev_p), EigenTrustQ32::ZERO);
    assert!(
        trust.score_q32(voucher_root_p).get() < trust.score_q32(bystander_p).get(),
        "attenuated hop-0 voucher score ({}) must stay strictly below uninvolved bystander ({})",
        trust.score_q32(voucher_root_p).get(),
        trust.score_q32(bystander_p).get()
    );

    // 4. Restart Alice from WAL (without explicit checkpoint flush!) and respawn Accused to verify
    //    Accused stays permanently revoked after WAL crash recovery!
    drop(alice);
    drop(alice_m);
    tokio::time::sleep(Duration::from_millis(80)).await;
    let (_alice_m2, alice2) = spawn_mesh_node(&dir_alice, "t3_alice.myc").await;
    let (_accused_m2, accused) = spawn_mesh_node(&dir_accused, "t3_accused.myc").await;
    let (accused_ticket, _) = accused.mint_pair_ticket().await.unwrap();
    assert!(
        alice2
            .connect_pair_ticket(&accused_ticket, PairModeKind::StandingContact)
            .await
            .is_err(),
        "Accused must remain permanently unpairable after Alice WAL crash recovery"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn three_peer_mesh_unfriend_vs_block_foaf_and_custody_boundary_laws() {
    use mycelium_ui::fabric::PurgeDisposition;

    let dir_alice = TempVaultDir::new("mesh-3p-alice");
    let dir_bob = TempVaultDir::new("mesh-3p-bob");
    let dir_carol = TempVaultDir::new("mesh-3p-carol");

    let (alice_m, alice) = spawn_mesh_node(&dir_alice, "mesh_3p_alice.myc").await;
    let (_bob_m, bob) = spawn_mesh_node(&dir_bob, "mesh_3p_bob.myc").await;
    let (_carol_m, carol) = spawn_mesh_node(&dir_carol, "mesh_3p_carol.myc").await;

    let alice_rid = alice.local_root_id().await;
    let bob_rid = bob.local_root_id().await;
    let carol_rid = carol.local_root_id().await;
    let bob_pid = bob.local_peer_id();

    // Initial triangle: Alice <-> Bob, Alice <-> Carol, Bob <-> Carol
    pair_backends(&alice, &bob).await;
    pair_backends(&alice, &carol).await;
    pair_backends(&bob, &carol).await;

    let triad = [&alice, &bob, &carol];
    let bob_friends_scope = ScopeId::feed(bob_rid, FeedRing::new(1));
    let bob_foaf_scope = ScopeId::feed(bob_rid, FeedRing::new(2));

    let e_pre_friend = make_eid("mesh-3p-bob-pre-friend", 31);
    bob.put_record(make_req(
        bob_friends_scope,
        e_pre_friend,
        RecordEditKind::Genesis,
        ScopePolicy::AuthorContacts1Hop,
        b"bob-1hop-before-unfriend",
        Vec::new(),
        CustodyAckTracking::Untracked,
    ))
    .await
    .unwrap();
    wait_until_pulsing!(8_000, &triad, || async {
        alice
            .get_record(bob_friends_scope, e_pre_friend)
            .await
            .is_some()
            && carol
                .get_record(bob_friends_scope, e_pre_friend)
                .await
                .is_some()
    })
    .await;

    // 1. Alice UNFRIENDS Bob (`PurgeDisposition::DissolveFriendship`) while BOTH stay friends with Carol!
    alice
        .disconnect_or_purge_peer(bob_pid, PurgeDisposition::DissolveFriendship)
        .await;
    bob.disconnect_or_purge_peer(alice.local_peer_id(), PurgeDisposition::DissolveFriendship)
        .await;

    wait_until!(4_000, || async {
        !alice.presence_snapshot().await.contains_key(&bob_rid)
            && alice.presence_snapshot().await.contains_key(&carol_rid)
    })
    .await;

    // Bob authors a NEW `AuthorContacts1Hop` post AND a NEW `Contacts2HopFoaf` post:
    // - `AuthorContacts1Hop` MUST NOT replicate to unfriended Alice (strict 1-hop confidentiality!),
    //   even through mutual friend Carol!
    // - `Contacts2HopFoaf` DOES replicate via mutual friend Carol -> Alice because Unfriend did NOT
    //   add `bob_rid` to `alice`'s `blocked_roots`!
    let e_post_unfriend_1hop = make_eid("mesh-3p-bob-post-unfriend-1hop", 32);
    let e_post_unfriend_foaf = make_eid("mesh-3p-bob-post-unfriend-foaf", 33);
    bob.put_record(make_req(
        bob_friends_scope,
        e_post_unfriend_1hop,
        RecordEditKind::Genesis,
        ScopePolicy::AuthorContacts1Hop,
        b"bob-1hop-secret-after-unfriend",
        Vec::new(),
        CustodyAckTracking::Untracked,
    ))
    .await
    .unwrap();
    bob.put_record(make_req(
        bob_foaf_scope,
        e_post_unfriend_foaf,
        RecordEditKind::Genesis,
        ScopePolicy::Contacts2HopFoaf,
        b"bob-2hop-foaf-via-carol-after-unfriend",
        Vec::new(),
        CustodyAckTracking::Untracked,
    ))
    .await
    .unwrap();

    wait_until_pulsing!(8_000, &[&bob, &carol, &alice], || async {
        carol
            .get_record(bob_friends_scope, e_post_unfriend_1hop)
            .await
            .is_some()
            && carol
                .get_record(bob_foaf_scope, e_post_unfriend_foaf)
                .await
                .is_some()
            && alice
                .get_record(bob_foaf_scope, e_post_unfriend_foaf)
                .await
                .is_some()
    })
    .await;
    assert!(
        alice
            .get_record(bob_friends_scope, e_post_unfriend_1hop)
            .await
            .is_none(),
        "unfriended Alice must NEVER receive Bob's future RING_FRIENDS (AuthorContacts1Hop) posts"
    );

    // 2. Now re-pair Alice <-> Bob, then Alice BLOCKS Bob (`PurgeDisposition::BlockRoot`)!
    pair_backends(&alice, &bob).await;
    alice
        .disconnect_or_purge_peer(bob_pid, PurgeDisposition::BlockRoot)
        .await;

    // Even when Bob posts to `Contacts2HopFoaf` and mutual friend Carol receives & pulses it,
    // Alice drops it completely because `bob_rid` is in `alice`'s `blocked_roots`!
    let e_post_block_foaf = make_eid("mesh-3p-bob-post-block-foaf", 34);
    bob.put_record(make_req(
        bob_foaf_scope,
        e_post_block_foaf,
        RecordEditKind::Genesis,
        ScopePolicy::Contacts2HopFoaf,
        b"bob-2hop-foaf-must-be-blocked-by-alice",
        Vec::new(),
        CustodyAckTracking::Untracked,
    ))
    .await
    .unwrap();

    wait_until_pulsing!(8_000, &[&bob, &carol], || async {
        carol
            .get_record(bob_foaf_scope, e_post_block_foaf)
            .await
            .is_some()
    })
    .await;
    for _ in 0..5 {
        let _ = carol.trigger_reconciliation_pulse().await;
        let _ = alice.trigger_reconciliation_pulse().await;
        tokio::time::sleep(Duration::from_millis(35)).await;
    }
    assert!(
        alice
            .get_record(bob_foaf_scope, e_post_block_foaf)
            .await
            .is_none(),
        "blocked Bob's 2-hop FOAF post via Carol must be rejected by Alice"
    );

    // Flush checkpoint on Alice, then `unblock_root` via WAL-only delta, crash/reopen Alice,
    // and confirm Alice now accepts Bob's 2-hop FOAF post from Carol!
    alice_m.flush_pending_persistence().await;
    alice.unblock_root(bob_rid).await;
    alice
        .unblock_root(RootId::from_raw_bytes(*bob_pid.as_bytes()))
        .await;
    drop(alice);
    drop(alice_m);
    tokio::time::sleep(Duration::from_millis(80)).await;

    let (_alice_m2, alice2) = spawn_mesh_node(&dir_alice, "mesh_3p_alice.myc").await;
    pair_backends(&alice2, &carol).await;
    let _ = alice_rid;
    wait_until_pulsing!(8_000, &[&carol, &alice2], || async {
        alice2
            .get_record(bob_foaf_scope, e_post_block_foaf)
            .await
            .is_some()
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn osc_symmetric_and_kem_submodes_indictment_purge_and_rateless_quiescence_trace_audit() {
    use mycelium_ui::fabric::{BaoRootDigest, DeterministicEpochSeed, IndictmentSilentPurge};

    let dir_alice = TempVaultDir::new("osc-submodes-alice");
    let dir_carrier = TempVaultDir::new("osc-submodes-carrier");
    let dir_dave = TempVaultDir::new("osc-submodes-dave");

    let (alice_m, alice) = spawn_mesh_node(&dir_alice, "osc_sub_alice.myc").await;
    let (_carrier_m, carrier) = spawn_mesh_node(&dir_carrier, "osc_sub_carrier.myc").await;
    let (dave_m, dave) = spawn_mesh_node(&dir_dave, "osc_sub_dave.myc").await;

    let sink = Arc::new(FabricTraceSink::new_enabled(RecordCount::new(4_096)));
    alice.attach_trace_sink(Some(Arc::clone(&sink)));
    carrier.attach_trace_sink(Some(Arc::clone(&sink)));
    dave.attach_trace_sink(Some(Arc::clone(&sink)));

    let alice_rid = alice.local_root_id().await;
    let dave_rid = dave.local_root_id().await;

    // 1. First pair ONLY Alice <-> Dave directly so they confirm symmetric Sub-mode 1 OSC pair secrets,
    //    then shut Dave down cleanly BEFORE Carrier ever meets Dave (so Carrier has zero pre-purge
    //    ARQ frames queued for Dave, testing pure blind Sub-mode 1 carrier custody)!
    pair_backends(&alice, &dave).await;
    for _ in 0..3 {
        let _ = alice.trigger_reconciliation_pulse().await;
        let _ = dave.trigger_reconciliation_pulse().await;
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let ad_scope = ScopeId::pair(alice_rid, dave_rid);
    let ad_seed = DeterministicEpochSeed::from_raw_bytes(ad_scope.into_bytes());
    alice
        .ensure_deterministic_scope(ad_scope, ad_seed, vec![alice_rid, dave_rid])
        .await;
    dave.ensure_deterministic_scope(ad_scope, ad_seed, vec![alice_rid, dave_rid])
        .await;
    let ad_policy = ScopePolicy::Pair(alice_rid.into_bytes(), dave_rid.into_bytes());

    dave_m.flush_pending_persistence().await;
    drop(dave);
    drop(dave_m);
    tokio::time::sleep(Duration::from_millis(60)).await;

    pair_backends(&alice, &carrier).await;

    // 2. Alice seals 3 symmetric Sub-mode 1 cloaked custody drops for offline Dave:
    //    - `eid_s1`: indicted on Alice (by inner `EntityId`, which must ALSO evict its linked
    //      outer `outbound_custody_trackers` drop on Alice!) AND on Carrier (by outer `BaoRootDigest`)
    //    - `eid_s2`: indicted on Alice & Carrier by outer `EntityId`
    //    - `eid_s3`: innocent drop that must reach bilateral rateless IBLT quiescence between
    //      Alice <-> Carrier and deliver + CustodyAck when Dave reconnects!
    let eid_s1 = make_eid("sym-osc-drop-1", 41);
    let eid_s2 = make_eid("sym-osc-drop-2", 42);
    let eid_s3 = make_eid("sym-osc-drop-3", 43);

    alice
        .put_record(make_req(
            ad_scope,
            eid_s1,
            RecordEditKind::Genesis,
            ad_policy.clone(),
            b"submode1-drop-1-indicted",
            vec![dave_rid],
            CustodyAckTracking::Tracked,
        ))
        .await
        .unwrap();
    wait_until_pulsing!(8_000, &[&alice, &carrier], || async {
        carrier.custodian_capsules_snapshot().await.len() == 1
    })
    .await;
    let outer_1 = carrier
        .custodian_capsules_snapshot()
        .await
        .into_iter()
        .next()
        .unwrap();
    let outer_1_eid = EntityId::from_raw_bytes(outer_1.header.entity_id);
    let outer_1_bao = BaoRootDigest::from_raw_bytes(outer_1.bao_payload_root);

    alice
        .put_record(make_req(
            ad_scope,
            eid_s2,
            RecordEditKind::Genesis,
            ad_policy.clone(),
            b"submode1-drop-2-indicted",
            vec![dave_rid],
            CustodyAckTracking::Tracked,
        ))
        .await
        .unwrap();
    wait_until_pulsing!(8_000, &[&alice, &carrier], || async {
        carrier.custodian_capsules_snapshot().await.len() == 2
    })
    .await;
    let outer_2 = carrier
        .custodian_capsules_snapshot()
        .await
        .into_iter()
        .find(|c| EntityId::from_raw_bytes(c.header.entity_id) != outer_1_eid)
        .unwrap();
    let outer_2_eid = EntityId::from_raw_bytes(outer_2.header.entity_id);

    alice
        .put_record(make_req(
            ad_scope,
            eid_s3,
            RecordEditKind::Genesis,
            ad_policy,
            b"submode1-drop-3-innocent",
            vec![dave_rid],
            CustodyAckTracking::Tracked,
        ))
        .await
        .unwrap();
    wait_until_pulsing!(8_000, &[&alice, &carrier], || async {
        carrier.custodian_capsules_snapshot().await.len() == 3
    })
    .await;

    // 3. Execute `silent_indictment_purge` on Alice (using INNER `eid_s1` + `eid_s2` + `outer_2_eid`)
    //    and on Carrier (using `outer_1_bao` + `outer_2_eid`).
    //    Verify Alice's `outbound_custody_trackers` link from inner `eid_s1` -> `outer_1_eid`
    //    automatically evicts `outer_1_eid` from Alice's `OscCustodyStore` too!
    let _ = alice
        .silent_indictment_purge(IndictmentSilentPurge::new(
            vec![eid_s1, eid_s2, outer_2_eid],
            Vec::new(),
        ))
        .await
        .unwrap();
    let _ = carrier
        .silent_indictment_purge(IndictmentSilentPurge::new(
            vec![outer_2_eid],
            vec![outer_1_bao],
        ))
        .await
        .unwrap();

    let alice_custody_rem = alice.custodian_capsules_snapshot().await;
    assert!(
        !alice_custody_rem
            .iter()
            .any(|c| EntityId::from_raw_bytes(c.header.entity_id) == outer_1_eid),
        "purging inner tracked entity eid_s1 on Alice must automatically purge its linked outer custody capsule"
    );
    assert!(
        !alice_custody_rem
            .iter()
            .any(|c| EntityId::from_raw_bytes(c.header.entity_id) == outer_2_eid)
    );
    assert_eq!(carrier.custodian_capsules_snapshot().await.len(), 1);

    // 4. Drive `Alice <-> Carrier` to bilateral rateless IBLT convergence and verify quiescent
    //    zero-retransmission equilibrium + clean trace audit!
    wait_for_pair_convergence_and_quiesce(&[&alice, &carrier], &sink).await;
    let trace_events = sink.snapshot();
    assert!(
        replay_and_audit_trace(&trace_events).is_ok(),
        "post-purge rateless quiescence trace audit must pass cleanly"
    );

    // 5. Take `Alice` offline (true asynchronous sneakernet handoff), boot `Dave` back online
    //    connected ONLY to `Carrier`, confirm `eid_s3` delivers via Sub-mode 1 symmetric custody
    //    while `eid_s1` & `eid_s2` NEVER materialize on `Dave`, then boot `Alice` back online
    //    and confirm the custody nullifier propagates back (`is_custody_acked(eid_s3) == true`)!
    alice_m.flush_pending_persistence().await;
    drop(alice);
    drop(alice_m);
    tokio::time::sleep(Duration::from_millis(60)).await;

    let (_dave_m2, dave) = spawn_mesh_node(&dir_dave, "osc_sub_dave.myc").await;
    dave.attach_trace_sink(Some(Arc::clone(&sink)));
    pair_backends(&carrier, &dave).await;
    wait_until_pulsing!(8_000, &[&carrier, &dave], || async {
        dave.get_record(ad_scope, eid_s3).await.is_some()
    })
    .await;
    assert!(dave.get_record(ad_scope, eid_s1).await.is_none());
    assert!(dave.get_record(ad_scope, eid_s2).await.is_none());

    let (_alice_m2, alice2) = spawn_mesh_node(&dir_alice, "osc_sub_alice.myc").await;
    pair_backends(&alice2, &carrier).await;
    wait_until_pulsing!(8_000, &[&alice2, &carrier, &dave], || async {
        alice2.is_custody_acked(eid_s3).await
    })
    .await;
    assert!(!alice2.is_custody_acked(eid_s1).await);
    assert!(!alice2.is_custody_acked(eid_s2).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sm16_bao_transfer_single_lock_purge_blocks_late_chunks_and_sm35_cas_budget_drop_is_truthful() {
    use mycelium_ui::fabric::transfer::{BaoOfferDescriptor, BaoTransferEngine, TransferId};
    use mycelium_ui::mycblob::{MycblobStreamer, compute_cas_cid};

    let payload = vec![0x5Au8; 48 * 1024];
    let cid = compute_cas_cid("image/webp", &payload);
    let k_media = [0x33u8; 32];
    let engine = BaoTransferEngine::new();
    let tid = TransferId::generate().expect("mint transfer id");
    let (item, chunks) = engine
        .slice_blob_to_chunks_with_meta(tid, cid, &payload, k_media, "image/webp", "photo.webp")
        .expect("slice blob");
    assert!(chunks.len() >= 2);
    engine
        .begin_inbound_transfer(BaoOfferDescriptor {
            transfer_id: tid,
            items: vec![item.clone()],
        })
        .expect("begin inbound transfer");

    // Ingest chunk 0, then purge bao_root under the unified BaoTransferTables lock!
    let prog0 = engine
        .ingest_verified_chunk(&chunks[0])
        .expect("ingest chunk 0");
    assert!(!prog0.completed);
    assert_eq!(engine.purge_bao_root(&item.bao_root), 2);

    // Subsequent chunks and re-slicing for the purged root MUST fail closed with zero TOCTOU window.
    assert!(engine.ingest_verified_chunk(&chunks[1]).is_err());
    assert!(
        engine
            .slice_blob_to_chunks_with_meta(
                TransferId::generate().unwrap(),
                cid,
                &payload,
                k_media,
                "image/webp",
                "photo.webp",
            )
            .is_err()
    );

    // SM-35: Tiny-capacitance streamer rejects oversized blobs dropped by potential budget instead of recording ghost metadata!
    let tiny_streamer = MycblobStreamer::with_capacitance_budget(256);
    let oversized = vec![0xABu8; 4096];
    let bao_root = *blake3::hash(&oversized).as_bytes();
    assert!(
        tiny_streamer
            .put_asset("oversized.bin", "application/octet-stream", bao_root, &oversized)
            .is_err(),
        "MycblobStreamer must surface Err when BlobStore drops oversized blob over capacitance budget"
    );
}



