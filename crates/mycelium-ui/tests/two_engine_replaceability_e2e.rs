// SPDX-License-Identifier: AGPL-3.0-or-later
#![forbid(unsafe_code)]

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use flate2::{Compression, write::ZlibEncoder};
use mycelium_ui::transport::ble_virtual_socket_addr;
use mycelium_ui::fabric::{
    BaoRoot, DeviceLabel, EndpointSpec, FabricHandle, HttpRangeHeader, VaultDirPath,
};
use mycelium_ui::{
    ClientServerSpacetimeBackend, LinkMedium, LivePairTicket, MeshSpacetimeBackend,
    SovereignUiRuntime, SpacetimeBackend, SpacetimeHubServer, WindowLabel, build_router,
};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

static TEST_VAULT_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempVaultDir {
    path: std::path::PathBuf,
}

impl TempVaultDir {
    fn new(tag: &str) -> Self {
        let seq = TEST_VAULT_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::path::PathBuf::from("/var/tmp")
            .join(format!("myc-replaceability-{tag}-{}-{seq}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create /var/tmp E2E dir");
        Self { path }
    }

    fn path(&self) -> &std::path::Path {
        &self.path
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
            "timed out after {timeout_ms}ms at line {line} waiting for E2E condition"
        );
        tokio::time::sleep(Duration::from_millis(35)).await;
    }
}

macro_rules! wait_until {
    ($timeout_ms:expr, $pred:expr) => {
        wait_until_line($timeout_ms, line!(), $pred)
    };
}

async fn wait_until_runtimes_pulsing_line<F, Fut>(
    timeout_ms: u64,
    line: u32,
    nodes: &[&SovereignUiRuntime],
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
            "timed out after {timeout_ms}ms at line {line} waiting for pulsing runtime condition (iters={iter})"
        );
        iter += 1;
        if iter % 20 == 0 {
            for n in nodes {
                let _ = n.trigger_consensus_pulse().await;
            }
        }
        tokio::time::sleep(Duration::from_millis(35)).await;
    }
}

macro_rules! wait_until_runtimes_pulsing {
    ($timeout_ms:expr, $nodes:expr, $pred:expr) => {
        wait_until_runtimes_pulsing_line($timeout_ms, line!(), $nodes, $pred)
    };
}

async fn wait_until_pulsing<F, Fut>(
    timeout_ms: u64,
    backends: &[&Arc<dyn SpacetimeBackend>],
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
            "timed out after {timeout_ms}ms waiting for pulsing E2E condition (iters={iter})"
        );
        iter += 1;
        if iter % 15 == 0 {
            for b in backends {
                let _ = b.trigger_reconciliation_pulse().await;
            }
        }
        tokio::time::sleep(Duration::from_millis(35)).await;
    }
}

// ===========================================================================
// Standalone Non-Mycelium Application Built From Scratch Over SpacetimeBackend
// (Zero references to SovereignUiRuntime or mycelium_ui::domain::*)
// ===========================================================================
mod agora_forum {
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::{Arc, RwLock as StdRwLock};
    use std::time::Duration;

    use http::StatusCode;
    use mycelium_ui::fabric::{
        AppStatePlaintext, AssetFilename, BlobPlaintext, CustodyAckTracking, EntityId, MimeType,
        OpaqueRecordPayload, PairModeKind, ParentFold, RecordCount, RecordEditKind,
        RecoveryRotationPolicy, RootId, ScopeId, StateNamespace,
    };
    use mycelium_ui::{
        FabricRecord, FabricTraceSink, PutRecordRequest, RecordAdmissionDecision,
        RecordAdmissionHook, ScopePolicy, SpacetimeBackend, replay_and_audit_trace,
    };
    use serde::{Deserialize, Serialize};

    use super::{wait_until_line, wait_until_pulsing};

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    pub enum AgoraItem {
        BoardThread {
            board: String,
            title: String,
            markdown: String,
            attachment_uri: Option<String>,
        },
        ThreadReply {
            thread_id: [u8; 32],
            parent_reply_id: Option<[u8; 32]>,
            markdown: String,
        },
        Vote {
            target_id: [u8; 32],
            delta: i8,
        },
    }

    type BoardModMap = Arc<StdRwLock<BTreeMap<ScopeId, BTreeSet<RootId>>>>;

    #[derive(Clone, Default)]
    pub struct AgoraModeratorAdmissionHook {
        board_moderators: BoardModMap,
    }

    impl AgoraModeratorAdmissionHook {
        pub fn designate_moderator(&self, board_scope: ScopeId, moderator_root: RootId) {
            if let Ok(mut g) = self.board_moderators.write() {
                g.entry(board_scope).or_default().insert(moderator_root);
            }
        }
    }

    impl RecordAdmissionHook for AgoraModeratorAdmissionHook {
        fn validate_inbound(
            &self,
            existing: Option<&FabricRecord>,
            incoming: &FabricRecord,
            _local_root_id: RootId,
        ) -> RecordAdmissionDecision {
            if let Some(cur) = existing {
                if cur.author_root_id == incoming.author_root_id {
                    return RecordAdmissionDecision::Accept;
                }
                let is_mod = self
                    .board_moderators
                    .read()
                    .ok()
                    .is_some_and(|m| {
                        m.get(&incoming.scope_id)
                            .is_some_and(|mods| mods.contains(&incoming.author_root_id))
                    });
                if is_mod && (incoming.is_tombstone || incoming.is_edited) {
                    return RecordAdmissionDecision::Accept;
                }
                return RecordAdmissionDecision::Reject;
            }
            RecordAdmissionDecision::Accept
        }
    }

    pub struct AgoraForumApp {
        pub backend: Arc<dyn SpacetimeBackend>,
        pub admission: Arc<AgoraModeratorAdmissionHook>,
    }

    impl AgoraForumApp {
        pub async fn new(backend: Arc<dyn SpacetimeBackend>) -> Self {
            let admission = Arc::new(AgoraModeratorAdmissionHook::default());
            backend
                .set_record_admission_hook(Arc::clone(&admission) as Arc<dyn RecordAdmissionHook>)
                .await;
            Self { backend, admission }
        }

        pub fn board_scope(board: &str) -> ScopeId {
            ScopeId::from_raw_bytes(blake3::derive_key("agora-forum-board-v1", board.as_bytes()))
        }

        pub fn designate_board_moderator(&self, board: &str, moderator_root: RootId) {
            self.admission
                .designate_moderator(Self::board_scope(board), moderator_root);
        }

        fn derive_entity_id(label: &str, author: RootId, salt: u64) -> EntityId {
            let mut h = blake3::Hasher::new_derive_key("agora-entity-id-v1");
            h.update(label.as_bytes());
            h.update(author.as_bytes());
            h.update(&salt.to_le_bytes());
            EntityId::from_raw_bytes(*h.finalize().as_bytes())
        }

        #[allow(clippy::too_many_arguments)]
        pub async fn post_thread(
            &self,
            board: &str,
            title: &str,
            markdown: &str,
            attachment: Option<(&str, &str, &[u8])>,
            policy: ScopePolicy,
            custody_targets: Vec<RootId>,
            salt: u64,
        ) -> EntityId {
            let scope_id = Self::board_scope(board);
            let rid = self.backend.local_root_id().await;
            let entity_id = Self::derive_entity_id(&format!("{board}:{title}"), rid, salt);
            let attachment_uri = attachment.map(|(fname, mime, bytes)| {
                let fname = AssetFilename::try_from_str(fname).expect("valid filename");
                let mime = MimeType::try_from_str(mime).expect("valid mime");
                self.backend
                    .put_blob(&fname, &mime, &BlobPlaintext::from_slice(bytes))
                    .expect("put_blob attachment")
                    .into_string()
            });
            let item = AgoraItem::BoardThread {
                board: board.to_string(),
                title: title.to_string(),
                markdown: markdown.to_string(),
                attachment_uri,
            };
            let mut payload = Vec::new();
            ciborium::into_writer(&item, &mut payload).expect("encode AgoraItem");
            self.backend
                .put_record(PutRecordRequest {
                    scope_id,
                    entity_id,
                    parent_fold: ParentFold::zero(),
                    edit_kind: RecordEditKind::Genesis,
                    policy,
                    payload: OpaqueRecordPayload::from_vec(payload),
                    custody_targets,
                    extra_direct_peers: Vec::new(),
                    custody_ack: CustodyAckTracking::Untracked,
                })
                .await
                .expect("put thread record");
            entity_id
        }

        #[allow(clippy::too_many_arguments)]
        pub async fn edit_thread(
            &self,
            board: &str,
            thread_id: EntityId,
            title: &str,
            markdown: &str,
            attachment_uri: Option<String>,
            policy: ScopePolicy,
            custody_targets: Vec<RootId>,
        ) {
            let scope_id = Self::board_scope(board);
            let item = AgoraItem::BoardThread {
                board: board.to_string(),
                title: title.to_string(),
                markdown: markdown.to_string(),
                attachment_uri,
            };
            let mut payload = Vec::new();
            ciborium::into_writer(&item, &mut payload).expect("encode AgoraItem edit");
            self.backend
                .put_record(PutRecordRequest {
                    scope_id,
                    entity_id: thread_id,
                    parent_fold: ParentFold::zero(),
                    edit_kind: RecordEditKind::Edit,
                    policy,
                    payload: OpaqueRecordPayload::from_vec(payload),
                    custody_targets,
                    extra_direct_peers: Vec::new(),
                    custody_ack: CustodyAckTracking::Untracked,
                })
                .await
                .expect("edit thread record");
        }

        #[allow(clippy::too_many_arguments)]
        pub async fn post_reply(
            &self,
            board: &str,
            thread_id: EntityId,
            parent_reply_id: Option<EntityId>,
            markdown: &str,
            policy: ScopePolicy,
            custody_targets: Vec<RootId>,
            salt: u64,
        ) -> EntityId {
            let scope_id = Self::board_scope(board);
            let rid = self.backend.local_root_id().await;
            let entity_id = Self::derive_entity_id(&format!("reply:{board}:{markdown}"), rid, salt);
            let mut parent_fold = [0u8; 16];
            parent_fold.copy_from_slice(&thread_id.as_bytes()[..16]);
            let item = AgoraItem::ThreadReply {
                thread_id: thread_id.into_bytes(),
                parent_reply_id: parent_reply_id.map(EntityId::into_bytes),
                markdown: markdown.to_string(),
            };
            let mut payload = Vec::new();
            ciborium::into_writer(&item, &mut payload).expect("encode AgoraItem reply");
            self.backend
                .put_record(PutRecordRequest {
                    scope_id,
                    entity_id,
                    parent_fold: ParentFold::from_raw_bytes(parent_fold),
                    edit_kind: RecordEditKind::Genesis,
                    policy,
                    payload: OpaqueRecordPayload::from_vec(payload),
                    custody_targets,
                    extra_direct_peers: Vec::new(),
                    custody_ack: CustodyAckTracking::Untracked,
                })
                .await
                .expect("put reply record");
            entity_id
        }

        pub async fn cast_vote(
            &self,
            board: &str,
            target_id: EntityId,
            delta: i8,
            policy: ScopePolicy,
            custody_targets: Vec<RootId>,
            salt: u64,
        ) -> EntityId {
            let scope_id = Self::board_scope(board);
            let rid = self.backend.local_root_id().await;
            let entity_id = Self::derive_entity_id(&format!("vote:{board}"), rid, salt);
            let mut parent_fold = [0u8; 16];
            parent_fold.copy_from_slice(&target_id.as_bytes()[..16]);
            let item = AgoraItem::Vote {
                target_id: target_id.into_bytes(),
                delta,
            };
            let mut payload = Vec::new();
            ciborium::into_writer(&item, &mut payload).expect("encode AgoraItem vote");
            self.backend
                .put_record(PutRecordRequest {
                    scope_id,
                    entity_id,
                    parent_fold: ParentFold::from_raw_bytes(parent_fold),
                    edit_kind: RecordEditKind::Genesis,
                    policy,
                    payload: OpaqueRecordPayload::from_vec(payload),
                    custody_targets,
                    extra_direct_peers: Vec::new(),
                    custody_ack: CustodyAckTracking::Untracked,
                })
                .await
                .expect("put vote record");
            entity_id
        }

        pub async fn delete_item(
            &self,
            board: &str,
            entity_id: EntityId,
            policy: ScopePolicy,
            custody_targets: Vec<RootId>,
        ) {
            self.backend
                .delete_record(
                    Self::board_scope(board),
                    entity_id,
                    ParentFold::zero(),
                    policy,
                    custody_targets,
                )
                .await
                .expect("delete Agora item");
        }

        pub async fn list_board_items(&self, board: &str) -> Vec<(FabricRecord, AgoraItem)> {
            let scope_id = Self::board_scope(board);
            self.backend
                .list_records()
                .await
                .into_iter()
                .filter(|r| r.scope_id == scope_id && !r.is_tombstone)
                .filter_map(|r| {
                    ciborium::from_reader::<AgoraItem, _>(r.payload.as_bytes())
                        .ok()
                        .map(|item| (r, item))
                })
                .collect()
        }

        pub async fn list_board_threads(&self, board: &str) -> Vec<(FabricRecord, AgoraItem)> {
            self.list_board_items(board)
                .await
                .into_iter()
                .filter(|(_, it)| matches!(it, AgoraItem::BoardThread { .. }))
                .collect()
        }

        pub async fn list_thread_replies(
            &self,
            board: &str,
            thread_id: EntityId,
        ) -> Vec<(FabricRecord, AgoraItem)> {
            let tid_raw = thread_id.into_bytes();
            self.list_board_items(board)
                .await
                .into_iter()
                .filter(|(_, it)| {
                    matches!(it, AgoraItem::ThreadReply { thread_id: tid, .. } if *tid == tid_raw)
                })
                .collect()
        }

        pub async fn target_score(&self, board: &str, target_id: EntityId) -> i64 {
            let tid_raw = target_id.into_bytes();
            self.list_board_items(board)
                .await
                .into_iter()
                .filter_map(|(_, it)| match it {
                    AgoraItem::Vote { target_id: tid, delta } if tid == tid_raw => {
                        Some(i64::from(delta))
                    }
                    _ => None,
                })
                .sum()
        }

        pub async fn save_bookmarks(&self, bookmarks: &[EntityId]) {
            let raw_list: Vec<[u8; 32]> = bookmarks.iter().map(|e| e.into_bytes()).collect();
            let mut raw = Vec::new();
            ciborium::into_writer(&raw_list, &mut raw).expect("encode bookmarks");
            let ns = StateNamespace::try_from_str("agora.bookmarks.v1").expect("valid namespace");
            self.backend
                .save_app_state(&ns, &AppStatePlaintext::from_vec(raw))
                .await
                .expect("save bookmarks");
        }

        pub async fn load_bookmarks(&self) -> Vec<EntityId> {
            let ns = StateNamespace::try_from_str("agora.bookmarks.v1").expect("valid namespace");
            self.backend
                .load_app_state(&ns)
                .await
                .expect("load bookmarks")
                .and_then(|raw| ciborium::from_reader::<Vec<[u8; 32]>, _>(raw.as_bytes()).ok())
                .unwrap_or_default()
                .into_iter()
                .map(EntityId::from_raw_bytes)
                .collect()
        }
    }

    async fn pair_backends(a: &Arc<dyn SpacetimeBackend>, b: &Arc<dyn SpacetimeBackend>) {
        let (ticket, _) = b.mint_pair_ticket().await.expect("mint pair ticket");
        a.connect_pair_ticket(&ticket, PairModeKind::StandingContact)
            .await
            .expect("connect pair ticket");
        let a_rid = a.local_root_id().await;
        let b_rid = b.local_root_id().await;
        wait_until_line(10_000, line!(), || async {
            let ap = a.presence_snapshot().await;
            let bp = b.presence_snapshot().await;
            ap.contains_key(&b_rid) && bp.contains_key(&a_rid)
        })
        .await;
        let _ = a.trigger_reconciliation_pulse().await;
        let _ = b.trigger_reconciliation_pulse().await;
    }

    pub async fn run_agora_forum_e2e_scenario(
        backends: [Arc<dyn SpacetimeBackend>; 3],
        alice2_backend: Arc<dyn SpacetimeBackend>,
    ) {
        let [alice_b, bob_b, carol_b] = backends;
        let trace_sink = Arc::new(FabricTraceSink::new_enabled(RecordCount::new(4096)));
        alice_b.attach_trace_sink(Some(Arc::clone(&trace_sink)));
        bob_b.attach_trace_sink(Some(Arc::clone(&trace_sink)));
        carol_b.attach_trace_sink(Some(Arc::clone(&trace_sink)));

        let alice_rid = alice_b.local_root_id().await;
        let carol_rid = carol_b.local_root_id().await;
        let alice_handle = alice_b.local_handle().await;
        let is_mesh = alice_b.transport_opt().is_some();

        // 1. Topology: Alice <-> Bob <-> Carol (0 direct link between Alice and Carol)
        pair_backends(&alice_b, &bob_b).await;
        pair_backends(&bob_b, &carol_b).await;
        let _ = bob_b.trigger_reconciliation_pulse().await;
        let _ = alice_b.trigger_reconciliation_pulse().await;
        let _ = carol_b.trigger_reconciliation_pulse().await;

        if is_mesh {
            wait_until_pulsing(12_000, &[&alice_b, &bob_b, &carol_b], || async {
                alice_b.has_known_root_kem_or_manifest(carol_rid).await
                    && carol_b.has_known_root_kem_or_manifest(alice_rid).await
            })
            .await;
        }

        // 2. Boot standalone AgoraForumApp on all 3 nodes; designate Carol as board moderator.
        let alice = AgoraForumApp::new(Arc::clone(&alice_b)).await;
        let bob = AgoraForumApp::new(Arc::clone(&bob_b)).await;
        let carol = AgoraForumApp::new(Arc::clone(&carol_b)).await;
        let board = "distributed-systems";
        let board_scope = AgoraForumApp::board_scope(board);
        for app in [&alice, &bob, &carol] {
            app.designate_board_moderator(board, carol_rid);
        }

        // 3. 2-hop FOAF thread with Bao attachment + byte-range streaming
        let attachment_bytes = b"agora-webp-diagram-0123456789abcdef";
        let thread_eid = alice
            .post_thread(
                board,
                "Rateless IBLT & Spacetime Convergence",
                "Initial **markdown** draft",
                Some(("diagram.webp", "image/webp", attachment_bytes)),
                ScopePolicy::Contacts2HopFoaf,
                Vec::new(),
                1,
            )
            .await;

        let alice_threads = alice.list_board_threads(board).await;
        let (_, first_item) = alice_threads
            .iter()
            .find(|(r, _)| r.entity_id == thread_eid)
            .expect("alice thread exists");
        let att_uri = match first_item {
            AgoraItem::BoardThread { attachment_uri, .. } => attachment_uri.clone().expect("uri"),
            _ => panic!("expected BoardThread"),
        };
        let (bao_hex, fname) = att_uri
            .strip_prefix("mycblob://")
            .expect("mycblob scheme")
            .split_once('/')
            .expect("bao/fname");
        let bao_root = super::BaoRoot::from_hex_str(bao_hex).expect("valid BaoRoot");
        let asset_name = AssetFilename::try_from_str(fname).expect("valid AssetFilename");
        let range_hdr = super::HttpRangeHeader::try_from_str("bytes=0-9").expect("valid range");
        let range_resp = alice
            .backend
            .serve_blob_range(bao_root, &asset_name, &range_hdr)
            .expect("serve_blob_range");
        assert_eq!(range_resp.status, StatusCode::PARTIAL_CONTENT);
        assert_eq!(range_resp.body, b"agora-webp");

        wait_until_pulsing(12_000, &[&alice_b, &bob_b, &carol_b], || async {
            carol_b.get_record(board_scope, thread_eid).await.is_some()
                && bob_b.get_record(board_scope, thread_eid).await.is_some()
        })
        .await;

        // 4. Reply + Upvote aggregation across Alice <-> Bob <-> Carol
        let carol_reply = carol
            .post_reply(
                board,
                thread_eid,
                None,
                "Agreed — peelable sketches converge cleanly!",
                ScopePolicy::Contacts2HopFoaf,
                Vec::new(),
                2,
            )
            .await;
        let _bob_vote = bob
            .cast_vote(board, thread_eid, 1, ScopePolicy::Contacts2HopFoaf, Vec::new(), 3)
            .await;
        let _carol_vote = carol
            .cast_vote(board, thread_eid, 1, ScopePolicy::Contacts2HopFoaf, Vec::new(), 4)
            .await;

        wait_until_pulsing(12_000, &[&alice_b, &bob_b, &carol_b], || async {
            let replies = alice.list_thread_replies(board, thread_eid).await;
            let score = alice.target_score(board, thread_eid).await;
            replies.iter().any(|(r, _)| r.entity_id == carol_reply) && score == 2
        })
        .await;

        // 5. Post edit convergence across 2 hops
        tokio::time::sleep(Duration::from_millis(5)).await;
        alice
            .edit_thread(
                board,
                thread_eid,
                "Rateless IBLT & Spacetime Convergence",
                "Edited **markdown** v2 with benchmarks",
                Some(att_uri),
                ScopePolicy::Contacts2HopFoaf,
                Vec::new(),
            )
            .await;
        wait_until_pulsing(12_000, &[&alice_b, &bob_b, &carol_b], || async {
            carol.list_board_threads(board).await.into_iter().any(|(r, it)| {
                r.entity_id == thread_eid
                    && r.is_edited
                    && matches!(it, AgoraItem::BoardThread { markdown, .. } if markdown.contains("benchmarks"))
            })
        })
        .await;

        // 6. Unauthorized user tombstone is REJECTED by AgoraModeratorAdmissionHook,
        //    while designated board moderator Carol's tombstone SUCCEEDS.
        let legit_eid = alice
            .post_thread(
                board,
                "Legitimate Architecture Thread",
                "Must survive unauthorized delete",
                None,
                ScopePolicy::Contacts2HopFoaf,
                Vec::new(),
                5,
            )
            .await;
        wait_until_pulsing(10_000, &[&alice_b, &bob_b, &carol_b], || async {
            bob_b.get_record(board_scope, legit_eid).await.is_some()
                && carol_b.get_record(board_scope, legit_eid).await.is_some()
        })
        .await;
        tokio::time::sleep(Duration::from_millis(5)).await;
        // Bob is neither author (Alice) nor board moderator (Carol):
        // 1) Honest Bob is rejected locally by AuthorizationGate before emitting a tombstone.
        assert!(
            bob_b
                .delete_record(
                    board_scope,
                    legit_eid,
                    ParentFold::zero(),
                    ScopePolicy::Contacts2HopFoaf,
                    Vec::new(),
                )
                .await
                .is_err(),
            "Bob's local AuthorizationGate must reject unauthorized delete"
        );
        // 2) Even if a compromised Bob strips his local admission hook to forge & emit a tombstone,
        //    Alice & Carol MUST reject Bob's unauthorized tombstone on remote ingress!
        struct CompromisedAcceptAllHook;
        impl RecordAdmissionHook for CompromisedAcceptAllHook {
            fn validate_inbound(
                &self,
                _existing: Option<&FabricRecord>,
                _incoming: &FabricRecord,
                _local_root_id: RootId,
            ) -> RecordAdmissionDecision {
                RecordAdmissionDecision::Accept
            }
        }
        bob_b
            .set_record_admission_hook(Arc::new(CompromisedAcceptAllHook))
            .await;
        bob.delete_item(board, legit_eid, ScopePolicy::Contacts2HopFoaf, Vec::new())
            .await;
        bob_b
            .set_record_admission_hook(Arc::clone(&bob.admission) as Arc<dyn RecordAdmissionHook>)
            .await;
        let _ = bob_b.trigger_reconciliation_pulse().await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(
            alice_b
                .get_record(board_scope, legit_eid)
                .await
                .is_some_and(|r| !r.is_tombstone),
            "Alice must reject Bob's unauthorized tombstone"
        );
        assert!(
            carol_b
                .get_record(board_scope, legit_eid)
                .await
                .is_some_and(|r| !r.is_tombstone),
            "Carol must reject Bob's unauthorized tombstone"
        );

        // Now Bob posts a spam thread; designated moderator Carol tombstones it!
        let spam_eid = bob
            .post_thread(
                board,
                "Buy Cheap Widgets",
                "Spam content",
                None,
                ScopePolicy::Contacts2HopFoaf,
                Vec::new(),
                6,
            )
            .await;
        wait_until_pulsing(10_000, &[&alice_b, &bob_b, &carol_b], || async {
            alice_b.get_record(board_scope, spam_eid).await.is_some()
                && carol_b.get_record(board_scope, spam_eid).await.is_some()
        })
        .await;
        tokio::time::sleep(Duration::from_millis(5)).await;
        carol
            .delete_item(board, spam_eid, ScopePolicy::Contacts2HopFoaf, Vec::new())
            .await;
        wait_until_pulsing(12_000, &[&alice_b, &bob_b, &carol_b], || async {
            alice_b
                .get_record(board_scope, spam_eid)
                .await
                .is_some_and(|r| r.is_tombstone)
                && bob_b
                    .get_record(board_scope, spam_eid)
                    .await
                    .is_some_and(|r| r.is_tombstone)
        })
        .await;
        assert!(
            !alice
                .list_board_threads(board)
                .await
                .iter()
                .any(|(r, _)| r.entity_id == spam_eid)
        );

        // 7. Private invite-only sub-board (Alice + Carol only, via Bob) -> Bob sees 0 threads!
        let priv_board = "inner-cabal";
        let priv_scope = AgoraForumApp::board_scope(priv_board);
        assert!(
            alice_b
                .ensure_explicit_ratchet_scope(priv_scope, vec![alice_rid, carol_rid], Vec::new())
                .await
                .expect("init explicit ratchet sub-board")
                .is_changed()
        );
        let priv_eid = alice
            .post_thread(
                priv_board,
                "Moderator Private Thread",
                "Strictly Alice and Carol only",
                None,
                ScopePolicy::ExplicitRatchetMembers,
                vec![carol_rid],
                7,
            )
            .await;
        wait_until_pulsing(12_000, &[&alice_b, &bob_b, &carol_b], || async {
            carol
                .list_board_threads(priv_board)
                .await
                .iter()
                .any(|(r, _)| r.entity_id == priv_eid)
        })
        .await;
        assert!(
            bob.list_board_threads(priv_board).await.is_empty(),
            "Bob must see 0 threads in private sub-board"
        );

        // 8. Encrypted local bookmarks
        alice.save_bookmarks(&[thread_eid]).await;
        assert_eq!(alice.load_bookmarks().await, vec![thread_eid]);

        // 9. Multi-device identity recovery
        let (rec_code, slot_id, _) = alice_b
            .get_recovery_code_info(RecoveryRotationPolicy::PreserveExisting)
            .await
            .expect("get_recovery_code_info");
        if is_mesh {
            wait_until_pulsing(12_000, &[&alice_b, &bob_b], || async {
                bob_b
                    .custodian_capsules_snapshot()
                    .await
                    .iter()
                    .any(|c| c.header.scope_id == slot_id.into_bytes())
            })
            .await;
            pair_backends(&alice2_backend, &bob_b).await;
        }
        let label = super::DeviceLabel::try_from_str("Laptop-2").expect("valid DeviceLabel");
        let (restored_rid, restored_handle, _) = alice2_backend
            .restore_identity_backup(&rec_code, Some(label))
            .await
            .expect("restore_identity_backup");
        assert_eq!(restored_rid, alice_rid);
        assert_eq!(restored_handle, alice_handle);

        // 10. Deterministic Flight-Recorder Trace Replay & Audit (0 violations!)
        let report = replay_and_audit_trace(&trace_sink.snapshot()).expect("replay_and_audit_trace");
        assert!(
            report.is_clean(),
            "expected 0 trace audit violations, got {:?}",
            report.violations
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn agora_forum_app_from_scratch_on_mesh_spacetime_backend_e2e() {
    let a_dir = TempVaultDir::new("agora-mesh-a");
    let b_dir = TempVaultDir::new("agora-mesh-b");
    let c_dir = TempVaultDir::new("agora-mesh-c");
    let a2_dir = TempVaultDir::new("agora-mesh-a2");

    let bind = EndpointSpec::try_from_str("127.0.0.1:0").unwrap();
    let alice: Arc<dyn SpacetimeBackend> = MeshSpacetimeBackend::new_in_dir_with_options(
        &VaultDirPath::from_path(a_dir.path()),
        &bind,
        &FabricHandle::normalize("@alice.myc").unwrap(),
    )
    .await
    .unwrap();
    let bob: Arc<dyn SpacetimeBackend> = MeshSpacetimeBackend::new_in_dir_with_options(
        &VaultDirPath::from_path(b_dir.path()),
        &bind,
        &FabricHandle::normalize("@bob.myc").unwrap(),
    )
    .await
    .unwrap();
    let carol: Arc<dyn SpacetimeBackend> = MeshSpacetimeBackend::new_in_dir_with_options(
        &VaultDirPath::from_path(c_dir.path()),
        &bind,
        &FabricHandle::normalize("@carol.myc").unwrap(),
    )
    .await
    .unwrap();
    let alice2: Arc<dyn SpacetimeBackend> = MeshSpacetimeBackend::new_in_dir_with_options(
        &VaultDirPath::from_path(a2_dir.path()),
        &bind,
        &FabricHandle::normalize("@alice2.myc").unwrap(),
    )
    .await
    .unwrap();

    agora_forum::run_agora_forum_e2e_scenario([alice, bob, carol], alice2).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn agora_forum_app_from_scratch_on_client_server_spacetime_backend_e2e() {
    let hub = SpacetimeHubServer::new();
    let alice: Arc<dyn SpacetimeBackend> = ClientServerSpacetimeBackend::connect(
        Arc::clone(&hub),
        &FabricHandle::normalize("@alice.myc").unwrap(),
    )
    .unwrap();
    let bob: Arc<dyn SpacetimeBackend> = ClientServerSpacetimeBackend::connect(
        Arc::clone(&hub),
        &FabricHandle::normalize("@bob.myc").unwrap(),
    )
    .unwrap();
    let carol: Arc<dyn SpacetimeBackend> = ClientServerSpacetimeBackend::connect(
        Arc::clone(&hub),
        &FabricHandle::normalize("@carol.myc").unwrap(),
    )
    .unwrap();
    let alice2: Arc<dyn SpacetimeBackend> = ClientServerSpacetimeBackend::connect(
        Arc::clone(&hub),
        &FabricHandle::normalize("@alice2.myc").unwrap(),
    )
    .unwrap();

    agora_forum::run_agora_forum_e2e_scenario([alice, bob, carol], alice2).await;
}

// ===========================================================================
// Helpers for Mycelium Social Frontend Tests (3 & 4)
// ===========================================================================

fn minimal_valid_png() -> Vec<u8> {
    use std::io::Write;
    fn crc32(data: &[u8]) -> u32 {
        let mut crc = 0xffff_ffffu32;
        for &b in data {
            crc ^= u32::from(b);
            for _ in 0..8 {
                crc = if (crc & 1) != 0 {
                    (crc >> 1) ^ 0xedb8_8320
                } else {
                    crc >> 1
                };
            }
        }
        !crc
    }
    fn chunk(kind: &[u8; 4], payload: &[u8], out: &mut Vec<u8>) {
        out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        out.extend_from_slice(kind);
        out.extend_from_slice(payload);
        let mut body = Vec::with_capacity(4 + payload.len());
        body.extend_from_slice(kind);
        body.extend_from_slice(payload);
        out.extend_from_slice(&crc32(&body).to_be_bytes());
    }
    let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
    chunk(b"IHDR", &[0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0], &mut png);
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    enc.write_all(&[0, 42, 180, 99]).expect("zlib write");
    chunk(b"IDAT", &enc.finish().expect("zlib finish"), &mut png);
    chunk(b"IEND", &[], &mut png);
    png
}

async fn http_get_mycblob_range(
    runtime: &Arc<SovereignUiRuntime>,
    media_uri: &str,
    range_header: &str,
) -> (u16, String, Vec<u8>) {
    let rest = media_uri.strip_prefix("mycblob://").expect("mycblob:// uri");
    let (bao_hex, filename) = rest.split_once('/').expect("bao/filename");
    let router = build_router(Arc::clone(runtime));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind test HTTP");
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let mut stream = TcpStream::connect(addr).await.expect("connect test HTTP");
    let req = format!(
        "GET /mycblob/{bao_hex}/{filename} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nRange: {range_header}\r\nConnection: close\r\n\r\n",
        addr.port()
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    srv.abort();

    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP headers");
    let head = String::from_utf8_lossy(&raw[..sep]).to_string();
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .expect("HTTP status");
    (status, head, raw[sep + 4..].to_vec())
}

async fn init_state(node: &SovereignUiRuntime) -> Value {
    node.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
        .await
        .expect("initial_state")
}

async fn pair_client_server_runtimes(a: &SovereignUiRuntime, b: &SovereignUiRuntime) {
    let minted = a
        .dispatch_ipc(WindowLabel::MainShell, "pair_ticket_mint", json!({}))
        .await
        .expect("pair_ticket_mint");
    let uri = minted["uri"].as_str().unwrap().to_string();
    let a_rid_hex = hex::encode(a.local_root_id().await);
    let b_rid_hex = hex::encode(b.local_root_id().await);
    let conn = b
        .dispatch_ipc(
            WindowLabel::MainShell,
            "pair_ticket_connect",
            json!({ "uri": uri }),
        )
        .await
        .expect("pair_ticket_connect");
    if conn["status"] == json!("invite_sent") {
        wait_until!(8_000, || async {
            let _ = a.trigger_consensus_pulse().await;
            let _ = b.trigger_consensus_pulse().await;
            let sa = init_state(a).await;
            sa["pendingFriendInvites"].as_array().is_some_and(|arr| {
                arr.iter()
                    .any(|i| i["rootId"] == b_rid_hex && i["direction"] == "inbound")
            })
        })
        .await;
        let acc = a
            .dispatch_ipc(
                WindowLabel::MainShell,
                "friend_invite_accept",
                json!({ "rootId": b_rid_hex }),
            )
            .await
            .expect("a friend_invite_accept");
        assert_eq!(acc["status"], json!("accepted"));
    }

    wait_until!(8_000, || async {
        let _ = a.trigger_consensus_pulse().await;
        let _ = b.trigger_consensus_pulse().await;
        let sa = init_state(a).await;
        let sb = init_state(b).await;
        sa["peers"]
            .as_object()
            .is_some_and(|m| m.values().any(|p| p["rootId"] == b_rid_hex && p["isFriend"] == json!(true)))
            && sb["peers"]
                .as_object()
                .is_some_and(|m| m.values().any(|p| p["rootId"] == a_rid_hex && p["isFriend"] == json!(true)))
    })
    .await;
}

// ===========================================================================
// Test 3: Full Mycelium Social Frontend Suite on ClientServerSpacetimeBackend
// ===========================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mycelium_social_frontend_full_suite_on_client_server_backend_e2e() {
    let hub = SpacetimeHubServer::new();

    let alice_b = ClientServerSpacetimeBackend::connect(
        Arc::clone(&hub),
        &FabricHandle::normalize("@alice.myc").unwrap(),
    )
    .unwrap();
    let bob_b = ClientServerSpacetimeBackend::connect(
        Arc::clone(&hub),
        &FabricHandle::normalize("@bob.myc").unwrap(),
    )
    .unwrap();
    let carol_b = ClientServerSpacetimeBackend::connect(
        Arc::clone(&hub),
        &FabricHandle::normalize("@carol.myc").unwrap(),
    )
    .unwrap();
    let dave_b = ClientServerSpacetimeBackend::connect(
        Arc::clone(&hub),
        &FabricHandle::normalize("@dave.myc").unwrap(),
    )
    .unwrap();

    let alice = Arc::new(SovereignUiRuntime::with_backend(alice_b).await.unwrap());
    let bob = Arc::new(SovereignUiRuntime::with_backend(bob_b).await.unwrap());
    let carol = Arc::new(SovereignUiRuntime::with_backend(carol_b).await.unwrap());
    let dave = Arc::new(SovereignUiRuntime::with_backend(dave_b).await.unwrap());

    assert!(alice.backend().transport_opt().is_none());
    assert!(alice.backend().live_mesh_opt().is_none());

    // 1. Pairing & short-tag handles (Alice <-> Bob, Alice <-> Dave; Bob <-> Carol)
    pair_client_server_runtimes(&alice, &bob).await;
    pair_client_server_runtimes(&alice, &dave).await;
    pair_client_server_runtimes(&bob, &carol).await;

    let alice_rid = hex::encode(alice.local_root_id().await);
    let bob_rid = hex::encode(bob.local_root_id().await);
    let carol_rid = hex::encode(carol.local_root_id().await);
    let dave_rid = hex::encode(dave.local_root_id().await);
    let alice_pid = hex::encode(alice.backend().local_peer_id().as_bytes());
    let bob_pid = hex::encode(bob.backend().local_peer_id().as_bytes());
    let carol_pid = hex::encode(carol.backend().local_peer_id().as_bytes());

    let sa0 = init_state(&alice).await;
    assert_eq!(sa0["localProfile"]["handle"], json!("@alice.myc"));
    assert!(
        sa0["peers"][&bob_pid]["shortTag"]
            .as_str()
            .is_some_and(|t| t.len() == 4 && t.chars().all(|c| c.is_ascii_hexdigit()))
    );

    // 2. 3-party friend_introduce (Bob introduces Alice and Carol)
    let intro = bob
        .dispatch_ipc(
            WindowLabel::MainShell,
            "friend_introduce",
            json!({ "peerAId": alice_rid, "peerBId": carol_rid, "note": "Meet on Client-Server!" }),
        )
        .await
        .expect("friend_introduce");
    let intro_id = intro["introId"].as_str().unwrap().to_string();

    wait_until!(8_000, || async {
        let sa = init_state(&alice).await;
        let sc = init_state(&carol).await;
        sa["introductions"].as_array().unwrap().iter().any(|i| i["id"] == intro_id)
            && sc["introductions"].as_array().unwrap().iter().any(|i| i["id"] == intro_id)
    })
    .await;

    // Pre-accept soft-bridge 1:1 DM works
    let soft_dm = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "chat_send",
            json!({ "recipientPeerId": carol_rid, "body": "CS pre-accept soft DM" }),
        )
        .await
        .expect("soft-bridge DM");
    let soft_ch = soft_dm["conversationId"].as_str().unwrap().to_string();
    wait_until!(8_000, || async {
        init_state(&carol).await["chatMessages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["channel"] == soft_ch && m["body"] == "CS pre-accept soft DM")
    })
    .await;

    // Mutual accept -> upgrades to standing friends
    alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "introduction_accept",
            json!({ "introId": intro_id }),
        )
        .await
        .expect("alice introduction_accept");
    carol
        .dispatch_ipc(
            WindowLabel::MainShell,
            "introduction_accept",
            json!({ "introId": intro_id }),
        )
        .await
        .expect("carol introduction_accept");

    wait_until!(8_000, || async {
        let sa = init_state(&alice).await;
        let sc = init_state(&carol).await;
        sa["peers"]
            .get(&carol_pid)
            .is_some_and(|p| p["isFriend"] == true && p["introducedByPeerId"] == bob_pid)
            && sc["peers"]
                .get(&alice_pid)
                .is_some_and(|p| p["isFriend"] == true && p["introducedByPeerId"] == bob_pid)
    })
    .await;

    // 3. Feed rings, image upload + HTTP 206 Partial Content, depth-3 thread tree, edit, delete, search
    let png = minimal_valid_png();
    let img_up = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "media_upload_scrub",
            json!({
                "dataBase64": BASE64_STANDARD.encode(&png),
                "filename": "cs-photo.png",
                "mime": "image/png",
            }),
        )
        .await
        .expect("media_upload_scrub image");
    let img_uri = img_up["mediaUri"].as_str().unwrap().to_string();
    let (http_st, _, range_body) = http_get_mycblob_range(&alice, &img_uri, "bytes=0-11").await;
    assert_eq!(http_st, 206);
    assert_eq!(range_body.len(), 12);

    let p_friends = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "feed_publish",
            json!({
                "body": "CS RING_FRIENDS image post",
                "ring": "RING_FRIENDS",
                "mediaUri": img_uri,
                "mediaMime": img_up["mediaMime"],
                "mediaFilename": img_up["mediaFilename"],
            }),
        )
        .await
        .unwrap()["post"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let p_foaf = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "feed_publish",
            json!({ "body": "CS RING_FOAF post", "ring": "RING_FOAF" }),
        )
        .await
        .unwrap()["post"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let p_self = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "feed_publish",
            json!({ "body": "CS RING_SELF secret post", "ring": "RING_SELF" }),
        )
        .await
        .unwrap()["post"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    wait_until!(8_000, || async {
        let sb = init_state(&bob).await;
        let sc = init_state(&carol).await;
        sb["posts"].as_array().unwrap().iter().any(|p| p["id"] == p_friends)
            && sc["posts"].as_array().unwrap().iter().any(|p| p["id"] == p_foaf)
    })
    .await;
    assert!(
        !dave.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
            .await
            .unwrap()["posts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["id"] == p_self),
        "RING_SELF must have zero leakage to other peers"
    );
    assert!(
        !bob.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
            .await
            .unwrap()["posts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["id"] == p_self)
    );

    // Depth-3 comment tree + edit + search + delete
    let c1_id = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "feed_comment",
            json!({ "postId": p_friends, "body": "CS comment depth 1" }),
        )
        .await
        .unwrap()["comment"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let c2_id = bob
        .dispatch_ipc(
            WindowLabel::MainShell,
            "feed_comment",
            json!({ "postId": p_friends, "parentCommentId": c1_id, "body": "CS comment depth 2 cs-search-token" }),
        )
        .await
        .unwrap()["comment"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let c3_id = carol
        .dispatch_ipc(
            WindowLabel::MainShell,
            "feed_comment",
            json!({ "postId": p_friends, "parentCommentId": c2_id, "body": "CS comment depth 3" }),
        )
        .await
        .unwrap()["comment"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    wait_until!(8_000, || async {
        alice
            .dispatch_ipc(WindowLabel::MainShell, "feed_thread", json!({ "postId": p_friends }))
            .await
            .is_ok_and(|t| t["replies"].as_array().is_some_and(|r| r.len() >= 3))
    })
    .await;

    tokio::time::sleep(Duration::from_millis(5)).await;
    alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "feed_edit",
            json!({ "postId": p_friends, "body": "CS RING_FRIENDS edited post" }),
        )
        .await
        .expect("feed_edit");
    wait_until!(8_000, || async {
        init_state(&carol).await["posts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["id"] == p_friends && p["body"] == "CS RING_FRIENDS edited post")
    })
    .await;

    let search = carol
        .dispatch_ipc(
            WindowLabel::MainShell,
            "feed_search",
            json!({ "query": "cs-search-token" }),
        )
        .await
        .expect("feed_search");
    assert!(search["posts"].as_array().unwrap().iter().any(|p| p["id"] == p_friends));

    tokio::time::sleep(Duration::from_millis(5)).await;
    carol
        .dispatch_ipc(WindowLabel::MainShell, "feed_delete", json!({ "postId": c3_id }))
        .await
        .expect("feed_delete c3");
    wait_until!(8_000, || async {
        alice
            .dispatch_ipc(WindowLabel::MainShell, "feed_thread", json!({ "postId": p_friends }))
            .await
            .is_ok_and(|t| {
                t["replies"]
                    .as_array()
                    .is_some_and(|r| !r.iter().any(|c| c["id"] == c3_id))
            })
    })
    .await;

    // 4. 1:1 DM + file attachment + welded "received" receipt + chat_edit + chat_delete + chat_react
    let txt_up = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "media_upload_scrub",
            json!({
                "dataBase64": BASE64_STANDARD.encode(b"cs-file-attachment"),
                "filename": "notes.txt",
                "mime": "text/plain",
                "allowAnyFile": true,
            }),
        )
        .await
        .expect("media_upload_scrub file");

    let dm1 = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "chat_send",
            json!({
                "recipientPeerId": carol_rid,
                "body": "CS DM with attachment",
                "mediaUri": txt_up["mediaUri"],
                "mediaMime": txt_up["mediaMime"],
                "mediaFilename": txt_up["mediaFilename"],
            }),
        )
        .await
        .expect("dm1");
    let dm_ch = dm1["conversationId"].as_str().unwrap().to_string();
    let dm1_id = dm1["message"]["id"].as_str().unwrap().to_string();

    wait_until!(8_000, || async {
        let sc = init_state(&carol).await;
        let sa = init_state(&alice).await;
        let got_carol = sc["chatMessages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["id"] == dm1_id && m["mediaFilename"] == "notes.txt");
        let got_receipt = sa["chatMessages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["id"] == dm1_id && m["receiptStatus"] == "received");
        got_carol && got_receipt
    })
    .await;

    tokio::time::sleep(Duration::from_millis(5)).await;
    alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "chat_edit",
            json!({ "messageId": dm1_id, "body": "CS DM edited" }),
        )
        .await
        .expect("chat_edit");
    carol
        .dispatch_ipc(
            WindowLabel::MainShell,
            "chat_react",
            json!({ "messageId": dm1_id, "emoji": "🍄" }),
        )
        .await
        .expect("chat_react");
    wait_until!(8_000, || async {
        let sc = init_state(&carol).await;
        let sa = init_state(&alice).await;
        let edited = sc["chatMessages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["id"] == dm1_id && m["body"] == "CS DM edited");
        let reacted = sa["chatMessages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["id"] == dm1_id && !m["reactions"].as_object().unwrap().is_empty());
        edited && reacted
    })
    .await;

    let dm_del = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "chat_send",
            json!({ "conversationId": dm_ch, "body": "CS ephemeral DM" }),
        )
        .await
        .expect("dm_del");
    let dm_del_id = dm_del["message"]["id"].as_str().unwrap().to_string();
    wait_until!(8_000, || async {
        init_state(&carol).await["chatMessages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["id"] == dm_del_id)
    })
    .await;
    tokio::time::sleep(Duration::from_millis(5)).await;
    alice
        .dispatch_ipc(WindowLabel::MainShell, "chat_delete", json!({ "messageId": dm_del_id }))
        .await
        .expect("chat_delete");
    wait_until!(8_000, || async {
        !init_state(&carol).await["chatMessages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["id"] == dm_del_id)
    })
    .await;

    // 5. 3-peer Group Chat (Alice, Bob, Carol) with strict zero-leakage against Dave
    let grp = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "chat_send",
            json!({
                "participantRootIds": [bob_rid, carol_rid],
                "title": "CS Trio",
                "body": "CS group hello",
            }),
        )
        .await
        .expect("group send");
    let grp_id = grp["conversationId"].as_str().unwrap().to_string();
    wait_until!(8_000, || async {
        init_state(&bob).await["chatMessages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["channel"] == grp_id && m["body"] == "CS group hello")
            && init_state(&carol).await["chatMessages"]
                .as_array()
                .unwrap()
                .iter()
                .any(|m| m["channel"] == grp_id && m["body"] == "CS group hello")
    })
    .await;
    assert!(
        !init_state(&dave).await["chatMessages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["channel"] == grp_id),
        "Dave must see 0 messages in Alice/Bob/Carol group chat"
    );

    // 6. Gathering with delegated invite, venue secrecy, and not_going bottom-sort
    let now_s = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let ev1_id = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "gathering_create",
            json!({
                "title": "CS Earlier Secret Gathering",
                "publicAreaHint": "North Woods",
                "exactVenueAddress": "101 Hidden Glade",
                "startsUnixS": now_s + 3_600,
                "invitees": [{ "rootId": bob_rid, "canInvite": true }],
            }),
        )
        .await
        .unwrap()["gathering"]["eventId"]
        .as_str()
        .unwrap()
        .to_string();
    let ev2_id = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "gathering_create",
            json!({
                "title": "CS Later Gathering",
                "publicAreaHint": "South Plaza",
                "exactVenueAddress": "202 Open Hall",
                "startsUnixS": now_s + 7_200,
                "invitees": [
                    { "rootId": bob_rid, "canInvite": false },
                    { "rootId": carol_rid, "canInvite": false },
                    { "rootId": dave_rid, "canInvite": false },
                ],
            }),
        )
        .await
        .unwrap()["gathering"]["eventId"]
        .as_str()
        .unwrap()
        .to_string();

    wait_until!(8_000, || async {
        let sb = init_state(&bob).await;
        sb["gatherings"].as_array().unwrap().iter().any(|g| g["eventId"] == ev1_id)
    })
    .await;

    bob.dispatch_ipc(
        WindowLabel::MainShell,
        "gathering_invite",
        json!({ "eventId": ev1_id, "invitees": [{ "rootId": carol_rid }] }),
    )
    .await
    .expect("Bob delegated gathering_invite");

    wait_until!(8_000, || async {
        let sc = init_state(&carol).await;
        sc["gatherings"].as_array().unwrap().iter().any(|g| g["eventId"] == ev1_id)
            && sc["gatherings"].as_array().unwrap().iter().any(|g| g["eventId"] == ev2_id)
    })
    .await;

    // Carol RSVPs not_going on ev1 -> ev1 sorts below ev2; Dave sees null venue on ev2
    carol
        .dispatch_ipc(
            WindowLabel::MainShell,
            "gathering_rsvp",
            json!({ "eventId": ev1_id, "status": "not_going" }),
        )
        .await
        .expect("carol not_going");
    let sc_dec = init_state(&carol).await;
    let gs_dec = sc_dec["gatherings"].as_array().unwrap();
    assert!(
        gs_dec.iter().position(|g| g["eventId"] == ev2_id).unwrap()
            < gs_dec.iter().position(|g| g["eventId"] == ev1_id).unwrap()
    );

    let sd_ev = init_state(&dave).await;
    assert!(
        sd_ev["gatherings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["eventId"] == ev2_id && g["exactVenueAddress"].is_null())
    );
    assert!(
        !sd_ev["gatherings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["eventId"] == ev1_id)
    );

    // Carol switches to going -> unlocks exactVenueAddress on ev1!
    carol
        .dispatch_ipc(
            WindowLabel::MainShell,
            "gathering_rsvp",
            json!({ "eventId": ev1_id, "status": "going" }),
        )
        .await
        .expect("carol going");
    wait_until!(8_000, || async {
        init_state(&carol).await["gatherings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| {
                g["eventId"] == ev1_id
                    && g["venueUnlocked"] == true
                    && g["exactVenueAddress"] == "101 Hidden Glade"
            })
    })
    .await;

    // 7. Multi-device recovery -> Alice sees 2 linkedDevices -> device_revoke
    let rec_code = alice
        .dispatch_ipc(WindowLabel::VaultAdmin, "profile_recovery_code_get", json!({}))
        .await
        .expect("profile_recovery_code_get")["recoveryCode"]
        .as_str()
        .unwrap()
        .to_string();

    let alice2_b = ClientServerSpacetimeBackend::connect(
        Arc::clone(&hub),
        &FabricHandle::normalize("@alice2.myc").unwrap(),
    )
    .unwrap();
    let alice2 = SovereignUiRuntime::with_backend(alice2_b).await.unwrap();
    let rest = alice2
        .dispatch_ipc(
            WindowLabel::VaultAdmin,
            "profile_backup_restore",
            json!({ "recoveryCode": rec_code, "deviceLabel": "CS-Phone-2" }),
        )
        .await
        .expect("profile_backup_restore");
    assert_eq!(rest["rootId"], json!(alice_rid));

    let alice2_did = alice2.backend().local_peer_id().into_bytes();
    let alice2_did_hex = hex::encode(alice2_did);
    wait_until!(8_000, || async {
        let sa = init_state(&alice).await;
        sa["linkedDevices"].as_array().is_some_and(|devs| {
            devs.len() == 2
                && devs
                    .iter()
                    .any(|d| d["deviceId"] == alice2_did_hex && d["canRevoke"] == true)
        })
    })
    .await;

    let rev = alice
        .dispatch_ipc(
            WindowLabel::VaultAdmin,
            "device_revoke",
            json!({ "deviceId": alice2_did_hex }),
        )
        .await
        .expect("device_revoke");
    assert!(rev["deviceEpoch"].as_u64().unwrap() >= 2);
    assert!(alice.is_device_revoked(&alice2_did).await);
}

// ===========================================================================
// Test 4: Emergent ISP <-> Sneakernet Bridge (Zero Bridge Config!)
// ===========================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn emergent_isp_to_sneakernet_bridge_zero_config_e2e() {
    let relay_dir = TempVaultDir::new("emergent-relay");
    let alice_dir = TempVaultDir::new("emergent-alice");
    let bob_dir = TempVaultDir::new("emergent-bob");
    let carol_dir = TempVaultDir::new("emergent-carol");

    // 1. HomeRelay on WAN/ISP
    let relay = Box::pin(SovereignUiRuntime::new_relay_in_dir(
        relay_dir.path().to_path_buf(),
        "127.0.0.1:0",
        "@relay.myc",
    ))
    .await
    .expect("HomeRelay");
    relay.live_mesh().set_relay_server_mode(true);
    let rspec = relay.udp_listen_addr().to_string();

    // 2. Alice: ISP/WAN behind strict NAT (RelayOnly via HomeRelay ONLY — 0 BLE)
    let alice = Arc::new(
        Box::pin(SovereignUiRuntime::new_in_dir_with_options(
            alice_dir.path(),
            "127.0.0.1:0",
            "@alice.myc",
        ))
        .await
        .unwrap(),
    );
    alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "mesh_update_endpoints",
            json!({ "relayAddrs": [rspec] }),
        )
        .await
        .unwrap();
    alice.live_mesh().set_simulate_strict_nat_drop_unsolicited(true).await;
    alice.live_mesh().register_with_bridges_and_friends().await;

    // 3. BridgeBob: simultaneously on HomeRelay (ISP) AND BLE L2 proximity (ZERO bridge config!)
    let bridge_bob = Arc::new(
        Box::pin(SovereignUiRuntime::new_in_dir_with_options(
            bob_dir.path(),
            "127.0.0.1:0",
            "@bob.myc",
        ))
        .await
        .unwrap(),
    );
    bridge_bob
        .dispatch_ipc(
            WindowLabel::MainShell,
            "mesh_update_endpoints",
            json!({ "relayAddrs": [rspec] }),
        )
        .await
        .unwrap();
    bridge_bob.live_mesh().set_simulate_strict_nat_drop_unsolicited(true).await;
    bridge_bob.live_mesh().register_with_bridges_and_friends().await;
    let bob_ble_id = bridge_bob.live_mesh().enable_local_ble_bearer().await;

    // 4. Carol: completely airgapped from internet/relay (IP blackout + BLE L2 ONLY!)
    let carol = Arc::new(
        Box::pin(SovereignUiRuntime::new_in_dir_with_options(
            carol_dir.path(),
            "127.0.0.1:0",
            "@carol.myc",
        ))
        .await
        .unwrap(),
    );
    carol
        .dispatch_ipc(
            WindowLabel::MainShell,
            "mesh_update_endpoints",
            json!({ "relayAddrs": [] }),
        )
        .await
        .unwrap();
    let carol_ble_id = carol.live_mesh().enable_local_ble_bearer().await;
    carol.live_mesh().set_simulate_ip_blackout(true);

    // 5. Virtual BLE L2 proximity packet pump between BridgeBob and Carol ONLY
    let ble_pkt_count = Arc::new(AtomicU64::new(0));
    let ble_pump = {
        let bob_mesh = Arc::clone(bridge_bob.live_mesh());
        let carol_mesh = Arc::clone(carol.live_mesh());
        let cnt = Arc::clone(&ble_pkt_count);
        tokio::spawn(async move {
            loop {
                let mut did_work = false;
                for (dst_id, pkt) in bob_mesh.drain_ble_outbound_packets(64) {
                    if dst_id == carol_ble_id {
                        cnt.fetch_add(1, Ordering::Relaxed);
                        carol_mesh.inject_ble_inbound_packet(bob_ble_id, &pkt).await;
                        did_work = true;
                    }
                }
                for (dst_id, pkt) in carol_mesh.drain_ble_outbound_packets(64) {
                    if dst_id == bob_ble_id {
                        cnt.fetch_add(1, Ordering::Relaxed);
                        bob_mesh.inject_ble_inbound_packet(carol_ble_id, &pkt).await;
                        did_work = true;
                    }
                }
                if !did_work {
                    tokio::time::sleep(Duration::from_millis(8)).await;
                }
            }
        })
    };

    // 6. Pair Alice <-> BridgeBob (RelayOnly)
    let alice_mint = alice
        .dispatch_ipc(WindowLabel::MainShell, "pair_ticket_mint", json!({}))
        .await
        .unwrap();
    let mut ab_ticket = LivePairTicket::decode_uri(alice_mint["uri"].as_str().unwrap()).unwrap();
    ab_ticket.udp_addr = "127.0.0.1:9".to_string();
    ab_ticket.candidates.clear();
    ab_ticket.bridges = vec![rspec.clone()];
    alice.live_mesh().register_with_bridges_and_friends().await;
    bridge_bob.live_mesh().register_with_bridges_and_friends().await;
    let alice_pid = alice.transport().local_peer_id();
    let bob_pid = bridge_bob.transport().local_peer_id();
    let carol_pid = carol.transport().local_peer_id();
    let alice_rid = alice.local_root_id().await;
    let bob_rid = bridge_bob.local_root_id().await;
    let carol_rid = carol.local_root_id().await;
    let alice_rid_hex = hex::encode(alice_rid);
    let bob_rid_hex = hex::encode(bob_rid);
    let carol_rid_hex = hex::encode(carol_rid);

    let ab_conn = bridge_bob
        .dispatch_ipc(
            WindowLabel::MainShell,
            "pair_ticket_connect",
            json!({ "uri": ab_ticket.encode_uri().unwrap() }),
        )
        .await
        .expect("Alice <-> BridgeBob RelayOnly pair");
    if ab_conn["status"] == json!("invite_sent") {
        wait_until!(12_000, || async {
            let _ = alice.trigger_consensus_pulse().await;
            let _ = bridge_bob.trigger_consensus_pulse().await;
            let sa = init_state(&alice).await;
            sa["pendingFriendInvites"].as_array().is_some_and(|arr| {
                arr.iter()
                    .any(|i| i["rootId"] == bob_rid_hex && i["direction"] == "inbound")
            })
        })
        .await;
        let acc = alice
            .dispatch_ipc(
                WindowLabel::MainShell,
                "friend_invite_accept",
                json!({ "rootId": bob_rid_hex }),
            )
            .await
            .expect("alice accepts bridge_bob");
        assert_eq!(acc["status"], json!("accepted"));
    }

    wait_until!(12_000, || async {
        let _ = alice.trigger_consensus_pulse().await;
        let _ = bridge_bob.trigger_consensus_pulse().await;
        if !(alice.has_peer_root_in_live_peers(&bob_pid, &bob_rid).await
            && bridge_bob.has_peer_root_in_live_peers(&alice_pid, &alice_rid).await)
        {
            return false;
        }
        let sa = init_state(&alice).await;
        let sb = init_state(&bridge_bob).await;
        sa["peers"]
            .as_object()
            .is_some_and(|m| m.values().any(|p| p["rootId"] == bob_rid_hex && p["isFriend"] == json!(true)))
            && sb["peers"]
                .as_object()
                .is_some_and(|m| m.values().any(|p| p["rootId"] == alice_rid_hex && p["isFriend"] == json!(true)))
    })
    .await;

    // 7. Pair BridgeBob <-> Carol via pure BLE L2 proximity ticket
    let bob_mint = bridge_bob
        .dispatch_ipc(WindowLabel::MainShell, "pair_ticket_mint", json!({}))
        .await
        .unwrap();
    let mut bc_ticket = LivePairTicket::decode_uri(bob_mint["uri"].as_str().unwrap()).unwrap();
    let bob_ble_addr = ble_virtual_socket_addr(bob_ble_id).to_string();
    bc_ticket.udp_addr = bob_ble_addr.clone();
    bc_ticket.candidates = vec![bob_ble_addr];
    bc_ticket.bridges.clear();
    let bc_conn = carol
        .dispatch_ipc(
            WindowLabel::MainShell,
            "pair_ticket_connect",
            json!({ "uri": bc_ticket.encode_uri().unwrap() }),
        )
        .await
        .expect("BridgeBob <-> Carol BLE L2 pair");
    if bc_conn["status"] == json!("invite_sent") {
        wait_until!(12_000, || async {
            let _ = bridge_bob.trigger_consensus_pulse().await;
            let _ = carol.trigger_consensus_pulse().await;
            let sb = init_state(&bridge_bob).await;
            sb["pendingFriendInvites"].as_array().is_some_and(|arr| {
                arr.iter()
                    .any(|i| i["rootId"] == carol_rid_hex && i["direction"] == "inbound")
            })
        })
        .await;
        let acc = bridge_bob
            .dispatch_ipc(
                WindowLabel::MainShell,
                "friend_invite_accept",
                json!({ "rootId": carol_rid_hex }),
            )
            .await
            .expect("bridge_bob accepts carol");
        assert_eq!(acc["status"], json!("accepted"));
    }

    wait_until!(12_000, || async {
        let _ = bridge_bob.trigger_consensus_pulse().await;
        let _ = carol.trigger_consensus_pulse().await;
        if !(bridge_bob.has_peer_root_in_live_peers(&carol_pid, &carol_rid).await
            && carol.has_peer_root_in_live_peers(&bob_pid, &bob_rid).await)
        {
            return false;
        }
        let sb = init_state(&bridge_bob).await;
        let sc = init_state(&carol).await;
        sb["peers"]
            .as_object()
            .is_some_and(|m| m.values().any(|p| p["rootId"] == carol_rid_hex && p["isFriend"] == json!(true)))
            && sc["peers"]
                .as_object()
                .is_some_and(|m| m.values().any(|p| p["rootId"] == bob_rid_hex && p["isFriend"] == json!(true)))
    })
    .await;

    // Verify BridgeBob <-> Carol transport is strictly LinkMedium::ProximityL2
    let bob_to_carol_sa = bridge_bob
        .live_mesh()
        .peer_session_addr(carol_pid)
        .await
        .expect("BridgeBob->Carol session addr");
    let carol_to_bob_sa = carol
        .live_mesh()
        .peer_session_addr(bob_pid)
        .await
        .expect("Carol->Bob session addr");
    assert!(
        LinkMedium::classify(&bob_to_carol_sa, false).is_proximity_l2(),
        "BridgeBob->Carol must use LinkMedium::ProximityL2, got {bob_to_carol_sa}"
    );
    assert!(
        LinkMedium::classify(&carol_to_bob_sa, false).is_proximity_l2(),
        "Carol->BridgeBob must use LinkMedium::ProximityL2, got {carol_to_bob_sa}"
    );

    // Wait for emergent KEM/manifest propagation across HomeRelay <-> BridgeBob <-> BLE <-> Carol
    let _ = bridge_bob.trigger_consensus_pulse().await;
    let _ = alice.trigger_consensus_pulse().await;
    let _ = carol.trigger_consensus_pulse().await;
    wait_until_runtimes_pulsing!(20_000, &[&bridge_bob, &alice, &carol], || async {
        alice.has_known_root_kem_or_manifest(&carol_rid).await
            && carol.has_known_root_kem_or_manifest(&alice_rid).await
    })
    .await;

    // 8. Emergent FOAF propagation: Alice publishes RING_FOAF post on ISP -> Carol receives over BLE!
    let foaf_post_id = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "feed_publish",
            json!({ "body": "ISP-to-BLE emergent FOAF post!", "ring": "RING_FOAF" }),
        )
        .await
        .unwrap()["post"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    wait_until_runtimes_pulsing!(20_000, &[&bridge_bob, &alice, &carol], || async {
        init_state(&carol).await["posts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["id"] == foaf_post_id && p["body"] == "ISP-to-BLE emergent FOAF post!")
    })
    .await;

    // 9. BridgeBob introduces Alice and Carol -> Alice sends cloaked 1:1 DM + edit + delete
    let alice_rid_hex = hex::encode(alice_rid);
    let carol_rid_hex = hex::encode(carol_rid);
    let intro = bridge_bob
        .dispatch_ipc(
            WindowLabel::MainShell,
            "friend_introduce",
            json!({ "peerAId": alice_rid_hex, "peerBId": carol_rid_hex, "note": "ISP<->BLE bridge!" }),
        )
        .await
        .expect("BridgeBob friend_introduce");
    let intro_id = intro["introId"].as_str().unwrap().to_string();

    wait_until_runtimes_pulsing!(20_000, &[&bridge_bob, &alice, &carol], || async {
        init_state(&alice).await["introductions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["id"] == intro_id)
            && init_state(&carol).await["introductions"]
                .as_array()
                .unwrap()
                .iter()
                .any(|i| i["id"] == intro_id)
    })
    .await;

    alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "introduction_accept",
            json!({ "introId": intro_id }),
        )
        .await
        .unwrap();
    carol
        .dispatch_ipc(
            WindowLabel::MainShell,
            "introduction_accept",
            json!({ "introId": intro_id }),
        )
        .await
        .unwrap();

    // Alice sends cloaked 1:1 DM + edited DM + deleted DM -> Carol over BLE -> welded receipt back to Alice!
    let dm_main = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "chat_send",
            json!({ "recipientPeerId": carol_rid_hex, "body": "Cloaked ISP->BLE DM" }),
        )
        .await
        .expect("Alice cloaked DM");
    let dm_ch = dm_main["conversationId"].as_str().unwrap().to_string();
    let dm_main_id = dm_main["message"]["id"].as_str().unwrap().to_string();

    let dm_to_edit = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "chat_send",
            json!({ "conversationId": dm_ch, "body": "Draft before BLE edit" }),
        )
        .await
        .unwrap()["message"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let dm_to_del = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "chat_send",
            json!({ "conversationId": dm_ch, "body": "Will be deleted over BLE" }),
        )
        .await
        .unwrap()["message"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    wait_until_runtimes_pulsing!(25_000, &[&bridge_bob, &alice, &carol], || async {
        let sc = init_state(&carol).await;
        let msgs = sc["chatMessages"].as_array().unwrap();
        msgs.iter().any(|m| m["id"] == dm_main_id && m["body"] == "Cloaked ISP->BLE DM")
            && msgs.iter().any(|m| m["id"] == dm_to_edit)
            && msgs.iter().any(|m| m["id"] == dm_to_del)
    })
    .await;

    tokio::time::sleep(Duration::from_millis(5)).await;
    alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "chat_edit",
            json!({ "messageId": dm_to_edit, "body": "Edited over ISP->BLE!" }),
        )
        .await
        .expect("chat_edit over ISP->BLE");
    alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "chat_delete",
            json!({ "messageId": dm_to_del }),
        )
        .await
        .expect("chat_delete over ISP->BLE");

    wait_until_runtimes_pulsing!(25_000, &[&bridge_bob, &carol, &alice], || async {
        let sc = init_state(&carol).await;
        let sa = init_state(&alice).await;
        let msgs_c = sc["chatMessages"].as_array().unwrap();
        let edited_ok = msgs_c
            .iter()
            .any(|m| m["id"] == dm_to_edit && m["body"] == "Edited over ISP->BLE!");
        let deleted_ok = !msgs_c.iter().any(|m| m["id"] == dm_to_del);
        let receipt_ok = sa["chatMessages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["id"] == dm_main_id && m["receiptStatus"] == "received");
        edited_ok && deleted_ok && receipt_ok
    })
    .await;

    // Strict zero-leakage: BridgeBob saw 0 plaintext DM messages!
    assert!(
        init_state(&bridge_bob).await["chatMessages"]
            .as_array()
            .unwrap()
            .is_empty(),
        "BridgeBob must see 0 plaintext DM messages while bridging ISP <-> BLE"
    );
    assert!(
        ble_pkt_count.load(Ordering::Relaxed) > 0,
        "virtual BLE L2 proximity link must have pumped packets"
    );

    ble_pump.abort();
}
