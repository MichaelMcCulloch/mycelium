// SPDX-License-Identifier: AGPL-3.0-or-later
//! Unified Application-Blind `SpacetimeBackend` Fabric (`mycelium-ui::fabric`).
//!
//! Strictly decouples Layer 7 applications ("what") from transport and
//! persistence mechanics ("how"). Both the P2P UDP mesh backend
//! ([`mesh::MeshSpacetimeBackend`]) and the client-server hub backend
//! ([`client_server::ClientServerSpacetimeBackend`]) implement the exact same
//! [`SpacetimeBackend`] contract with zero application-schema knowledge.

pub mod authz;
pub mod client_server;
pub mod custody_iblt;
pub mod kernel;
pub mod mesh;
pub mod port;
pub mod recovery;
pub(crate) mod self_constellation;
pub mod session_gate;
pub mod trace;
pub mod transfer;
pub(crate) mod tribunal;
pub mod types;

pub use authz::*;
pub use port::*;
pub use recovery::*;
pub use session_gate::*;
pub use trace::*;
pub use transfer::*;
pub use types::*;

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::sync::Arc;
    use std::time::Duration;

    use http::StatusCode;
    use mycelium_data::ScopePolicy;

    use super::client_server::{ClientServerSpacetimeBackend, SpacetimeHubServer};
    use super::mesh::MeshSpacetimeBackend;
    use super::*;

    async fn wait_until<F, Fut>(timeout_ms: u64, mut pred: F)
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = bool>,
    {
        let start = std::time::Instant::now();
        while !pred().await {
            assert!(
                start.elapsed().as_millis() < u128::from(timeout_ms),
                "timed out after {timeout_ms}ms waiting for fabric condition"
            );
            tokio::time::sleep(Duration::from_millis(35)).await;
        }
    }

    async fn pair_backends(a: &Arc<dyn SpacetimeBackend>, b: &Arc<dyn SpacetimeBackend>) {
        let (ticket, _) = b.mint_pair_ticket().await.expect("mint ticket");
        a.connect_pair_ticket(&ticket, PairModeKind::StandingContact)
            .await
            .expect("connect ticket");
        let a_rid = a.local_root_id().await;
        let b_rid = b.local_root_id().await;
        wait_until(8_000, || async {
            let ap = a.presence_snapshot().await;
            let bp = b.presence_snapshot().await;
            ap.contains_key(&b_rid) && bp.contains_key(&a_rid)
        })
        .await;
        let _ = a.trigger_reconciliation_pulse().await;
        let _ = b.trigger_reconciliation_pulse().await;
    }

    async fn run_backend_contract_suite(backends: [Arc<dyn SpacetimeBackend>; 3]) {
        let [alice, bob, carol] = backends;
        let trace_sink = Arc::new(FabricTraceSink::new_enabled(RecordCount::new(4096)));
        alice.attach_trace_sink(Some(Arc::clone(&trace_sink)));
        bob.attach_trace_sink(Some(Arc::clone(&trace_sink)));
        carol.attach_trace_sink(Some(Arc::clone(&trace_sink)));
        assert!(alice.trace_sink().is_some());

        let alice_rid = alice.local_root_id().await;
        let bob_rid = bob.local_root_id().await;
        let carol_rid = carol.local_root_id().await;

        // 1. Topology: Alice <-> BlindBob <-> Carol (Alice and Carol are NOT directly paired)
        pair_backends(&alice, &bob).await;
        pair_backends(&bob, &carol).await;
        let _ = bob.trigger_reconciliation_pulse().await;
        let _ = alice.trigger_reconciliation_pulse().await;
        let _ = carol.trigger_reconciliation_pulse().await;

        // Wait until Alice knows Carol's KEM/manifest on Mesh (no-op fast path on ClientServer).
        if alice.transport_opt().is_some() {
            wait_until(8_000, || async {
                let _ = bob.trigger_reconciliation_pulse().await;
                alice.has_known_root_kem_or_manifest(carol_rid).await
            })
            .await;
        }

        // 2. SelfOnly: stays strictly on Alice
        let self_scope = ScopeId::self_root(alice_rid);
        let self_eid = EntityId::from_raw_bytes(*blake3::hash(b"self-only-eid").as_bytes());
        alice
            .put_record(PutRecordRequest {
                scope_id: self_scope,
                entity_id: self_eid,
                parent_fold: ParentFold::zero(),
                edit_kind: RecordEditKind::Genesis,
                policy: ScopePolicy::SelfOnly,
                payload: OpaqueRecordPayload::from_slice(b"secret-self"),
                custody_targets: Vec::new(),
                extra_direct_peers: Vec::new(),
                custody_ack: CustodyAckTracking::Untracked,
            })
            .await
            .unwrap();

        // 3. Pair(Alice, Bob): Bob gets it, Carol does NOT
        let pair_ab_scope = ScopeId::pair(alice_rid, bob_rid);
        let pair_ab_eid = EntityId::from_raw_bytes(*blake3::hash(b"pair-ab-eid").as_bytes());
        alice
            .put_record(PutRecordRequest {
                scope_id: pair_ab_scope,
                entity_id: pair_ab_eid,
                parent_fold: ParentFold::zero(),
                edit_kind: RecordEditKind::Genesis,
                policy: ScopePolicy::Pair(*alice_rid.as_bytes(), *bob_rid.as_bytes()),
                payload: OpaqueRecordPayload::from_slice(b"dm-alice-bob"),
                custody_targets: Vec::new(),
                extra_direct_peers: Vec::new(),
                custody_ack: CustodyAckTracking::Untracked,
            })
            .await
            .unwrap();
        wait_until(6_000, || async {
            bob.get_record(pair_ab_scope, pair_ab_eid).await.is_some()
        })
        .await;
        assert_eq!(
            bob.get_record(pair_ab_scope, pair_ab_eid)
                .await
                .unwrap()
                .payload
                .as_bytes(),
            b"dm-alice-bob"
        );

        // 4. Pair(Alice, Carol) via custody_targets: Carol gets it, BlindBob NEVER sees it
        let pair_ac_scope = ScopeId::pair(alice_rid, carol_rid);
        let pair_ac_eid = EntityId::from_raw_bytes(*blake3::hash(b"pair-ac-eid").as_bytes());
        alice
            .put_record(PutRecordRequest {
                scope_id: pair_ac_scope,
                entity_id: pair_ac_eid,
                parent_fold: ParentFold::zero(),
                edit_kind: RecordEditKind::Genesis,
                policy: ScopePolicy::Pair(*alice_rid.as_bytes(), *carol_rid.as_bytes()),
                payload: OpaqueRecordPayload::from_slice(b"dm-alice-carol-cloaked"),
                custody_targets: vec![carol_rid],
                extra_direct_peers: Vec::new(),
                custody_ack: CustodyAckTracking::Tracked,
            })
            .await
            .unwrap();
        wait_until(8_000, || async {
            carol.get_record(pair_ac_scope, pair_ac_eid).await.is_some()
                && alice.is_custody_acked(pair_ac_eid).await
        })
        .await;
        assert_eq!(
            carol
                .get_record(pair_ac_scope, pair_ac_eid)
                .await
                .unwrap()
                .payload
                .as_bytes(),
            b"dm-alice-carol-cloaked"
        );
        assert!(bob.get_record(pair_ac_scope, pair_ac_eid).await.is_none());

        // 5. CloseContacts: gated on Alice's close_contact_roots
        let close_scope = ScopeId::feed(alice_rid, FeedRing::new(0x10));
        let close_eid_denied = EntityId::from_raw_bytes(*blake3::hash(b"close-denied").as_bytes());
        alice
            .put_record(PutRecordRequest {
                scope_id: close_scope,
                entity_id: close_eid_denied,
                parent_fold: ParentFold::zero(),
                edit_kind: RecordEditKind::Genesis,
                policy: ScopePolicy::CloseContacts,
                payload: OpaqueRecordPayload::from_slice(b"not-yet-close"),
                custody_targets: Vec::new(),
                extra_direct_peers: Vec::new(),
                custody_ack: CustodyAckTracking::Untracked,
            })
            .await
            .unwrap();
        let _ = alice.trigger_reconciliation_pulse().await;
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert!(bob.get_record(close_scope, close_eid_denied).await.is_none());

        let mut close_set = BTreeSet::new();
        close_set.insert(bob_rid);
        alice
            .update_contact_policy(ContactPolicyState {
                close_contact_roots: close_set,
                ..Default::default()
            })
            .await;
        let close_eid_allowed = EntityId::from_raw_bytes(*blake3::hash(b"close-allowed").as_bytes());
        alice
            .put_record(PutRecordRequest {
                scope_id: close_scope,
                entity_id: close_eid_allowed,
                parent_fold: ParentFold::zero(),
                edit_kind: RecordEditKind::Genesis,
                policy: ScopePolicy::CloseContacts,
                payload: OpaqueRecordPayload::from_slice(b"close-circle-ok"),
                custody_targets: Vec::new(),
                extra_direct_peers: Vec::new(),
                custody_ack: CustodyAckTracking::Untracked,
            })
            .await
            .unwrap();
        wait_until(6_000, || async {
            bob.get_record(close_scope, close_eid_allowed).await.is_some()
        })
        .await;
        assert!(carol.get_record(close_scope, close_eid_denied).await.is_none());
        assert!(carol.get_record(close_scope, close_eid_allowed).await.is_none());

        // 6. Contacts2HopFoaf: put -> edit -> delete propagates Alice -> Bob -> Carol
        let foaf_scope = ScopeId::feed(alice_rid, FeedRing::new(0x02));
        let foaf_eid = EntityId::from_raw_bytes(*blake3::hash(b"foaf-post-1").as_bytes());
        alice
            .put_record(PutRecordRequest {
                scope_id: foaf_scope,
                entity_id: foaf_eid,
                parent_fold: ParentFold::zero(),
                edit_kind: RecordEditKind::Genesis,
                policy: ScopePolicy::Contacts2HopFoaf,
                payload: OpaqueRecordPayload::from_slice(b"foaf-v1"),
                custody_targets: Vec::new(),
                extra_direct_peers: Vec::new(),
                custody_ack: CustodyAckTracking::Untracked,
            })
            .await
            .unwrap();
        wait_until(8_000, || async {
            let _ = bob.trigger_reconciliation_pulse().await;
            carol.get_record(foaf_scope, foaf_eid).await.is_some()
        })
        .await;
        assert_eq!(
            carol
                .get_record(foaf_scope, foaf_eid)
                .await
                .unwrap()
                .payload
                .as_bytes(),
            b"foaf-v1"
        );

        // Edit
        alice
            .put_record(PutRecordRequest {
                scope_id: foaf_scope,
                entity_id: foaf_eid,
                parent_fold: ParentFold::zero(),
                edit_kind: RecordEditKind::Edit,
                policy: ScopePolicy::Contacts2HopFoaf,
                payload: OpaqueRecordPayload::from_slice(b"foaf-v2-edited"),
                custody_targets: Vec::new(),
                extra_direct_peers: Vec::new(),
                custody_ack: CustodyAckTracking::Untracked,
            })
            .await
            .unwrap();
        wait_until(8_000, || async {
            carol
                .get_record(foaf_scope, foaf_eid)
                .await
                .is_some_and(|r| r.payload.as_bytes() == b"foaf-v2-edited" && r.is_edited)
        })
        .await;

        // Delete (tombstone)
        alice
            .delete_record(
                foaf_scope,
                foaf_eid,
                ParentFold::zero(),
                ScopePolicy::Contacts2HopFoaf,
                Vec::new(),
            )
            .await
            .unwrap();
        wait_until(8_000, || async {
            carol
                .get_record(foaf_scope, foaf_eid)
                .await
                .is_some_and(|r| r.is_tombstone && r.payload.is_empty())
        })
        .await;

        // 7. ExplicitRatchetMembers + member revocation
        let explicit_scope = ScopeId::group(
            CapsuleDigest::from_raw_bytes(*b"0123456789abcdef0123456789abcdef"),
            ScopeTier::new(1),
        );
        assert!(
            alice
                .ensure_explicit_ratchet_scope(
                    explicit_scope,
                    vec![alice_rid, carol_rid],
                    Vec::new()
                )
                .await
                .unwrap()
                .is_changed()
        );
        assert!(
            !alice
                .ensure_explicit_ratchet_scope(
                    explicit_scope,
                    vec![alice_rid, carol_rid],
                    Vec::new()
                )
                .await
                .unwrap()
                .is_changed()
        );
        let exp_eid1 = EntityId::from_raw_bytes(*blake3::hash(b"explicit-msg-1").as_bytes());
        alice
            .put_record(PutRecordRequest {
                scope_id: explicit_scope,
                entity_id: exp_eid1,
                parent_fold: ParentFold::zero(),
                edit_kind: RecordEditKind::Genesis,
                policy: ScopePolicy::ExplicitRatchetMembers,
                payload: OpaqueRecordPayload::from_slice(b"vip-secret-1"),
                custody_targets: vec![carol_rid],
                extra_direct_peers: Vec::new(),
                custody_ack: CustodyAckTracking::Untracked,
            })
            .await
            .unwrap();
        wait_until(8_000, || async {
            carol.get_record(explicit_scope, exp_eid1).await.is_some()
        })
        .await;
        assert_eq!(
            carol
                .get_record(explicit_scope, exp_eid1)
                .await
                .unwrap()
                .payload
                .as_bytes(),
            b"vip-secret-1"
        );
        assert!(bob.get_record(explicit_scope, exp_eid1).await.is_none());

        // Revoke Carol from explicit scope -> Carol must NOT receive exp_eid2
        assert!(
            alice
                .ensure_explicit_ratchet_scope(explicit_scope, vec![alice_rid], vec![carol_rid])
                .await
                .unwrap()
                .is_changed()
        );
        let exp_eid2 =
            EntityId::from_raw_bytes(*blake3::hash(b"explicit-msg-2-after-revoke").as_bytes());
        alice
            .put_record(PutRecordRequest {
                scope_id: explicit_scope,
                entity_id: exp_eid2,
                parent_fold: ParentFold::zero(),
                edit_kind: RecordEditKind::Genesis,
                policy: ScopePolicy::ExplicitRatchetMembers,
                payload: OpaqueRecordPayload::from_slice(b"vip-secret-2"),
                custody_targets: Vec::new(),
                extra_direct_peers: Vec::new(),
                custody_ack: CustodyAckTracking::Untracked,
            })
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert!(carol.get_record(explicit_scope, exp_eid2).await.is_none());

        // Final zero-leakage check on BlindBob & Carol
        assert!(bob.get_record(self_scope, self_eid).await.is_none());
        assert!(carol.get_record(self_scope, self_eid).await.is_none());
        assert!(carol.get_record(pair_ab_scope, pair_ab_eid).await.is_none());

        // 8. Blobs & Range Streaming
        let blob_bytes = BlobPlaintext::from_slice(b"hello-mycelium-blob-0123456789abcdef");
        let photo_name = AssetFilename::try_from_str("photo.webp").unwrap();
        let webp_mime = MimeType::try_from_str("image/webp").unwrap();
        let uri = alice.put_blob(&photo_name, &webp_mime, &blob_bytes).unwrap();
        let (bao_root, fname) = uri.parts();
        let full = alice
            .serve_blob_range(bao_root, &fname, &HttpRangeHeader::none())
            .unwrap();
        assert_eq!(full.status, StatusCode::OK);
        assert_eq!(full.body, blob_bytes.as_bytes());
        let partial = alice
            .serve_blob_range(
                bao_root,
                &fname,
                &HttpRangeHeader::try_from_str("bytes=6-13").unwrap(),
            )
            .unwrap();
        assert_eq!(partial.status, StatusCode::PARTIAL_CONTENT);
        assert_eq!(partial.body, b"mycelium");

        // 9. App-state encrypted persistence
        let ns = StateNamespace::try_from_str("agora_prefs").unwrap();
        let state_pt = AppStatePlaintext::from_slice(br#"{"theme":"dark"}"#);
        alice.save_app_state(&ns, &state_pt).await.unwrap();
        assert_eq!(alice.load_app_state(&ns).await.unwrap().as_ref(), Some(&state_pt));

        // 10. SystemControl capsules are completely hidden from list_records()
        assert!(
            alice
                .list_records()
                .await
                .iter()
                .all(|r| r.policy != ScopePolicy::SystemControl)
        );

        // 11. Deterministic Flight-Recorder Trace Audit
        alice.attach_trace_sink(None);
        bob.attach_trace_sink(None);
        carol.attach_trace_sink(None);
        assert!(alice.trace_sink().is_none());
        let trace_events = trace_sink.snapshot();
        assert!(!trace_events.is_empty());
        let report = replay_and_audit_trace(&trace_events).expect("trace audit must be clean");
        assert!(report.is_clean());
        assert!(report.total_records_sealed.get() > 0);
        assert!(report.total_records_admitted.get() > 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn mesh_backend_satisfies_unified_contract_suite_and_system_control_iblt() {
        let ep = EndpointSpec::try_from_str("127.0.0.1:0").unwrap();
        let alice = MeshSpacetimeBackend::new_with_udp(&ep, &FabricHandle::normalize("@alice.myc").unwrap())
            .await
            .unwrap();
        let bob = MeshSpacetimeBackend::new_with_udp(&ep, &FabricHandle::normalize("@bob.myc").unwrap())
            .await
            .unwrap();
        let carol = MeshSpacetimeBackend::new_with_udp(&ep, &FabricHandle::normalize("@carol.myc").unwrap())
            .await
            .unwrap();

        let alice_dyn: Arc<dyn SpacetimeBackend> = alice.clone();
        let bob_dyn: Arc<dyn SpacetimeBackend> = bob.clone();
        let carol_dyn: Arc<dyn SpacetimeBackend> = carol.clone();

        run_backend_contract_suite([alice_dyn.clone(), bob_dyn.clone(), carol_dyn.clone()]).await;

        let bob_pid = bob_dyn.local_peer_id();
        let cells = alice_dyn.peer_rateless_prefix_cells(bob_pid).await;
        assert!(!cells.is_empty());
        let alice_rid = alice_dyn.local_root_id().await;
        let sysctrl_scope = ScopeId::system_control(alice_rid);
        let manifest_eid = EntityId::from_raw_bytes(blake3::derive_key(
            "mycelium-sysctrl-manifest",
            alice_rid.as_bytes(),
        ));
        assert!(alice_dyn.get_capsule(sysctrl_scope, manifest_eid).await.is_some());
        assert!(alice_dyn.get_record(sysctrl_scope, manifest_eid).await.is_none());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn client_server_backend_satisfies_identical_unified_contract_suite() {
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

        run_backend_contract_suite([alice, bob, carol]).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn mesh_backend_encrypted_persistence_survives_restart() {
        let dir = VaultDirPath::create_temp_dir(&TempDirPrefix::try_from_str("persist").unwrap()).unwrap();
        let scope = ScopeId::from_raw_bytes([0xAAu8; 32]);
        let eid = EntityId::from_raw_bytes([0xBBu8; 32]);
        let ep = EndpointSpec::try_from_str("127.0.0.1:0").unwrap();
        let handle = FabricHandle::normalize("@persist.myc").unwrap();
        let ns = StateNamespace::try_from_str("my_ns").unwrap();
        let state_val = AppStatePlaintext::from_slice(b"opaque-app-state");
        let orig_rid = {
            let b = MeshSpacetimeBackend::new_in_dir_with_options(&dir, &ep, &handle)
                .await
                .unwrap();
            b.put_record(PutRecordRequest {
                scope_id: scope,
                entity_id: eid,
                parent_fold: ParentFold::zero(),
                edit_kind: RecordEditKind::Genesis,
                policy: ScopePolicy::SelfOnly,
                payload: OpaqueRecordPayload::from_slice(b"persisted-opaque-payload"),
                custody_targets: Vec::new(),
                extra_direct_peers: Vec::new(),
                custody_ack: CustodyAckTracking::Untracked,
            })
            .await
            .unwrap();
            b.save_app_state(&ns, &state_val).await.unwrap();
            b.flush_pending_persistence().await;
            b.local_root_id().await
        };

        let b2 = MeshSpacetimeBackend::new_in_dir_with_options(&dir, &ep, &handle)
            .await
            .unwrap();
        assert_eq!(b2.local_root_id().await, orig_rid);
        assert_eq!(
            b2.get_record(scope, eid).await.unwrap().payload.as_bytes(),
            b"persisted-opaque-payload"
        );
        assert_eq!(b2.load_app_state(&ns).await.unwrap().as_ref(), Some(&state_val));
        dir.remove_dir_best_effort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn wal_uncompacted_writes_and_persistent_cas_survive_cold_restart_on_both_engines() {
        // Verify zero-copy O(1) Arc<[u8]> sharing on OpaqueRecordPayload
        let p1 = OpaqueRecordPayload::new(b"zero-copy-payload".to_vec());
        let p2 = p1.clone();
        assert!(Arc::ptr_eq(p1.as_arc(), p2.as_arc()));
        assert_eq!(p1.as_slice(), b"zero-copy-payload");
        assert_eq!(p1.len(), 17);
        assert_eq!(&*p1, b"zero-copy-payload");

        let ep = EndpointSpec::try_from_str("127.0.0.1:0").unwrap();
        let handle = FabricHandle::normalize("@wal_restart.myc").unwrap();
        let ns = StateNamespace::try_from_str("wal_ns").unwrap();
        let state_val = AppStatePlaintext::from_slice(b"wal-app-state");
        let scope = ScopeId::from_raw_bytes([0xC1u8; 32]);
        let eid1 = EntityId::from_raw_bytes([0xD1u8; 32]);
        let eid2 = EntityId::from_raw_bytes([0xD2u8; 32]);
        let cas_bytes = vec![0x5Au8; 20_000];

        // 1. MeshSpacetimeBackend: write via WAL WITHOUT calling flush_pending_persistence()
        let mesh_dir =
            VaultDirPath::create_temp_dir(&TempDirPrefix::try_from_str("walmesh").unwrap())
                .unwrap();
        let (mesh_cid, mesh_bao) = {
            let b = MeshSpacetimeBackend::new_in_dir_with_options(&mesh_dir, &ep, &handle)
                .await
                .unwrap();
            b.put_record(PutRecordRequest {
                scope_id: scope,
                entity_id: eid1,
                parent_fold: ParentFold::zero(),
                edit_kind: RecordEditKind::Genesis,
                policy: ScopePolicy::SelfOnly,
                payload: OpaqueRecordPayload::from_slice(b"wal-only-rec-1"),
                custody_targets: Vec::new(),
                extra_direct_peers: Vec::new(),
                custody_ack: CustodyAckTracking::Untracked,
            })
            .await
            .unwrap();
            b.save_app_state(&ns, &state_val).await.unwrap();
            let mime_t = MimeType::try_from_str("image/webp").unwrap();
            let (cid, bao) = b
                .put_cas_blob(&mime_t, &BlobPlaintext::from_slice(&cas_bytes))
                .unwrap();
            // Verify .mycwal exists and has non-header WAL frames
            let wal_len = std::fs::metadata(mesh_dir.as_path().join("local_social_state.mycwal"))
                .unwrap()
                .len();
            assert!(wal_len > mycelium_vault::WAL_FILE_HEADER_BYTES as u64);
            (cid, bao)
        };
        // Cold restart mesh backend and verify WAL replay + subsequent write + CAS reload
        let b2 = MeshSpacetimeBackend::new_in_dir_with_options(&mesh_dir, &ep, &handle)
            .await
            .unwrap();
        assert_eq!(
            b2.get_record(scope, eid1).await.unwrap().payload.as_bytes(),
            b"wal-only-rec-1"
        );
        assert_eq!(b2.load_app_state(&ns).await.unwrap().as_ref(), Some(&state_val));
        // Second write after WAL-replayed restart must advance ratchet cleanly
        b2.put_record(PutRecordRequest {
            scope_id: scope,
            entity_id: eid2,
            parent_fold: ParentFold::zero(),
            edit_kind: RecordEditKind::Genesis,
            policy: ScopePolicy::SelfOnly,
            payload: OpaqueRecordPayload::from_slice(b"wal-only-rec-2"),
            custody_targets: Vec::new(),
            extra_direct_peers: Vec::new(),
            custody_ack: CustodyAckTracking::Untracked,
        })
        .await
        .unwrap();
        assert!(b2.has_cas_blob(mesh_cid));
        let (got_mime, got_bytes, got_bao) = b2.get_cas_blob(mesh_cid).unwrap().unwrap();
        assert_eq!(got_mime.as_str(), "image/webp");
        assert_eq!(got_bytes.as_ref(), cas_bytes.as_slice());
        assert_eq!(got_bao, mesh_bao);
        mesh_dir.remove_dir_best_effort();

        // 2. ClientServerSpacetimeBackend: persistent connect_in_dir WAL + hub_cas_store
        let hub_dir =
            VaultDirPath::create_temp_dir(&TempDirPrefix::try_from_str("walhub").unwrap()).unwrap();
        let hub = SpacetimeHubServer::new();
        let (hub_cid, hub_bao) = {
            let c = ClientServerSpacetimeBackend::connect_in_dir(
                Arc::clone(&hub),
                &hub_dir,
                &handle,
            )
            .unwrap();
            c.put_record(PutRecordRequest {
                scope_id: scope,
                entity_id: eid1,
                parent_fold: ParentFold::zero(),
                edit_kind: RecordEditKind::Genesis,
                policy: ScopePolicy::SelfOnly,
                payload: OpaqueRecordPayload::from_slice(b"hub-wal-rec-1"),
                custody_targets: Vec::new(),
                extra_direct_peers: Vec::new(),
                custody_ack: CustodyAckTracking::Untracked,
            })
            .await
            .unwrap();
            c.save_app_state(&ns, &state_val).await.unwrap();
            let mime_t = MimeType::try_from_str("image/png").unwrap();
            let (cid, bao) = c
                .put_cas_blob(&mime_t, &BlobPlaintext::from_slice(&cas_bytes))
                .unwrap();
            let wal_len = std::fs::metadata(hub_dir.as_path().join("hub_client_state.mycwal"))
                .unwrap()
                .len();
            assert!(wal_len > mycelium_vault::WAL_FILE_HEADER_BYTES as u64);
            (cid, bao)
        };
        let hub2 = SpacetimeHubServer::new();
        let c2 = ClientServerSpacetimeBackend::connect_in_dir(hub2, &hub_dir, &handle).unwrap();
        assert_eq!(
            c2.get_record(scope, eid1).await.unwrap().payload.as_bytes(),
            b"hub-wal-rec-1"
        );
        assert_eq!(c2.load_app_state(&ns).await.unwrap().as_ref(), Some(&state_val));
        assert!(c2.has_cas_blob(hub_cid));
        let (got_mime, got_bytes, got_bao) = c2.get_cas_blob(hub_cid).unwrap().unwrap();
        assert_eq!(got_mime.as_str(), "image/png");
        assert_eq!(got_bytes.as_ref(), cas_bytes.as_slice());
        assert_eq!(got_bao, hub_bao);
        hub_dir.remove_dir_best_effort();
    }
}
