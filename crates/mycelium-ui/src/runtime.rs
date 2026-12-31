// SPDX-License-Identifier: AGPL-3.0-or-later
//! Backend-agnostic Layer 7 Social Application Frontend over `Arc<dyn SpacetimeBackend>`.
//!
//! `SovereignUiRuntime` owns **one** Factorized-6NF Relational-Lattice engine
//! ([`SpacetimeRelStore`]), persistent encrypted content-addressed media (`cas_store`),
//! multi-author admission rules, Micro-DBSP $\mathbb{Z}$-set notification gating, and
//! all 92 IPC handlers. All persistence, scope ratcheting, IBLT anti-entropy, OSC
//! cloaked custody, constellation anchors, four-zone vault lifecycle, and APK quorum
//! live behind [`SpacetimeBackend`] in `crate::fabric`.

#![allow(clippy::too_many_arguments, clippy::type_complexity)]

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, RwLock as StdRwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use mycelium_crypto::pseudonym::LocalPseudonymSeal;
use mycelium_crypto::{
    EcvrfKeypair, JurorDraftTicket, PINNED_STATUTORY_ESP_KEM_EK, PeerId, SUITE03_KEM_WIRE_LEN,
};
use mycelium_data::relational::{
    Cid, EDGE_EVENT, EDGE_MEDIA_CID, REL_WIRE_MAGIC, RelWireFact, RelZDelta, SpacetimeRelStore,
    StoredRelFact, ZSetAccumulator, derive_cas_blob_record_id,
};
use mycelium_data::{
    ScopePolicy, SpacetimeScope, SymbiosomeLedger,
};
use rand::{TryRng, rngs::SysRng};
use serde_json::{Value, json};
use tokio::sync::{Mutex as AsyncMutex, broadcast, mpsc};

use crate::cap_isolation::{VerifiedTauriManifests, verify_embedded_tauri_security_config};
pub(crate) use crate::domain::admission::{
    AdmissionRecordView, AdmissionScopeKind, DomainAdmissionOutcome, PurgedChatFilter,
    authorized_tombstone_owners_for_wire_fact, is_cross_author_tombstone_authorized,
    validate_social_wire_fact_admission,
};
pub(crate) use crate::domain::contacts_view::{
    is_handle_muted, is_peer_muted_in_rel,
};
use crate::domain::contacts_view::{
    ContactJoinRow, DomainPrincipalPresence, collect_active_bilateral_friend_roots_in_domain,
    compute_closeness_impulse_facet_in_rel, is_active_standing_edge, is_close_friend_in_domain,
    is_known_friend_in_domain, is_root_revoked_in_domain, join_contacts_6nf,
    resolve_intro_partner_root_in_rel, resolve_remote_identity_from_store,
};
pub use crate::domain::conversations::{ConversationRecord, derive_conversation_id};
use crate::domain::conversations::{avatar_color_hex_for_seed, short_tag_for_root};
pub(crate) use crate::domain::gatherings::*;
use crate::domain::notifications::{
    NotificationIdentity, NotificationLookup, collect_hydrated_notification_dedupe_keys,
    evaluate_delta_notifications, evaluate_gathering_cancel_notification,
    evaluate_new_friend_notification, fire_notif_zset as domain_fire_notif_zset,
};
pub(crate) use crate::domain::posts::{
    derive_entity_id, hydrate_cas_data_url, hydrate_data_url_opt, hydrate_media_ref,
    parse_reaction_emoji,
};
use crate::domain::posts::initials_for_name;
pub use crate::domain::social_graph::PeerRuntimeRecord;
pub(crate) use crate::domain::social_schema::*;
pub(crate) use crate::domain::tribunal_panel::*;
pub(crate) use crate::domain::tribunal_schema::*;
pub(crate) use crate::domain::visibility::{
    SCOPE_RING_FOAF, SCOPE_RING_FRIENDS, SCOPE_RING_PUBLIC, parse_ring_to_byte,
    ring_byte_to_ui_str, ring_to_scope_policy,
};
use crate::error::UiError;
use crate::fabric::port::{
    ContactPolicyState, FabricEvent, FabricIdentitySnapshot, FabricRecord,
    FabricVaultController, PrincipalPresence, PutRecordRequest, RecordAdmissionDecision,
    RecordAdmissionHook, SpacetimeBackend, evaluate_single_author_admission,
};
use crate::fabric::transfer::{
    AirSharePendingOffer, AirShareReceiveAdvertisement, AirShareSessionManager, BaoTransferEngine,
    BaoTransferProgress, TransferId,
};
use crate::fabric::types::{
    AppStatePlaintext, BaoRoot, BlobPlaintext, CapsuleDigest,
    CustodyAckTracking, DeterministicEpochSeed, DeviceId,
    DisplayName, DisplayNameHint, EntityId, GroupId,
    InboundInviteQuarantine, IndictmentSilentPurge, InvitePsk32, KeyImage32, LocalBoardOptIn,
    MimeType, OpaqueRecordPayload,
    PairModeKind, ParentFold, PersistMode, ProfileImageBytes, ProximityConductanceQ16,
    PurgeDisposition, RecordEditKind, RootId, ScopeId, ScopeTier, StateNamespace,
    VoucherChain,
};
pub(crate) use crate::media_webp::{
    PreparedAttachment, check_no_prohibited_audio, media_kind_from_mime,
};
use crate::mycblob::MycblobStreamer;
use crate::transport::{AirShareInboundEvent, LivePairTicket};
use crate::verified_kernels::{
    INTRO_STATUS_ACCEPTED, INTRO_STATUS_PENDING, INTRO_STATUS_REJECTED, RSVP_STATUS_GOING,
    RSVP_STATUS_MAYBE, authorize_event_peer_sync, should_emit_receipt_advance,
};

pub type FourZoneVaultController = FabricVaultController;

const LOCAL_NOTIF_DEDUPE_NAMESPACE: &str = "mycelium.local.notif_dedupe";

fn local_notif_dedupe_namespace() -> StateNamespace {
    StateNamespace::try_from_str(LOCAL_NOTIF_DEDUPE_NAMESPACE)
        .expect("static notif dedupe namespace must be valid")
}

#[derive(Clone, Debug)]
pub(crate) struct RecordEnvelopeMeta {
    pub(crate) policy: ScopePolicy,
    pub(crate) parent_fold: ParentFold,
    pub(crate) is_edited: bool,
    pub(crate) auth_envelope_56: [u8; 56],
    pub(crate) wire_blake3: [u8; 32],
}

pub(crate) fn derive_record_envelope_meta(rec: &FabricRecord) -> RecordEnvelopeMeta {
    let wire_blake3 = *blake3::hash(rec.payload.as_bytes()).as_bytes();
    let mut h = blake3::Hasher::new_derive_key("mycelium-record-auth-envelope-56-v1");
    h.update(rec.scope_id.as_bytes());
    h.update(rec.entity_id.as_bytes());
    h.update(rec.parent_fold.as_bytes());
    h.update(&rec.hlc.physical.get().to_le_bytes());
    h.update(&rec.hlc.logical.get().to_le_bytes());
    h.update(&[u8::from(rec.is_tombstone), u8::from(rec.is_edited)]);
    h.update(rec.author_root_id.as_bytes());
    h.update(rec.sender_device_id.as_bytes());
    h.update(&wire_blake3);
    let mut auth_envelope_56 = [0u8; 56];
    h.finalize_xof().fill(&mut auth_envelope_56);
    RecordEnvelopeMeta {
        policy: rec.policy.clone(),
        parent_fold: rec.parent_fold,
        is_edited: rec.is_edited,
        auth_envelope_56,
        wire_blake3,
    }
}

fn scope_policy_to_admission_kind(policy: &ScopePolicy) -> AdmissionScopeKind {
    match policy {
        ScopePolicy::SystemControl => AdmissionScopeKind::SystemControl,
        ScopePolicy::ProximityBlindCustody => AdmissionScopeKind::ProximityBlindCustody,
        ScopePolicy::ProximityIsland => AdmissionScopeKind::ProximityIsland,
        ScopePolicy::SelfOnly => AdmissionScopeKind::SelfOnly,
        _ => AdmissionScopeKind::General,
    }
}

fn fabric_record_to_admission_view(rec: &FabricRecord) -> AdmissionRecordView<'_> {
    AdmissionRecordView {
        scope_id: rec.scope_id.into_bytes(),
        entity_id: rec.entity_id.into_bytes(),
        author_root: rec.author_root_id.into_bytes(),
        hlc_ms: rec.hlc.physical.get(),
        hlc_logical: rec.hlc.logical.get(),
        scope_kind: scope_policy_to_admission_kind(&rec.policy),
        is_tombstone: rec.is_tombstone,
        payload: rec.payload.as_bytes(),
    }
}

/// Multi-author Factorized-6NF social admission hook registered on [`SpacetimeBackend`].
struct MyceliumSocialAdmissionHook {
    purged_chats: Arc<StdRwLock<PurgedChatFilter>>,
    local_board_opted_in: Arc<AtomicBool>,
}

impl RecordAdmissionHook for MyceliumSocialAdmissionHook {
    fn validate_inbound(
        &self,
        existing: Option<&FabricRecord>,
        incoming: &FabricRecord,
        local_root_id: RootId,
    ) -> RecordAdmissionDecision {
        let opted_in = self.local_board_opted_in.load(Ordering::Acquire);
        let filter_guard = self.purged_chats.read().ok();
        let outcome = validate_social_wire_fact_admission(
            existing.map(fabric_record_to_admission_view),
            fabric_record_to_admission_view(incoming),
            local_root_id.into_bytes(),
            opted_in,
            filter_guard.as_deref(),
        );
        match outcome {
            DomainAdmissionOutcome::Accept => RecordAdmissionDecision::Accept,
            DomainAdmissionOutcome::Reject => RecordAdmissionDecision::Reject,
            DomainAdmissionOutcome::DelegateSingleAuthor => {
                evaluate_single_author_admission(existing, incoming)
            }
        }
    }
}

pub(crate) struct PrecompiledSonicCache {
    pub(crate) uri: String,
    pub(crate) pcm_le_bytes: Option<Vec<u8>>,
}

pub(crate) const MAX_RETAINED_TERMINAL_AIRSHARE_TRANSFERS: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TransferDirection { Inbound, Outbound }

impl TransferDirection {
    #[inline] #[must_use]
    pub(crate) const fn as_str(self) -> &'static str {
        match self { Self::Inbound => "inbound", Self::Outbound => "outbound" }
    }
}

pub(crate) enum AirShareTransferPhase {
    PendingOffer { offer: Box<AirSharePendingOffer> },
    Streaming {
        accepted_items: Vec<crate::fabric::transfer::BaoOfferItem>,
        task: Option<tokio::task::JoinHandle<()>>,
        offer_ack_waiter: Option<tokio::sync::oneshot::Sender<()>>,
    },
    Completed,
    Declined,
    Failed,
    Cancelled,
}

impl AirShareTransferPhase {
    #[inline] #[must_use]
    pub(crate) const fn is_terminal(&self) -> bool {
        matches!(self, Self::Completed | Self::Declined | Self::Failed | Self::Cancelled)
    }

    #[inline] #[must_use]
    pub(crate) const fn as_str(&self) -> &'static str {
        match self {
            Self::PendingOffer { .. } => "pending_offer",
            Self::Streaming { .. } => "streaming",
            Self::Completed => "completed",
            Self::Declined => "declined",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }

    pub(crate) fn abort_task(&mut self) {
        if let Self::Streaming { ref mut task, ref mut offer_ack_waiter, .. } = *self {
            if let Some(h) = task.take() { h.abort(); }
            let _ = offer_ack_waiter.take();
        }
    }
}

pub(crate) enum ReceiverWindowState {
    Closed,
    Open { adv: AirShareReceiveAdvertisement, beacon_task: Option<tokio::task::JoinHandle<()>> },
}

impl ReceiverWindowState {
    #[inline] #[must_use]
    pub(crate) fn active_adv(&self) -> Option<&AirShareReceiveAdvertisement> {
        match self { Self::Closed => None, Self::Open { adv, .. } => Some(adv) }
    }

    pub(crate) fn close(&mut self) -> Option<[u8; 16]> {
        match std::mem::replace(self, Self::Closed) {
            Self::Closed => None,
            Self::Open { adv, beacon_task } => {
                if let Some(h) = beacon_task { h.abort(); }
                Some(adv.session_id)
            }
        }
    }
}

pub(crate) struct AirShareTransferEntry {
    pub(crate) session_id: [u8; 16],
    pub(crate) direction: TransferDirection,
    pub(crate) phase: AirShareTransferPhase,
    pub(crate) sas_code: String,
    pub(crate) progress: BaoTransferProgress,
    pub(crate) route: Option<AirSharePeerWireRoute>,
    pub(crate) expires_unix_s: u64,
}

impl Drop for AirShareTransferEntry {
    fn drop(&mut self) { self.phase.abort_task(); }
}

pub(crate) struct CompletedAirShareItem {
    pub(crate) transfer_id: TransferId, pub(crate) cid: [u8; 32], pub(crate) title_hint: String,
    pub(crate) mime: String, pub(crate) byte_len: u64, pub(crate) sas_code: String,
    pub(crate) data: zeroize::Zeroizing<Vec<u8>>,
}

#[derive(Clone, Debug)]
pub(crate) struct NearbyAirShareReceiver {
    pub(crate) session_id: [u8; 16], pub(crate) sas_code: String, pub(crate) qr_uri: String, pub(crate) expires_unix_s: u64,
}

#[derive(Clone, Debug)]
pub(crate) struct AirSharePeerWireRoute {
    pub(crate) session_id: [u8; 16], pub(crate) local_blind_tag: [u8; 32],
    pub(crate) direct_addrs: Vec<SocketAddr>, pub(crate) relay_routes: Vec<(SocketAddr, [u8; 32])>,
    pub(crate) direct_verified: bool, pub(crate) direct_tx_sent: bool,
    pub(crate) direct_only_tx_sent: bool, pub(crate) expires_unix_s: u64,
}

pub(crate) struct AirShareRuntimeState {
    pub(crate) manager: AirShareSessionManager, pub(crate) transfer_engine: Arc<BaoTransferEngine>,
    pub(crate) receive_window: ReceiverWindowState, pub(crate) transfers: BTreeMap<TransferId, AirShareTransferEntry>,
    pub(crate) terminal_order: VecDeque<TransferId>, pub(crate) completed_items: VecDeque<CompletedAirShareItem>,
    pub(crate) nearby_receivers: HashMap<[u8; 16], NearbyAirShareReceiver>,
    pub(crate) kem_waiters: HashMap<([u8; 16], [u8; 12]), tokio::sync::oneshot::Sender<Vec<u8>>>,
    pub(crate) pre_wire_rx: Option<mpsc::UnboundedReceiver<AirShareInboundEvent>>,
    pub(crate) rx_listener_task: Option<tokio::task::JoinHandle<()>>,
}

impl Drop for AirShareRuntimeState {
    fn drop(&mut self) {
        if let Some(ref h) = self.rx_listener_task { h.abort(); }
        let _ = self.receive_window.close();
        self.transfers.clear();
    }
}

impl AirShareRuntimeState {
    pub(crate) fn new(pre_wire_rx: Option<mpsc::UnboundedReceiver<AirShareInboundEvent>>) -> Self {
        Self {
            manager: AirShareSessionManager::new(), transfer_engine: Arc::new(BaoTransferEngine::new()),
            receive_window: ReceiverWindowState::Closed, transfers: BTreeMap::new(),
            terminal_order: VecDeque::new(), completed_items: VecDeque::new(),
            nearby_receivers: HashMap::new(), kem_waiters: HashMap::new(), pre_wire_rx, rx_listener_task: None,
        }
    }

    pub(crate) fn mark_transfer_terminal(&mut self, tid: TransferId, terminal_phase: AirShareTransferPhase) -> Option<AirSharePeerWireRoute> {
        let mut removed_route = None;
        if let Some(entry) = self.transfers.get_mut(&tid) {
            entry.phase.abort_task();
            entry.phase = terminal_phase;
            if matches!(entry.phase, AirShareTransferPhase::Declined | AirShareTransferPhase::Failed | AirShareTransferPhase::Cancelled)
                || entry.direction == TransferDirection::Outbound
            {
                removed_route = entry.route.take();
            }
        }
        self.terminal_order.retain(|t| *t != tid);
        self.terminal_order.push_back(tid);
        while self.terminal_order.len() > MAX_RETAINED_TERMINAL_AIRSHARE_TRANSFERS {
            if let Some(evicted) = self.terminal_order.pop_front()
                && self.transfers.get(&evicted).is_some_and(|e| e.phase.is_terminal())
            {
                self.transfers.remove(&evicted);
            }
        }
        removed_route
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ActiveIndictmentRestriction {
    pub(crate) reach_tier: u8,
    pub(crate) expires_at_ms: u64,
    pub(crate) is_permanent: bool,
}

pub(crate) struct SocialState {
    pub(crate) identity: FabricIdentitySnapshot,
    pub(crate) presence: BTreeMap<RootId, PrincipalPresence>,
    pub(crate) now_ms: u64,
    pub(crate) synced_records_revision: u64,

    /// ONE authoritative Factorized-6NF Relational-Lattice store (`EAV`/`AVE`/`VAE`/`TEA` + `cid_refcounts`).
    pub(crate) rel: SpacetimeRelStore,
    /// Lightweight per-record fabric envelope metadata (zero payloads!).
    pub(crate) record_envelopes: HashMap<([u8; 32], [u8; 32]), RecordEnvelopeMeta>,
    /// Custody-acked timestamps keyed by `entity_id`.
    pub(crate) custody_acked_ms: HashMap<[u8; 32], u64>,

    /// Micro-DBSP $\mathbb{Z}$-set single-fire notification accumulator + bounded device-local ring.
    pub(crate) notif_zset: ZSetAccumulator<String>,
    pub(crate) notified_dedupe_ring: VecDeque<String>,
    pub(crate) notif_outbox: Arc<NotificationOutbox>,
    pub(crate) known_bilateral_friend_roots: HashSet<[u8; 32]>,

    pub(crate) active_conversation_id: Option<String>,
    pub(crate) app_in_foreground: bool,
    pub(crate) event_header_states: HashMap<String, u8>,
    pub(crate) ledger: SymbiosomeLedger,
    pub(crate) purged_filter: Arc<StdRwLock<PurgedChatFilter>>,
    pub(crate) local_board_opted_in_flag: Arc<AtomicBool>,
    pub(crate) group_governance_epochs: HashMap<[u8; 32], u64>,
    pub(crate) indicted_restrictions: HashMap<[u8; 32], ActiveIndictmentRestriction>,
    pub(crate) executed_indictment_cases: HashSet<[u8; 32]>,
    pub(crate) slashed_exonerated_cases: HashSet<[u8; 32]>,
    pub(crate) handle_to_roots: HashMap<String, BTreeSet<[u8; 32]>>,
    pub(crate) root_to_handle_key: HashMap<[u8; 32], String>,
    pub(crate) cached_notes_mf: StdRwLock<Option<(u64, Arc<mycelium_trust::BridgingMfSolution>)>>,
    pub(crate) reconcile_induction_mutex: Arc<AsyncMutex<()>>,
}

impl SocialState {
    pub(crate) fn index_root_handle(&mut self, root_id: [u8; 32], raw_handle: &str) {
        if root_id == [0u8; 32] {
            return;
        }
        let key = crate::identity_text::normalize_handle_key(raw_handle);
        if let Some(prev_key) = self.root_to_handle_key.remove(&root_id)
            && let Some(set) = self.handle_to_roots.get_mut(&prev_key)
        {
            set.remove(&root_id);
            if set.is_empty() {
                self.handle_to_roots.remove(&prev_key);
            }
        }
        if !key.is_empty() {
            self.root_to_handle_key.insert(root_id, key.clone());
            self.handle_to_roots.entry(key).or_default().insert(root_id);
        }
    }

    #[must_use]
    pub(crate) fn lookup_roots_by_handle_key(&self, key: &str) -> Option<&BTreeSet<[u8; 32]>> {
        self.handle_to_roots.get(key)
    }
}

enum OutboxState {
    Buffering(VecDeque<String>),
    Live(broadcast::Sender<String>),
}

/// Guarantees zero lost or out-of-order `notification_dispatch` envelopes during cold-boot startup
/// before the host shell calls `subscribe_events` (`SM-38`).
pub(crate) struct NotificationOutbox {
    state: StdMutex<OutboxState>,
}

impl Default for NotificationOutbox {
    fn default() -> Self {
        Self {
            state: StdMutex::new(OutboxState::Buffering(VecDeque::new())),
        }
    }
}

impl NotificationOutbox {
    pub(crate) fn send(&self, events_tx: &broadcast::Sender<String>, payload: String) {
        let Ok(mut guard) = self.state.lock() else {
            let _ = events_tx.send(payload);
            return;
        };
        match &mut *guard {
            OutboxState::Buffering(q) => {
                if events_tx.receiver_count() > 0 {
                    for buffered in q.drain(..) {
                        let _ = events_tx.send(buffered);
                    }
                    let _ = events_tx.send(payload);
                    *guard = OutboxState::Live(events_tx.clone());
                } else {
                    if q.len() >= 256 {
                        q.pop_front();
                    }
                    q.push_back(payload);
                }
            }
            OutboxState::Live(tx) => {
                let _ = tx.send(payload);
            }
        }
    }

    pub(crate) fn subscribe(
        &self,
        events_tx: &broadcast::Sender<String>,
    ) -> broadcast::Receiver<String> {
        let Ok(mut guard) = self.state.lock() else {
            return events_tx.subscribe();
        };
        let rx = events_tx.subscribe();
        if let OutboxState::Buffering(ref mut q) = *guard {
            for buffered in q.drain(..) {
                let _ = events_tx.send(buffered);
            }
            *guard = OutboxState::Live(events_tx.clone());
        }
        rx
    }
}

pub(crate) static TEMP_DIR_COUNTER: AtomicU64 = AtomicU64::new(1);

pub struct SovereignUiRuntime {
    pub(crate) backend: Arc<dyn SpacetimeBackend>,
    pub(crate) social: Arc<AsyncMutex<SocialState>>,
    pub(crate) airshare: Arc<AsyncMutex<AirShareRuntimeState>>,
    pub(crate) events_tx: broadcast::Sender<String>,
    pub(crate) notif_outbox: Arc<NotificationOutbox>,
    pub(crate) manifests: VerifiedTauriManifests,
    pub(crate) sonic_cache: Arc<StdRwLock<PrecompiledSonicCache>>,
    pub(crate) statutory_esp_kem_ek: StdRwLock<[u8; SUITE03_KEM_WIRE_LEN]>,
    pub(crate) persist_mutex: Arc<AsyncMutex<()>>,
    pub(crate) report_submit_mutex: AsyncMutex<()>,
    event_task: tokio::task::JoinHandle<()>,
}

impl Drop for SovereignUiRuntime {
    fn drop(&mut self) {
        self.event_task.abort();
    }
}

impl SovereignUiRuntime {
    /// Primary backend-agnostic constructor for the Layer 7 Social Application Frontend.
    pub async fn with_backend(backend: Arc<dyn SpacetimeBackend>) -> Result<Self, UiError> {
        let manifests = verify_embedded_tauri_security_config()?;
        let mut fabric_rx = backend.subscribe_fabric_events();
        let cold_boot_keys = backend.cold_boot_record_keys();
        let identity = backend.identity_snapshot().await;
        let presence = backend.presence_snapshot().await;
        let now_ms = backend.spacetime_now_ms().await.get().max(now_unix_ms());

        let persisted_dedupe: Vec<String> = backend
            .load_app_state(&local_notif_dedupe_namespace())
            .await?
            .and_then(|raw| ciborium::from_reader(raw.as_bytes()).ok())
            .unwrap_or_default();

        let purged_filter = Arc::new(StdRwLock::new(PurgedChatFilter::default()));
        let local_board_opted_in_flag = Arc::new(AtomicBool::new(true));
        backend
            .set_record_admission_hook(Arc::new(MyceliumSocialAdmissionHook {
                purged_chats: Arc::clone(&purged_filter),
                local_board_opted_in: Arc::clone(&local_board_opted_in_flag),
            }))
            .await;

        let mut notif_zset = ZSetAccumulator::new();
        let mut notified_dedupe_ring = VecDeque::new();
        for k in persisted_dedupe {
            let _ = domain_fire_notif_zset(&mut notif_zset, &mut notified_dedupe_ring, k);
        }

        let mut rel = SpacetimeRelStore::new();
        register_social_schema(&mut rel);

        let notif_outbox = Arc::new(NotificationOutbox::default());
        let reconcile_induction_mutex = Arc::new(AsyncMutex::new(()));
        let local_root_id = identity.local_root_id;
        let ledger_pid = PeerId(identity.local_peer_id.into_bytes());
        let init_handle = identity.handle.as_str().to_string();
        if let Ok(mut pf) = purged_filter.write() {
            pf.known_root_sig_vks.insert(
                local_root_id.into_bytes(),
                identity.suite03_vk.as_bytes().to_vec(),
            );
            for p in presence.values() {
                if *blake3::hash(p.sig_vk.as_bytes()).as_bytes() == p.root_id.into_bytes() {
                    pf.known_root_sig_vks
                        .insert(p.root_id.into_bytes(), p.sig_vk.as_bytes().to_vec());
                }
                if p.revocation.is_revoked() {
                    pf.blocked_or_revoked_roots.insert(p.root_id.into_bytes());
                }
            }
        }
        let mut state = SocialState {
            identity,
            presence,
            now_ms,
            synced_records_revision: 0,
            rel,
            record_envelopes: HashMap::new(),
            custody_acked_ms: HashMap::new(),
            notif_zset,
            notified_dedupe_ring,
            notif_outbox: Arc::clone(&notif_outbox),
            known_bilateral_friend_roots: HashSet::new(),
            active_conversation_id: None,
            app_in_foreground: true,
            event_header_states: HashMap::new(),
            ledger: SymbiosomeLedger::new(ledger_pid),
            purged_filter,
            local_board_opted_in_flag,
            group_governance_epochs: HashMap::new(),
            indicted_restrictions: HashMap::new(),
            executed_indictment_cases: HashSet::new(),
            slashed_exonerated_cases: HashSet::new(),
            handle_to_roots: HashMap::new(),
            root_to_handle_key: HashMap::new(),
            cached_notes_mf: StdRwLock::new(None),
            reconcile_induction_mutex,
        };
        state.index_root_handle(local_root_id.into_bytes(), &init_handle);

        let initial_records_rev = backend.records_revision();
        let mut existing_records = backend.list_records().await;
        existing_records.sort_by_key(|r| (r.hlc.physical.get(), r.hlc.logical.get()));
        let (live_boot_arrivals, cold_records): (Vec<_>, Vec<_>) =
            existing_records.into_iter().partition(|rec| {
                !cold_boot_keys.as_ref().is_none_or(|keys| {
                    keys.contains(&(rec.scope_id, rec.entity_id))
                        || rec.author_root_id == local_root_id
                })
            });
        let (deferred_proximity, immediate_cold): (Vec<_>, Vec<_>) = cold_records
            .into_iter()
            .partition(|rec| rec.policy.is_proximity_only());
        // Pre-seed persisted verdict accounting & group governance epochs from the latest
        // `ATTR_SELF_PREFS` record BEFORE folding `immediate_cold` so HLC-earlier verdict records
        // never double-credit or double-slash reporter standing on cold boot (`SM-22`, `SM-39`).
        let self_prefs_eid = derive_self_prefs_record_id();
        if let Some(latest_prefs) = immediate_cold
            .iter()
            .rev()
            .filter(|r| !r.is_tombstone && r.entity_id.into_bytes() == self_prefs_eid)
            .find_map(|r| {
                let wf = RelWireFact::decode_wire(r.payload.as_bytes()).ok()?;
                (wf.attr == ATTR_SELF_PREFS).then(|| wf.decode_value::<SelfPrefs>().ok())?
            })
        {
            for cid in latest_prefs.accounted_verdict_cases {
                state.executed_indictment_cases.insert(cid);
                state.slashed_exonerated_cases.insert(cid);
            }
            for (gid, ep) in latest_prefs.group_governance_epochs {
                state
                    .group_governance_epochs
                    .entry(gid)
                    .and_modify(|cur| *cur = (*cur).max(ep))
                    .or_insert(ep);
            }
        }
        let (boot_indictment_purges, boot_tier3_slashes) = immediate_cold.into_iter().fold(
            (Vec::new(), Vec::new()),
            |(mut purges, mut slashes), rec| {
                let fx = apply_fabric_record_locked(&mut state, rec, backend.blob_streamer(), true);
                purges.extend(fx.indictment_silent_purges);
                slashes.extend(fx.tier3_slashes);
                (purges, slashes)
            },
        );
        for (accused, chain) in boot_tier3_slashes {
            let _ = backend.apply_tier3_indictment_slash(accused, chain).await;
        }
        for purge in boot_indictment_purges {
            let _ = backend.silent_indictment_purge(purge).await;
        }
        let boot_opted_in = get_self_prefs(&state.rel).local_board_opted_in;
        state
            .local_board_opted_in_flag
            .store(boot_opted_in, Ordering::Release);
        backend
            .set_local_board_opted_in(LocalBoardOptIn::new(boot_opted_in))
            .await;
        if boot_opted_in {
            deferred_proximity
                .into_iter()
                .filter(|rec| rec.policy == ScopePolicy::ProximityIsland)
                .for_each(|rec| {
                    let _ = apply_fabric_record_locked(
                        &mut state,
                        rec,
                        backend.blob_streamer(),
                        true,
                    );
                });
        }
        state.synced_records_revision = initial_records_rev;

        // Pillar 1.2 (6NF single source of truth): seed initial local `ATTR_PROFILE_META`
        // capsule on boot when absent (excluding blind infra relays) so peers always receive
        // our handle & display name via 6NF capsules rather than pre-6NF wire blobs.
        let boot_lrid = state.identity.local_root_id.into_bytes();
        let boot_lpid = *state.identity.local_peer_id.as_bytes();
        let can_author = state
            .identity
            .device_manifest
            .is_device_authorized_for_author_content(&boot_lpid);
        if state
            .rel
            .first_entity_attr_fact(&boot_lrid, ATTR_PROFILE_META)
            .is_none()
            && can_author
        {
            let prof_scope = SpacetimeScope::feed(&boot_lrid, SCOPE_SUBKEY_PROFILE);
            let meta_eid = derive_profile_meta_record_id(&boot_lrid);
            let d = state.identity.display_name.as_str().trim();
            let boot_dn = if d.is_empty() {
                DisplayName::from_handle_fallback(&state.identity.handle)
                    .as_str()
                    .to_string()
            } else {
                d.to_string()
            };
            if let Ok(meta_wf) = build_profile_meta_fact(
                boot_lrid,
                &ProfileMetaFacet {
                    handle: state.identity.handle.as_str().to_string(),
                    display_name: boot_dn,
                    bio: state.identity.bio.as_str().to_string(),
                    profile_revision: state.identity.profile_revision.get().max(1),
                },
            ) && let Ok(encoded) = encode_rel_wire_fact(&meta_wf)
                && let Ok(rec) = backend
                    .put_record_with_persist(
                        PutRecordRequest {
                            scope_id: ScopeId::from_raw_bytes(prof_scope),
                            entity_id: EntityId::from_raw_bytes(meta_eid),
                            parent_fold: ParentFold::zero(),
                            edit_kind: RecordEditKind::Genesis,
                            policy: ScopePolicy::ContactsOrSoftBridge,
                            payload: OpaqueRecordPayload::from_vec(encoded),
                            custody_targets: Vec::new(),
                            extra_direct_peers: Vec::new(),
                            custody_ack: CustodyAckTracking::Untracked,
                        },
                        PersistMode::Batched,
                    )
                    .await
            {
                let _ = apply_fabric_record_locked(&mut state, rec, backend.blob_streamer(), true);
            }
        }
        if state
            .rel
            .first_entity_attr_fact(&boot_lrid, ATTR_PEER_BLIND_VERTEX)
            .is_none()
            && can_author
        {
            let bv = derive_blind_vertex_from_sk(state.identity.suite03_sk.as_bytes());
            let friends_scope = SpacetimeScope::feed(&boot_lrid, SCOPE_RING_FRIENDS);
            if let Ok(bv_wf) = build_peer_blind_vertex_fact(&PeerBlindVertexFacet {
                owner_root: boot_lrid,
                blind_vertex: bv,
            }) && let Ok(encoded) = encode_rel_wire_fact(&bv_wf)
                && let Ok(rec) = backend
                    .put_record_with_persist(
                        PutRecordRequest {
                            scope_id: ScopeId::from_raw_bytes(friends_scope),
                            entity_id: EntityId::from_raw_bytes(
                                derive_peer_blind_vertex_record_id(&boot_lrid),
                            ),
                            parent_fold: ParentFold::zero(),
                            edit_kind: RecordEditKind::Genesis,
                            policy: ScopePolicy::AuthorContacts1Hop,
                            payload: OpaqueRecordPayload::from_vec(encoded),
                            custody_targets: Vec::new(),
                            extra_direct_peers: Vec::new(),
                            custody_ack: CustodyAckTracking::Untracked,
                        },
                        PersistMode::Batched,
                    )
                    .await
            {
                let _ = apply_fabric_record_locked(&mut state, rec, backend.blob_streamer(), true);
            }
        }

        // Hydrate any persisted pre-v1.0.3 standing friend endpoints (`endpoints.mycenc`
        // `LinkLease::Standing` + verified `SignedDeviceManifest` / `ATTR_PROFILE_META`) into
        // canonical 6NF `SelfPeerEdge` records so upgrading from v1.0.2 preserves 100% of the
        // friend list immediately on cold boot (even offline!) and seeds notification dedupe.
        hydrate_persisted_standing_friends_at_boot(&backend, &mut state).await;
        state.synced_records_revision = state.synced_records_revision.max(backend.records_revision());

        // Seed known bilateral friends and already-hydrated targeted records into `notif_zset`
        // so cold restarts NEVER emit catch-up notification storms.
        state.known_bilateral_friend_roots = collect_active_bilateral_friend_roots(&state);
        seed_hydrated_notification_dedupe_keys(&mut state);

        let policy_state = build_contact_policy_state(&state);
        backend.update_contact_policy(policy_state).await;
        backend
            .set_inbound_invite_quarantine(InboundInviteQuarantine::QuarantineUntilAccepted)
            .await;
        if let Some(psk) = get_self_prefs(&state.rel).rotated_invite_psk {
            let _ = backend
                .rotate_standing_invite_psk(InvitePsk32::from_raw_bytes(psk))
                .await;
        }
        let boot_resolved_dn = state
            .rel
            .first_entity_attr_fact(&boot_lrid, ATTR_PROFILE_META)
            .and_then(|f| f.decode_value::<ProfileMetaFacet>().ok())
            .map(|m| m.display_name)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| state.identity.display_name.as_str().to_string());
        if let Some(hint) = DisplayNameHint::from_untrusted_opt(&boot_resolved_dn) {
            backend.set_local_display_name(hint).await;
        }

        let sonic_cache = Arc::new(StdRwLock::new(PrecompiledSonicCache {
            uri: String::new(),
            pcm_le_bytes: None,
        }));

        let (events_tx, _) = broadcast::channel(512);
        let social = Arc::new(AsyncMutex::new(state));
        let pre_airshare_rx = backend.live_mesh_opt().map(|lm| lm.subscribe_airshare_wire());
        let airshare = Arc::new(AsyncMutex::new(AirShareRuntimeState::new(pre_airshare_rx)));
        let persist_mutex = Arc::new(AsyncMutex::new(()));

        for rec in live_boot_arrivals {
            handle_fabric_event(
                &backend,
                &social,
                &events_tx,
                &persist_mutex,
                FabricEvent::RecordIngested { record: rec },
            )
            .await;
        }

        let warm_backend = Arc::clone(&backend);
        let warm_social = Arc::clone(&social);
        let warm_sonic = Arc::clone(&sonic_cache);
        tokio::spawn(async move {
            if let Ok((_, uri)) = warm_backend.mint_pair_ticket().await
                && let Ok(mut cache) = warm_sonic.write()
                && cache.uri.is_empty()
            {
                cache.uri = uri.into_string();
            }
            let _ = top_up_and_reconcile_open_tribunal_panels_with(&warm_backend, &warm_social).await;
        });

        let bg_backend = Arc::clone(&backend);
        let bg_social = Arc::clone(&social);
        let bg_tx = events_tx.clone();
        let bg_persist = Arc::clone(&persist_mutex);
        let event_task = tokio::spawn(async move {
            loop {
                match fabric_rx.recv().await {
                    Ok(ev) => {
                        handle_fabric_event(
                            &bg_backend,
                            &bg_social,
                            &bg_tx,
                            &bg_persist,
                            ev,
                        )
                        .await;
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => {
                        sync_backend_caches_with(
                            &bg_backend,
                            &bg_social,
                            &bg_tx,
                            &bg_persist,
                            true,
                        )
                        .await;
                        emit_wrapped(&bg_tx, "feed_updated", json!({ "source": "fabric_lagged" }));
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        });

        Ok(Self {
            backend,
            social,
            airshare,
            events_tx,
            notif_outbox,
            manifests,
            sonic_cache,
            statutory_esp_kem_ek: StdRwLock::new(PINNED_STATUTORY_ESP_KEM_EK),
            persist_mutex,
            report_submit_mutex: AsyncMutex::new(()),
            event_task,
        })
    }

    pub(crate) async fn publish_cas_blob_to_scope_if_needed(
        &self,
        scope_id: [u8; 32],
        policy: ScopePolicy,
        custody_targets: Vec<RootId>,
        extra_direct_peers: Vec<RootId>,
        mime: &str,
        bytes: &[u8],
    ) -> Result<Cid, UiError> {
        let mime_typed = MimeType::try_from_str(mime)?;
        let (cid_typed, _bao_root) = self
            .backend
            .put_cas_blob(&mime_typed, &BlobPlaintext::from_slice(bytes))?;
        let cid = Cid(cid_typed.into_bytes());
        let blob_eid = cas_blob_record_id(&cid);
        let typed_scope = ScopeId::from_raw_bytes(scope_id);
        let typed_eid = EntityId::from_raw_bytes(blob_eid);
        if self.backend.get_record(typed_scope, typed_eid).await.is_some() {
            return Ok(cid);
        }
        let wf = build_cas_blob_wire_fact(&CasBlobWire {
            cid,
            mime: mime.to_string(),
            bytes: bytes.to_vec(),
        })?;
        let encoded = encode_rel_wire_fact(&wf)?;
        let rec = self
            .commit_record(
                PutRecordRequest {
                    scope_id: typed_scope,
                    entity_id: typed_eid,
                    parent_fold: ParentFold::zero(),
                    edit_kind: RecordEditKind::Genesis,
                    policy,
                    payload: OpaqueRecordPayload::from_vec(encoded),
                    custody_targets,
                    extra_direct_peers,
                    custody_ack: CustodyAckTracking::Untracked,
                },
                PersistMode::Batched,
                true,
            )
            .await?;
        let _ = rec;
        Ok(cid)
    }

    pub(crate) async fn publish_media_cas_if_needed(
        &self,
        scope_id: [u8; 32],
        policy: ScopePolicy,
        custody_targets: Vec<RootId>,
        extra_direct_peers: Vec<RootId>,
        att: &PreparedAttachment,
    ) -> Result<MediaRef, UiError> {
        let cid = self
            .publish_cas_blob_to_scope_if_needed(
                scope_id,
                policy,
                custody_targets,
                extra_direct_peers,
                &att.mime,
                &att.bytes,
            )
            .await?;
        Ok(MediaRef {
            cid,
            mime: att.mime.clone(),
            filename: Some(att.filename.clone()),
            width: None,
            height: None,
            animated: att.animated,
        })
    }

    pub(crate) async fn commit_record(
        &self,
        req: PutRecordRequest,
        mode: PersistMode,
        hydrate_only: bool,
    ) -> Result<FabricRecord, UiError> {
        let rec = self.backend.put_record_with_persist(req, mode).await?;
        let fx = apply_fabric_record_locked(&mut *self.social.lock().await, rec.clone(), self.backend.blob_streamer(), hydrate_only);
        if !fx.self_peer_edges_to_persist.is_empty() {
            let _ = persist_self_peer_edges(&self.backend, &self.social, &self.persist_mutex, fx.self_peer_edges_to_persist).await;
        }
        if !fx.tier3_slashes.is_empty() || !fx.indictment_silent_purges.is_empty() || !fx.member_vouched_group_evictions.is_empty() {
            execute_indictment_side_effects(&self.backend, &self.social, fx.indictment_silent_purges, fx.tier3_slashes, fx.member_vouched_group_evictions).await;
            if fx.policy_dirty { sync_contact_policy_with(&self.backend, &self.social, PersistMode::Immediate).await; }
        }
        Ok(rec)
    }

    pub(crate) async fn commit_record_and_flush(
        &self,
        req: PutRecordRequest,
        mode: PersistMode,
        hydrate_only: bool,
    ) -> Result<FabricRecord, UiError> {
        let rec = self.commit_record(req, mode, hydrate_only).await?;
        self.backend.flush_pending_persistence().await;
        Ok(rec)
    }

    pub(crate) async fn delete_and_apply(
        &self,
        scope_id: ScopeId,
        entity_id: EntityId,
        parent_fold: ParentFold,
        policy: ScopePolicy,
        custody_targets: Vec<RootId>,
    ) -> Result<(), UiError> {
        let rec = self
            .backend
            .delete_record(scope_id, entity_id, parent_fold, policy, custody_targets)
            .await?;
        let cas_purge = apply_fabric_record_locked(
            &mut *self.social.lock().await,
            rec,
            self.backend.blob_streamer(),
            false,
        )
        .cas_records_to_purge;
        if !cas_purge.is_empty() {
            self.backend.purge_local_records(cas_purge, Vec::new()).await;
        }
        Ok(())
    }

    pub(crate) async fn put_self_fact(
        &self,
        record_id: [u8; 32],
        fact: RelWireFact,
        persist: bool,
    ) -> Result<(), UiError> {
        let mode = if persist {
            PersistMode::Immediate
        } else {
            PersistMode::Batched
        };
        put_self_rel_fact_serialized(
            &self.backend,
            &self.social,
            &self.persist_mutex,
            record_id,
            fact,
            mode,
        )
        .await
    }

    #[inline]
    pub(crate) async fn ensure_det_scope(&self, scope_id: ScopeId, writers: Vec<RootId>) {
        ensure_det_scope_with(&self.backend, scope_id, writers).await;
    }

    pub(crate) async fn sync_backend_caches(&self) {
        sync_backend_caches_with(
            &self.backend,
            &self.social,
            &self.events_tx,
            &self.persist_mutex,
            false,
        )
        .await;
    }

    pub(crate) async fn push_contact_policy(&self, mode: PersistMode) {
        sync_contact_policy_with(&self.backend, &self.social, mode).await;
    }

    pub(crate) async fn persist_notif_dedupe_and_flush(&self) {
        persist_notif_dedupe_ring(&self.backend, &self.social, &self.persist_mutex).await;
        self.backend.flush_pending_persistence().await;
    }
}

// ---------------------------------------------------------------------------
// Time, Entity Derivation & Relational Accessor Helpers
// ---------------------------------------------------------------------------

pub(crate) fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
pub(crate) fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}
pub(crate) fn spacetime_now_ms(guard: &SocialState) -> u64 {
    guard.now_ms.max(now_unix_ms())
}
pub(crate) fn spacetime_now_s(guard: &SocialState) -> u64 {
    spacetime_now_ms(guard) / 1000
}
pub(crate) fn random_bytes<const N: usize>() -> Result<[u8; N], UiError> {
    let mut buf = [0u8; N];
    SysRng
        .try_fill_bytes(&mut buf)
        .map_err(|e| UiError::LiveMesh(format!("CSPRNG: {e}")))?;
    Ok(buf)
}
pub(crate) fn emit_wrapped(tx: &broadcast::Sender<String>, event_type: &str, data: Value) {
    let _ = tx.send(json!({ "type": event_type, "data": data }).to_string());
}

#[inline]
pub(crate) async fn ensure_det_scope_with(
    backend: &Arc<dyn SpacetimeBackend>,
    scope_id: ScopeId,
    writers: Vec<RootId>,
) {
    backend
        .ensure_deterministic_scope(
            scope_id,
            DeterministicEpochSeed::from_raw_bytes(*scope_id.as_bytes()),
            writers,
        )
        .await;
}

pub(crate) async fn sync_contact_policy_with(
    backend: &Arc<dyn SpacetimeBackend>,
    social: &Arc<AsyncMutex<SocialState>>,
    mode: PersistMode,
) {
    let presence = backend.presence_snapshot().await;
    let policy = {
        let mut guard = social.lock().await;
        guard.presence = presence;
        build_contact_policy_state(&guard)
    };
    backend.update_contact_policy_with_persist(policy, mode).await;
}

pub(crate) fn active_reach_restriction_for_root(
    guard: &SocialState,
    root_id: &[u8; 32],
) -> (u8, u64) {
    let cached = guard
        .indicted_restrictions
        .get(root_id)
        .map(|r| (r.reach_tier, r.is_permanent, r.expires_at_ms));
    active_reach_restriction_in_rel(&guard.rel, root_id, spacetime_now_ms(guard), cached)
}

pub(crate) fn is_peer_muted(guard: &SocialState, root_id: &[u8; 32], handle: &str) -> bool {
    is_peer_muted_in_rel(&guard.rel, root_id, handle)
}

pub(crate) async fn put_self_rel_fact_serialized(
    backend: &Arc<dyn SpacetimeBackend>,
    social: &Arc<AsyncMutex<SocialState>>,
    persist_mutex: &Arc<AsyncMutex<()>>,
    record_id: [u8; 32],
    fact: RelWireFact,
    mode: PersistMode,
) -> Result<(), UiError> {
    let _lk = persist_mutex.lock().await;
    put_self_rel_fact(backend, social, record_id, fact, mode).await
}

pub(crate) async fn put_self_rel_fact(
    backend: &Arc<dyn SpacetimeBackend>,
    social: &Arc<AsyncMutex<SocialState>>,
    record_id: [u8; 32],
    mut fact: RelWireFact,
    mode: PersistMode,
) -> Result<(), UiError> {
    let lrid = backend.local_root_id().await.into_bytes();
    {
        let guard = social.lock().await;
        preserve_unknown_fields_in_rel(&guard.rel, &mut fact);
    }
    let self_scope = SpacetimeScope::self_root(&lrid);
    let encoded = encode_rel_wire_fact(&fact)?;
    let req = PutRecordRequest {
        scope_id: ScopeId::from_raw_bytes(self_scope),
        entity_id: EntityId::from_raw_bytes(record_id),
        parent_fold: ParentFold::zero(),
        edit_kind: RecordEditKind::Edit,
        policy: ScopePolicy::SelfOnly,
        payload: OpaqueRecordPayload::from_vec(encoded),
        custody_targets: Vec::new(),
        extra_direct_peers: Vec::new(),
        custody_ack: CustodyAckTracking::Untracked,
    };
    let rec = backend.put_record_with_persist(req, mode).await?;
    let mut guard = social.lock().await;
    let _ = apply_fabric_record_locked(&mut guard, rec, backend.blob_streamer(), true);
    Ok(())
}

pub(crate) async fn persist_notif_dedupe_ring(
    backend: &Arc<dyn SpacetimeBackend>,
    social: &Arc<AsyncMutex<SocialState>>,
    persist_mutex: &Arc<AsyncMutex<()>>,
) {
    let cbor_res = {
        let guard = social.lock().await;
        let keys: Vec<String> = guard.notified_dedupe_ring.iter().cloned().collect();
        let mut buf = Vec::new();
        ciborium::into_writer(&keys, &mut buf).map(|()| buf)
    };
    if let Ok(buf) = cbor_res {
        let _lk = persist_mutex.lock().await;
        let _ = backend
            .save_app_state(
                &local_notif_dedupe_namespace(),
                &AppStatePlaintext::from_vec(buf),
            )
            .await;
    }
}

pub(crate) fn principal_presence_to_domain(p: &PrincipalPresence) -> DomainPrincipalPresence {
    let root = p.root_id.into_bytes();
    let dev_ids: Vec<[u8; 32]> = if p.device_ids.is_empty() {
        vec![p.primary_device_id.into_bytes()]
    } else {
        p.device_ids.iter().map(|d| d.into_bytes()).collect()
    };
    DomainPrincipalPresence {
        root_id: root,
        primary_device_id: p.primary_device_id.into_bytes(),
        device_ids: dev_ids,
        udp_addr: p.udp_addr.as_str().to_string(),
        online: p.online.is_online(),
        is_soft_bridge: p.mode.is_soft_bridge(),
        revoked: p.revocation.is_revoked(),
        active_device_count: p.active_device_count.get().max(1),
        active_contact_roots: p
            .active_contact_roots
            .iter()
            .map(|r| r.into_bytes())
            .collect(),
        mbml_ratio_q16: p.mbml_ratio_q16.get(),
        display_name_hint: p.display_name_hint.as_ref().map(|d| d.as_str().to_string()),
    }
}

pub(crate) fn presence_to_domain_map(
    presence: &BTreeMap<RootId, PrincipalPresence>,
) -> BTreeMap<[u8; 32], DomainPrincipalPresence> {
    presence
        .iter()
        .map(|(&rid, p)| (rid.into_bytes(), principal_presence_to_domain(p)))
        .collect()
}

pub(crate) fn join_state_contacts_6nf(guard: &SocialState) -> Vec<ContactJoinRow> {
    let lrid = guard.identity.local_root_id.into_bytes();
    let revoked_roots: HashSet<[u8; 32]> = guard
        .identity
        .device_manifest
        .revoked_device_ids
        .iter()
        .copied()
        .chain(
            guard
                .presence
                .values()
                .filter(|p| p.revocation.is_revoked())
                .map(|p| p.root_id.into_bytes()),
        )
        .collect();
    let domain_presence = presence_to_domain_map(&guard.presence);
    join_contacts_6nf(&guard.rel, &lrid, &revoked_roots, &domain_presence)
}

pub(crate) fn sanitize_standing_ticket_uri(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let Ok(mut ticket) = LivePairTicket::decode_uri(trimmed) else {
        return Some(trimmed.to_string());
    };
    if !ticket.bridges.is_empty() {
        ticket.candidates.clear();
        return ticket.encode_uri().ok().or_else(|| Some(trimmed.to_string()));
    }
    Some(trimmed.to_string())
}

pub(crate) fn collect_active_bilateral_friend_roots(guard: &SocialState) -> HashSet<[u8; 32]> {
    collect_active_bilateral_friend_roots_in_domain(
        guard.identity.local_root_id.as_bytes(),
        &presence_to_domain_map(&guard.presence),
        &guard.rel,
    )
}

pub(crate) fn is_sibling_root(guard: &SocialState, root_id: &[u8; 32]) -> bool {
    *root_id == guard.identity.local_root_id.into_bytes()
}

pub(crate) fn is_root_revoked(guard: &SocialState, root_id: &[u8; 32]) -> bool {
    is_root_revoked_in_domain(
        &guard.identity.device_manifest.revoked_device_ids,
        &presence_to_domain_map(&guard.presence),
        root_id,
    )
}

pub(crate) fn is_known_friend_from_parts(
    identity: &FabricIdentitySnapshot,
    presence: &BTreeMap<RootId, PrincipalPresence>,
    rel: &SpacetimeRelStore,
    root_id: &[u8; 32],
) -> bool {
    is_known_friend_in_domain(
        identity.local_root_id.as_bytes(),
        &identity.device_manifest.revoked_device_ids,
        &presence_to_domain_map(presence),
        rel,
        root_id,
    )
}

pub(crate) fn is_known_friend_root(guard: &SocialState, root_id: &[u8; 32]) -> bool {
    is_known_friend_from_parts(&guard.identity, &guard.presence, &guard.rel, root_id)
}

pub(crate) fn is_close_friend_from_parts(
    lrid: RootId,
    presence: &BTreeMap<RootId, PrincipalPresence>,
    rel: &SpacetimeRelStore,
    now_s: u64,
    root_id: &[u8; 32],
) -> bool {
    is_close_friend_in_domain(
        lrid.as_bytes(),
        &presence_to_domain_map(presence),
        rel,
        now_s,
        root_id,
    )
}

pub(crate) fn is_close_friend_root(guard: &SocialState, root_id: &[u8; 32]) -> bool {
    is_close_friend_from_parts(
        guard.identity.local_root_id,
        &guard.presence,
        &guard.rel,
        spacetime_now_s(guard),
        root_id,
    )
}

pub(crate) fn build_contact_policy_state(guard: &SocialState) -> ContactPolicyState {
    let lrid = guard.identity.local_root_id;
    let mut close_contact_roots = BTreeSet::new();
    close_contact_roots.insert(lrid);
    for (&rid, p) in &guard.presence {
        if !p.revocation.is_revoked()
            && rid != lrid
            && is_known_friend_root(guard, rid.as_bytes())
            && is_close_friend_root(guard, rid.as_bytes())
        {
            close_contact_roots.insert(rid);
        }
    }
    let mut soft_bridge_roots = BTreeSet::new();
    let mut blocked_roots = BTreeSet::new();
    for (peer_root, edge) in all_self_peer_edges(&guard.rel) {
        if is_active_standing_edge(&edge)
            && peer_root != lrid.into_bytes()
            && is_close_friend_root(guard, &peer_root)
        {
            close_contact_roots.insert(RootId::from_raw_bytes(peer_root));
        }
        if (edge.is_soft_followed()
            || edge.is_pending_inbound_invite()
            || edge.is_pending_outbound_invite())
            && !edge.is_intro_accepted()
        {
            soft_bridge_roots.insert(RootId::from_raw_bytes(peer_root));
        }
        if edge.is_blocked() {
            blocked_roots.insert(RootId::from_raw_bytes(peer_root));
            for &dev in edge.blocked_devices() {
                blocked_roots.insert(RootId::from_raw_bytes(dev));
            }
        }
    }
    for (&rid, p) in &guard.presence {
        if p.mode.is_soft_bridge()
            && !get_self_peer_edge(&guard.rel, rid.as_bytes()).is_intro_accepted()
        {
            soft_bridge_roots.insert(rid);
        }
    }
    let lrid_bytes = lrid.into_bytes();
    for f in guard.rel.attr_facts(ATTR_INTRODUCTION) {
        if !f.is_tombstone
            && let Ok(intro) = f.decode_value::<IntroductionFacet>()
            && intro.status_code != INTRO_STATUS_ACCEPTED
        {
            let other_opt = if intro.party_a_root == lrid_bytes {
                Some(intro.party_b_root)
            } else if intro.party_b_root == lrid_bytes {
                Some(intro.party_a_root)
            } else {
                None
            };
            if let Some(other_root) = other_opt
                && other_root != lrid_bytes
                && !is_active_standing_edge(&get_self_peer_edge(&guard.rel, &other_root))
            {
                soft_bridge_roots.insert(RootId::from_raw_bytes(other_root));
            }
        }
    }
    let now_ms = spacetime_now_ms(guard);
    let mut revoked_roots = HashSet::new();
    for (&accused, &r) in &guard.indicted_restrictions {
        if accused != lrid.into_bytes()
            && r.reach_tier >= 3
            && (r.is_permanent || r.expires_at_ms > now_ms)
        {
            revoked_roots.insert(RootId::from_raw_bytes(accused));
        }
    }
    for f in guard.rel.attr_facts(ATTR_INDICTMENT_CERT) {
        if !f.is_tombstone
            && let Ok(ic) = f.decode_value::<IndictmentCertFacet>()
            && ic.cert.accused_peer_id.0 != lrid.into_bytes()
            && ic.cert.reach_tier.code() >= 3
            && (ic.is_permanent || ic.expires_at_ms > now_ms)
        {
            revoked_roots.insert(RootId::from_raw_bytes(ic.cert.accused_peer_id.0));
        }
    }
    ContactPolicyState {
        close_contact_roots,
        soft_bridge_roots,
        blocked_roots,
        revoked_roots,
    }
}

pub(crate) fn compute_closeness_impulse_facet(
    guard: &SocialState,
    peer_root_id: &[u8; 32],
    is_outbound: bool,
    impulse_q16: u64,
) -> Option<SelfPeerClosenessFacet> {
    compute_closeness_impulse_facet_in_rel(
        guard.identity.local_root_id.as_bytes(),
        &guard.rel,
        spacetime_now_s(guard),
        peer_root_id,
        is_outbound,
        impulse_q16,
    )
}

pub(crate) fn compute_effective_rsvp_for_root_fast(
    guard: &SocialState,
    event_id: &[u8; 32],
    ev: &EventAnchor,
    root_id: &[u8; 32],
) -> u8 {
    evaluate_effective_rsvp_in_rel(
        &guard.rel,
        ScopeId::local_board().into_bytes(),
        event_id,
        ev,
        root_id,
        spacetime_now_ms(guard),
    )
}

pub(crate) fn is_peer_authorized_for_event(
    guard: &SocialState,
    event_id: &[u8; 32],
    peer_root_id: &[u8; 32],
) -> bool {
    if is_sibling_root(guard, peer_root_id) {
        return true;
    }
    let Some((_, ev)) = get_event_anchor(&guard.rel, event_id) else {
        return false;
    };
    let lrid = guard.identity.local_root_id.into_bytes();
    if let Some(gid) = ev.parent_group {
        let local_ok = ev.host_root == lrid || is_active_group_member(&guard.rel, &gid, &lrid);
        let peer_ok =
            ev.host_root == *peer_root_id || is_active_group_member(&guard.rel, &gid, peer_root_id);
        return authorize_event_peer_sync(local_ok, peer_ok);
    }
    if ev.is_local_island {
        return authorize_event_peer_sync(get_self_prefs(&guard.rel).local_board_opted_in, true);
    }
    let local_ok = ev.host_root == lrid || ev.invited_roots.contains(&lrid);
    let peer_ok = ev.host_root == *peer_root_id || ev.invited_roots.contains(peer_root_id);
    authorize_event_peer_sync(local_ok, peer_ok)
}

pub(crate) fn find_host_exact_venue(guard: &SocialState, event_id: &[u8; 32]) -> Option<String> {
    find_host_exact_venue_in_rel(&guard.rel, event_id)
}

pub(crate) fn find_missing_tier1_venue_grants_locked(
    guard: &SocialState,
) -> Vec<([u8; 32], [u8; 32], String)> {
    let lrid = guard.identity.local_root_id.into_bytes();
    let mut missing = Vec::new();
    for ev_fact in guard.rel.reverse_fk_facts(
        &lrid,
        mycelium_data::relational::EDGE_AUTHOR,
        Some(ATTR_EVENT_ANCHOR),
    ) {
        let event_id = ev_fact.primary_entity;
        let Some(addr) = find_host_exact_venue(guard, &event_id) else {
            continue;
        };
        let Ok(ev) = ev_fact.decode_value::<EventAnchor>() else {
            continue;
        };
        if ev.host_root != lrid {
            continue;
        }
        let candidates: BTreeSet<[u8; 32]> = ev
            .invited_roots
            .iter()
            .copied()
            .chain(std::iter::once(lrid))
            .chain(
                guard
                    .rel
                    .reverse_fk_facts(&event_id, EDGE_EVENT, Some(ATTR_EVENT_RSVP))
                    .into_iter()
                    .map(|f| f.author_root),
            )
            .collect();
        let veid = derive_event_venue_record_id(&event_id);
        for guest_root in candidates {
            if compute_effective_rsvp_for_root_fast(guard, &event_id, &ev, &guest_root)
                != RSVP_STATUS_GOING
            {
                continue;
            }
            let grant_scope = derive_venue_grant_scope(&event_id, &guest_root);
            let (min_r, max_r) = sorted_root_pair(lrid, guest_root);
            let expected_policy = ScopePolicy::Pair(min_r, max_r);
            let already_granted = guard
                .rel
                .get_record(&grant_scope, &veid)
                .filter(|f| !f.is_tombstone && f.author_root == lrid)
                .zip(guard.record_envelopes.get(&(grant_scope, veid)))
                .is_some_and(|(f, env)| {
                    env.policy == expected_policy
                        && f.decode_value::<EventVenueFacet>()
                            .is_ok_and(|v| v.exact_venue_address == addr)
                });
            if !already_granted {
                missing.push((event_id, guest_root, addr.clone()));
            }
        }
    }
    missing
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn grant_tier1_venue_for_guest_with(
    backend: &Arc<dyn SpacetimeBackend>,
    social: &Arc<AsyncMutex<SocialState>>,
    local_root_id: [u8; 32],
    event_id: [u8; 32],
    guest_root: [u8; 32],
    exact_venue_address: String,
    mode: PersistMode,
) -> bool {
    let grant_scope = ScopeId::from_raw_bytes(derive_venue_grant_scope(&event_id, &guest_root));
    let (min_r, max_r) = sorted_root_pair(local_root_id, guest_root);
    let writers = if guest_root == local_root_id {
        vec![RootId::from_raw_bytes(local_root_id)]
    } else {
        vec![RootId::from_raw_bytes(min_r), RootId::from_raw_bytes(max_r)]
    };
    ensure_det_scope_with(backend, grant_scope, writers).await;
    let veid = EntityId::from_raw_bytes(derive_event_venue_record_id(&event_id));
    let Ok(wf) = build_event_venue_fact(event_id, &EventVenueFacet { exact_venue_address }) else {
        return false;
    };
    let Ok(payload) = encode_rel_wire_fact(&wf) else {
        return false;
    };
    let custody_targets = if guest_root == local_root_id {
        Vec::new()
    } else {
        vec![RootId::from_raw_bytes(guest_root)]
    };
    let extra_direct_peers = custody_targets.clone();
    let req = PutRecordRequest {
        scope_id: grant_scope,
        entity_id: veid,
        parent_fold: ParentFold::zero(),
        edit_kind: RecordEditKind::Edit,
        policy: ScopePolicy::Pair(min_r, max_r),
        payload: OpaqueRecordPayload::from_vec(payload),
        custody_targets,
        extra_direct_peers,
        custody_ack: CustodyAckTracking::Untracked,
    };
    if let Ok(rec) = backend.put_record_with_persist(req, mode).await {
        let mut guard = social.lock().await;
        let _ = apply_fabric_record_locked(&mut guard, rec, backend.blob_streamer(), true);
        true
    } else {
        false
    }
}

pub(crate) async fn reconcile_missing_tier1_venue_grants_with(
    backend: &Arc<dyn SpacetimeBackend>,
    social: &Arc<AsyncMutex<SocialState>>,
    persist_once_at_end: bool,
) -> bool {
    let (lrid, missing) = {
        let guard = social.lock().await;
        (guard.identity.local_root_id.into_bytes(), find_missing_tier1_venue_grants_locked(&guard))
    };
    if missing.is_empty() {
        return false;
    }
    let mut granted_any = false;
    for (event_id, guest_root, addr) in missing {
        granted_any |= grant_tier1_venue_for_guest_with(
            backend, social, lrid, event_id, guest_root, addr, PersistMode::Batched,
        ).await;
    }
    if granted_any && persist_once_at_end {
        backend.flush_pending_persistence().await;
    }
    granted_any
}

async fn hydrate_persisted_standing_friends_at_boot(
    backend: &Arc<dyn SpacetimeBackend>,
    state: &mut SocialState,
) {
    let seeds = backend.persisted_standing_friend_seeds().await;
    if seeds.is_empty() {
        return;
    }
    let lrid_typed = state.identity.local_root_id;
    let lrid = lrid_typed.into_bytes();
    let self_scope = ScopeId::self_root(lrid_typed);

    let mut pending_request_roots: HashSet<[u8; 32]> = HashSet::new();
    for f in state.rel.attr_facts(ATTR_FRIENDSHIP_DISSOLUTION) {
        if !f.is_tombstone
            && let Ok(fs) = f.decode_value::<FriendshipDissolutionFacet>()
            && fs.request_pending
            && !fs.dissolved
        {
            if fs.initiator_root == lrid {
                pending_request_roots.insert(fs.target_root);
            } else if fs.target_root == lrid {
                pending_request_roots.insert(fs.initiator_root);
            }
        }
    }
    let mut intro_status_by_root: HashMap<[u8; 32], (bool, bool)> = HashMap::new();
    for f in state.rel.attr_facts(ATTR_INTRODUCTION) {
        if !f.is_tombstone
            && let Ok(intro) = f.decode_value::<IntroductionFacet>()
        {
            let other_opt = if intro.party_a_root == lrid {
                Some(intro.party_b_root)
            } else if intro.party_b_root == lrid {
                Some(intro.party_a_root)
            } else {
                None
            };
            if let Some(other) = other_opt
                && other != lrid
            {
                let entry = intro_status_by_root.entry(other).or_insert((false, false));
                if intro.status_code == INTRO_STATUS_ACCEPTED {
                    entry.0 = true;
                } else {
                    entry.1 = true;
                }
            }
        }
    }

    let mut wrote_any = false;
    for seed in seeds {
        let dev_bytes = seed.device_id.into_bytes();
        let resolved_rid = seed
            .root_id
            .map(RootId::into_bytes)
            .or_else(|| {
                seed.handle.as_ref().and_then(|sh| {
                    let key = crate::identity_text::normalize_handle_key(sh.as_str());
                    let cands: Vec<[u8; 32]> = state
                        .lookup_roots_by_handle_key(&key)?
                        .iter()
                        .copied()
                        .filter(|r| *r != lrid && *r != [0u8; 32])
                        .collect();
                    (cands.len() == 1).then(|| cands[0])
                })
            })
            .or((dev_bytes != [0u8; 32] && dev_bytes != lrid).then_some(dev_bytes));
        let Some(rid) = resolved_rid else {
            continue;
        };
        if rid == [0u8; 32]
            || rid == lrid
            || pending_request_roots.contains(&rid)
            || intro_status_by_root
                .get(&rid)
                .is_some_and(|&(has_acc, has_unacc)| !has_acc && has_unacc)
            || is_peer_blocked(&state.rel, &rid)
            || has_active_inbound_pair_no_contact(&state.rel, &lrid, &rid)
        {
            continue;
        }
        let mut edge = get_self_peer_edge(&state.rel, &rid);
        if edge.is_quarantined_or_non_standing() {
            continue;
        }
        let clean_uri = seed
            .ticket_uri
            .as_ref()
            .and_then(|u| sanitize_standing_ticket_uri(u.as_str()));
        let mut changed = edge.transition_to_standing(None);
        if dev_bytes != [0u8; 32] && edge.primary_device_hint.is_none() {
            edge.primary_device_hint = Some(dev_bytes);
            changed = true;
        }
        if edge.set_ticket_hint_if_none(clean_uri) {
            changed = true;
        }
        if edge.handle_hint.is_none()
            && let Some(ref sh) = seed.handle
            && !sh.as_str().trim().is_empty()
        {
            edge.handle_hint = Some(sh.as_str().to_string());
            changed = true;
        }
        if edge.display_name_hint.is_none()
            && let Some(ref dn) = seed.display_name_hint
            && !dn.as_str().trim().is_empty()
        {
            edge.display_name_hint = Some(dn.as_str().to_string());
            changed = true;
        }
        if !changed {
            continue;
        }
        if let Ok(wf) = build_self_peer_edge_fact_in_rel(&state.rel, rid, &edge)
            && let Ok(encoded) = encode_rel_wire_fact(&wf)
            && let Ok(rec) = backend
                .put_record_with_persist(
                    PutRecordRequest {
                        scope_id: self_scope,
                        entity_id: EntityId::from_raw_bytes(derive_self_peer_edge_record_id(&rid)),
                        parent_fold: ParentFold::zero(),
                        edit_kind: RecordEditKind::Edit,
                        policy: ScopePolicy::SelfOnly,
                        payload: OpaqueRecordPayload::from_vec(encoded),
                        custody_targets: Vec::new(),
                        extra_direct_peers: Vec::new(),
                        custody_ack: CustodyAckTracking::Untracked,
                    },
                    PersistMode::Batched,
                )
                .await
        {
            let _ = apply_fabric_record_locked(state, rec, backend.blob_streamer(), true);
            wrote_any = true;
        }
    }
    if wrote_any {
        state.synced_records_revision = state.synced_records_revision.max(backend.records_revision());
        backend.flush_pending_persistence().await;
    }
}

async fn put_group_fact_and_apply(
    backend: &Arc<dyn SpacetimeBackend>,
    social: &Arc<AsyncMutex<SocialState>>,
    group_scope: ScopeId,
    entity_id: [u8; 32],
    wf: &RelWireFact,
    custody_targets: &[RootId],
    custody_ack: CustodyAckTracking,
    mode: PersistMode,
) -> bool {
    let Ok(encoded) = encode_rel_wire_fact(wf) else { return false; };
    let req = PutRecordRequest {
        scope_id: group_scope,
        entity_id: EntityId::from_raw_bytes(entity_id),
        parent_fold: ParentFold::zero(),
        edit_kind: RecordEditKind::Edit,
        policy: ScopePolicy::ExplicitRatchetMembers,
        payload: OpaqueRecordPayload::from_vec(encoded),
        custody_targets: custody_targets.to_vec(),
        extra_direct_peers: custody_targets.to_vec(),
        custody_ack,
    };
    match backend.put_record_with_persist(req, mode).await {
        Ok(rec) => {
            let mut g = social.lock().await;
            let _ = apply_fabric_record_locked(&mut g, rec, backend.blob_streamer(), false);
            true
        }
        Err(_) => false,
    }
}

#[must_use]
fn is_unreconciled_accepted_group_induction(
    guard: &SocialState,
    lrid: &[u8; 32],
    fact: &StoredRelFact,
    ind: &GroupInductionFacet,
) -> bool {
    is_unreconciled_accepted_group_induction_in_rel(
        &guard.rel,
        lrid,
        active_reach_restriction_for_root(guard, lrid).0,
        fact,
        ind,
        |cand| guard.presence.get(&RootId::from_raw_bytes(cand)).is_some_and(|p| p.revocation.is_revoked()),
        |cand| active_reach_restriction_for_root(guard, &cand).0,
    )
}

#[must_use]
pub(crate) fn has_unreconciled_accepted_group_inductions(guard: &SocialState, lrid: &[u8; 32]) -> bool {
    active_reach_restriction_for_root(guard, lrid).0 < 2
        && guard.rel.attr_facts(ATTR_GROUP_INDUCTION).into_iter().any(|f| {
            !f.is_tombstone && f.decode_value::<GroupInductionFacet>().is_ok_and(|ind| is_unreconciled_accepted_group_induction(guard, lrid, f, &ind))
        })
}

/// Automatically admits accepted pairwise `ATTR_GROUP_INDUCTION` offers into the group's
/// `ExplicitRatchetMembers` TreeKEM scope, re-commits group metadata & active member roster,
/// and propagates every active Group Event (`ev.parent_group == Some(group_id)`) to late joiners.
pub(crate) async fn reconcile_accepted_group_inductions_with(
    backend: &Arc<dyn SpacetimeBackend>,
    social: &Arc<AsyncMutex<SocialState>>,
    mode: PersistMode,
) -> bool {
    let reconcile_gate = Arc::clone(&social.lock().await.reconcile_induction_mutex);
    let _reconcile_guard = reconcile_gate.lock().await;

    let (lrid, now_s, sk_bytes, pending_list) = {
        let guard = social.lock().await;
        let (lrid, now_s) = (guard.identity.local_root_id.into_bytes(), spacetime_now_s(&guard));
        let sk_bytes = guard.identity.suite03_sk.as_bytes().to_vec();
        let pending = collect_pending_group_induction_admissions_in_rel(
            &guard.rel,
            lrid,
            active_reach_restriction_for_root(&guard, &lrid).0,
            |cand| guard.presence.get(&RootId::from_raw_bytes(cand)).is_some_and(|p| p.revocation.is_revoked()),
            |cand| active_reach_restriction_for_root(&guard, &cand).0,
        );
        (lrid, now_s, sk_bytes, pending)
    };

    if pending_list.is_empty() { return false; }

    let mut reconciled_any = false;
    for item in pending_list {
        let (group_id, candidate_root) = (item.induction.group_id, item.induction.candidate_root);
        let group_scope = ScopeId::from_group_id(GroupId(group_id), ScopeTier::ZERO);

        let fresh_existing_members = {
            let guard = social.lock().await;
            if is_active_group_member(&guard.rel, &group_id, &candidate_root) { continue; }
            get_active_group_members(&guard.rel, &group_id)
        };

        let all_members: Vec<[u8; 32]> = fresh_existing_members.iter().map(|m| m.member_root)
            .chain([lrid, candidate_root]).collect::<BTreeSet<_>>().into_iter().collect();
        let typed_members: Vec<RootId> = all_members.iter().copied().map(RootId::from_raw_bytes).collect();
        if backend.ensure_explicit_ratchet_scope(group_scope, typed_members, Vec::new()).await.is_err() {
            continue;
        }
        let custody_targets: Vec<RootId> = all_members.iter().copied()
            .filter(|&r| r != lrid).map(RootId::from_raw_bytes).collect();

        if let Ok(anchor_wf) = build_group_anchor_fact(group_id, &item.anchor) {
            let _ = put_group_fact_and_apply(
                backend, social, group_scope, group_id, &anchor_wf, &custody_targets, CustodyAckTracking::Untracked, mode,
            ).await;
        }
        for em in fresh_existing_members.iter().filter(|em| em.member_root != candidate_root) {
            if let Ok(em_wf) = build_group_member_fact(em) {
                let _ = put_group_fact_and_apply(
                    backend, social, group_scope, group_member_entity_id(group_id, em.member_root),
                    &em_wf, &custody_targets, CustodyAckTracking::Untracked, mode,
                ).await;
            }
        }

        let assigned_role = match item.induction.role { GroupRole::Founder => GroupRole::Member, other => other };
        let max_depth = match item.anchor.join_policy {
            GroupJoinPolicy::MemberVouched { max_delegation_depth } => max_delegation_depth,
            _ => 0,
        };
        let still_admissible = {
            let guard = social.lock().await;
            if is_active_group_member(&guard.rel, &group_id, &candidate_root)
                || is_peer_blocked(&guard.rel, &candidate_root)
                || has_active_inbound_pair_no_contact(&guard.rel, &lrid, &candidate_root)
                || guard
                    .presence
                    .get(&RootId::from_raw_bytes(candidate_root))
                    .is_some_and(|p| p.revocation.is_revoked())
            {
                false
            } else if let Some((_, cur_anchor)) = get_group_anchor(&guard.rel, &group_id)
                && let Some(cur_role) = get_group_member_role(&guard.rel, &group_id, &lrid)
            {
                let cur_members = get_active_group_members(&guard.rel, &group_id);
                if assigned_role == GroupRole::Steward {
                    cur_role.is_steward_or_founder()
                } else {
                    can_member_invite_or_vouch(&cur_anchor, &cur_members, lrid, cur_role)
                }
            } else {
                false
            }
        };
        if !still_admissible {
            continue;
        }
        let Ok(grant_cbor) = issue_group_cap_grant_cbor(
            item.anchor.founder_root, group_id, lrid, candidate_root, max_depth, now_s + 365 * 86_400, &sk_bytes,
        ) else { continue; };
        let member_facet = GroupMemberFacet {
            group_id, member_root: candidate_root, role: assigned_role,
            vouched_by_root: lrid, active: true, cap_grant_cbor: grant_cbor,
        };
        let Ok(gm_wf) = build_group_member_fact(&member_facet) else { continue; };
        if !put_group_fact_and_apply(
            backend, social, group_scope, group_member_entity_id(group_id, candidate_root),
            &gm_wf, &custody_targets, CustodyAckTracking::Tracked, mode,
        ).await {
            continue;
        }

        if item.anchor.chat_enabled {
            let gscope_bytes = group_scope.into_bytes();
            let meta = ChannelMetaFacet {
                channel_id: format!("grp:{}", hex::encode(group_id)),
                kind: ChannelKind::Group(group_id),
                title: Some(item.anchor.title.clone()),
                member_roots: all_members.clone(),
            };
            if let Ok(meta_wf) = build_channel_meta_fact(gscope_bytes, &meta) {
                let _ = put_group_fact_and_apply(
                    backend, social, group_scope, derive_channel_meta_record_id(&gscope_bytes),
                    &meta_wf, &custody_targets, CustodyAckTracking::Untracked, mode,
                ).await;
            }
        }

        for (event_id, ev, my_rsvp_opt, my_checkin_opt) in item.group_events {
            if let Ok(ev_wf) = build_event_anchor_fact(event_id, &ev) {
                let _ = put_group_fact_and_apply(
                    backend, social, group_scope, event_id, &ev_wf, &custody_targets, CustodyAckTracking::Tracked, mode,
                ).await;
            }
            if let Some(rsvp) = my_rsvp_opt && let Ok(rsvp_wf) = build_event_rsvp_fact(event_id, lrid, &rsvp) {
                let _ = put_group_fact_and_apply(
                    backend, social, group_scope, derive_rsvp_record_id(&event_id, &lrid),
                    &rsvp_wf, &custody_targets, CustodyAckTracking::Untracked, mode,
                ).await;
            }
            if let Some(ci) = my_checkin_opt && let Ok(ci_wf) = build_event_checkin_fact(event_id, lrid, ci.proof_sig) {
                let _ = put_group_fact_and_apply(
                    backend, social, group_scope, derive_checkin_record_id(&event_id, &lrid),
                    &ci_wf, &custody_targets, CustodyAckTracking::Untracked, mode,
                ).await;
            }
        }

        let prefs_wf_opt = {
            let mut guard = social.lock().await;
            let mut prefs = get_self_prefs(&guard.rel);
            let floor = prefs
                .governance_epoch_for_group(&group_id)
                .unwrap_or(1)
                .max(1);
            let ep = guard.group_governance_epochs.entry(group_id).or_insert(floor);
            *ep = (*ep).max(floor).saturating_add(1);
            let next_ep = *ep;
            prefs
                .set_governance_epoch_for_group(group_id, next_ep)
                .then(|| build_self_prefs_fact(&prefs).ok())
                .flatten()
        };
        if let Some(pwf) = prefs_wf_opt {
            let _ = put_self_rel_fact(
                backend,
                social,
                derive_self_prefs_record_id(),
                pwf,
                mode,
            )
            .await;
        }
        reconciled_any = true;
    }

    reconciled_any
}

// ---------------------------------------------------------------------------
// Inbound Fabric Record Projection, Receipts & Event Reactions
// ---------------------------------------------------------------------------

pub(crate) enum ReceiptScopeInit {
    Deterministic {
        scope_id: ScopeId,
        writers: Vec<RootId>,
    },
    ExplicitRatchet {
        scope_id: ScopeId,
        members: Vec<RootId>,
    },
    Skip,
}

pub(crate) async fn dispatch_receipt_with_scope_init_opt(
    backend: &Arc<dyn SpacetimeBackend>,
    social: &Arc<AsyncMutex<SocialState>>,
    req: PutRecordRequest,
    init: ReceiptScopeInit,
    mode: PersistMode,
) {
    match init {
        ReceiptScopeInit::Deterministic { scope_id, writers } => {
            ensure_det_scope_with(backend, scope_id, writers).await;
        }
        ReceiptScopeInit::ExplicitRatchet { scope_id, members } => {
            let _ = backend
                .ensure_explicit_ratchet_scope(scope_id, members, Vec::new())
                .await;
        }
        ReceiptScopeInit::Skip => {}
    }
    if let Ok(rec) = backend.put_record_with_persist(req, mode).await {
        let mut guard = social.lock().await;
        let _ = apply_fabric_record_locked(&mut guard, rec, backend.blob_streamer(), true);
    }
}

pub(crate) fn prev_receipt_watermark(
    guard: &SocialState,
    scope_id: [u8; 32],
    channel_scope: [u8; 32],
    reader_root: [u8; 32],
) -> Option<ReceiptWatermark> {
    get_receipt_watermark_in_rel(&guard.rel, &scope_id, &channel_scope, &reader_root)
}

pub(crate) fn build_pairwise_chat_receipt_request(
    guard: &SocialState,
    channel_scope: [u8; 32],
    channel_id: &str,
    lrid: [u8; 32],
    sender_root: [u8; 32],
    up_to_hlc_ms: u64,
    up_to_hlc_logical: u32,
    is_read: bool,
) -> Option<(PutRecordRequest, ReceiptScopeInit)> {
    let pair_scope = SpacetimeScope::pair(&lrid, &sender_root);
    let (min_r, max_r) = sorted_root_pair(lrid, sender_root);
    let eid = EntityId::from_raw_bytes(derive_receipt_record_id(&channel_scope, &lrid));
    let now_ms = spacetime_now_ms(guard);
    let prev = prev_receipt_watermark(guard, pair_scope, channel_scope, lrid);
    let prev_deliv = prev.as_ref().map_or((0, 0), |p| p.delivered_up_to);
    let prev_read = prev.as_ref().and_then(|p| p.read_up_to);
    let prev_read_ts = prev.as_ref().and_then(|p| p.read_receipt_hlc_ms);

    let delivered_up_to = prev_deliv.max((up_to_hlc_ms, up_to_hlc_logical));
    let read_up_to = if is_read {
        Some(prev_read.map_or((up_to_hlc_ms, up_to_hlc_logical), |pr| {
            pr.max((up_to_hlc_ms, up_to_hlc_logical))
        }))
    } else {
        prev_read
    };
    let read_receipt_hlc_ms = if is_read {
        Some(prev_read_ts.map_or(now_ms, |t| t.max(now_ms)))
    } else {
        prev_read_ts
    };
    let wm = ReceiptWatermark {
        channel_id: channel_id.to_string(),
        delivered_up_to,
        read_up_to,
        receipt_hlc_ms: prev
            .as_ref()
            .map_or(now_ms, |p| p.receipt_hlc_ms.max(now_ms)),
        read_receipt_hlc_ms,
    };
    let wf = build_receipt_watermark_fact(channel_scope, lrid, &wm).ok()?;
    let payload = encode_rel_wire_fact(&wf).ok()?;
    let typed_scope = ScopeId::from_raw_bytes(pair_scope);
    let sender_typed = RootId::from_raw_bytes(sender_root);
    // A live session already delivers the watermark over the direct/relay ARQ stream;
    // sealing a cloaked custody copy for an online sender only adds a duplicate capsule,
    // custody unwrap/nullifier round-trip, and per-carrier fanout. Offline senders (and
    // multi-hop sneakernet) still get full cloaked custody redundancy.
    let sender_online = guard
        .presence
        .get(&sender_typed)
        .is_some_and(|p| p.online.is_online());
    let custody_targets = if sender_online { Vec::new() } else { vec![sender_typed] };
    Some((
        PutRecordRequest {
            scope_id: typed_scope,
            entity_id: eid,
            parent_fold: ParentFold::zero(),
            edit_kind: RecordEditKind::Edit,
            policy: ScopePolicy::Pair(min_r, max_r),
            payload: OpaqueRecordPayload::from_vec(payload),
            custody_targets,
            extra_direct_peers: vec![sender_typed],
            custody_ack: CustodyAckTracking::Untracked,
        },
        ReceiptScopeInit::Deterministic {
            scope_id: typed_scope,
            writers: vec![RootId::from_raw_bytes(min_r), RootId::from_raw_bytes(max_r)],
        },
    ))
}

#[derive(Default)]
pub(crate) struct RecordIngestSideEffects {
    pub(crate) record_changed: bool,
    pub(crate) deltas: Vec<RelZDelta>,
    pub(crate) policy_dirty: bool,
    pub(crate) tickets_to_dial: Vec<(LivePairTicket, bool)>,
    pub(crate) receipts_to_send: Vec<(PutRecordRequest, ReceiptScopeInit)>,
    pub(crate) venue_grant_to_send: Option<([u8; 32], [u8; 32], String)>,
    pub(crate) dissolved_peers_to_purge: Vec<DeviceId>,
    pub(crate) rejected_soft_peers: Vec<(RootId, DeviceId)>,
    pub(crate) cas_records_to_purge: Vec<(ScopeId, EntityId)>,
    pub(crate) self_peer_edges_to_persist: Vec<([u8; 32], DeferredSelfPeerEdge)>,
    pub(crate) self_peer_closeness_to_persist: Vec<([u8; 32], SelfPeerClosenessFacet)>,
    pub(crate) self_prefs_to_persist: Option<SelfPrefs>,
    pub(crate) chat_receipt_emitted: Option<(String, bool)>,
    pub(crate) indictment_silent_purges: Vec<IndictmentSilentPurge>,
    pub(crate) tier3_slashes: Vec<(RootId, VoucherChain)>,
    pub(crate) member_vouched_group_evictions: Vec<([u8; 32], [u8; 32])>,
    pub(crate) group_member_departures: Vec<([u8; 32], [u8; 32])>,
    pub(crate) deterministic_scopes_to_grant: Vec<(ScopeId, Vec<RootId>)>,
    pub(crate) tribunal_cases_dirty: Vec<[u8; 32]>,
    pub(crate) peers_to_promote_to_standing: Vec<RootId>,
    pub(crate) has_accepted_group_induction: bool,
}

fn purge_stale_report_signals_for_case_locked(
    guard: &mut SocialState,
    case_id: [u8; 32],
    tomb_ms: u64,
) -> Vec<(ScopeId, EntityId)> {
    purge_stale_report_signals_for_case_in_rel(&mut guard.rel, case_id, tomb_ms)
        .into_iter()
        .map(|(s_id, r_id)| {
            guard.record_envelopes.remove(&(s_id, r_id));
            (ScopeId::from_raw_bytes(s_id), EntityId::from_raw_bytes(r_id))
        })
        .collect()
}

pub(crate) fn local_identity_protected_cids(identity: &FabricIdentitySnapshot) -> (Option<Cid>, Option<Cid>) {
    let av = identity
        .avatar_bytes
        .as_ref()
        .zip(identity.avatar_mime.as_ref())
        .map(|(b, m)| Cid::from_mime_and_bytes(m.as_str(), b.as_bytes()));
    let bn = identity
        .banner_bytes
        .as_ref()
        .zip(identity.banner_mime.as_ref())
        .map(|(b, m)| Cid::from_mime_and_bytes(m.as_str(), b.as_bytes()));
    (av, bn)
}

pub(crate) fn gc_orphaned_cids(
    guard: &mut SocialState,
    mycblob: &MycblobStreamer,
    orphaned_cids: &[Cid],
) -> Vec<(ScopeId, EntityId)> {
    if orphaned_cids.is_empty() {
        return Vec::new();
    }
    let (local_av, local_bn) = local_identity_protected_cids(&guard.identity);
    let mut keys_to_purge: BTreeSet<(ScopeId, EntityId)> = BTreeSet::new();
    for cid in orphaned_cids {
        if Some(*cid) == local_av || Some(*cid) == local_bn {
            continue;
        }
        let cas_keys: Vec<(ScopeId, EntityId)> = guard
            .rel
            .entity_attr_facts(&cid.0, ATTR_CAS_BLOB)
            .into_iter()
            .map(|f| (ScopeId::from_raw_bytes(f.scope_id), EntityId::from_raw_bytes(f.record_id)))
            .collect();
        for &(s, e) in &cas_keys {
            guard.record_envelopes.remove(&(s.into_bytes(), e.into_bytes()));
            keys_to_purge.insert((s, e));
        }
        let _ = mycblob.delete_cas_blob(&cid.0);
        let _ = guard.rel.purge_entity(&cid.0);
    }
    keys_to_purge.into_iter().collect()
}

async fn persist_self_peer_edges<I>(
    backend: &Arc<dyn SpacetimeBackend>,
    social: &Arc<AsyncMutex<SocialState>>,
    persist_mutex: &Arc<AsyncMutex<()>>,
    edges: I,
) -> bool
where
    I: IntoIterator<Item = ([u8; 32], DeferredSelfPeerEdge)>,
{
    let mut wrote = false;
    for (peer_root, deferred) in edges {
        let _lk = persist_mutex.lock().await;
        let wf_opt = {
            let guard = social.lock().await;
            let live = get_self_peer_edge(&guard.rel, &peer_root);
            let merged = deferred.reconcile_with_live(&live);
            (merged != live)
                .then(|| build_self_peer_edge_fact_in_rel(&guard.rel, peer_root, &merged).ok())
                .flatten()
        };
        if let Some(wf) = wf_opt {
            let _ = put_self_rel_fact(
                backend,
                social,
                derive_self_peer_edge_record_id(&peer_root),
                wf,
                PersistMode::Batched,
            )
            .await;
            wrote = true;
        }
    }
    wrote
}

pub(crate) fn reporter_standing_for_root(guard: &SocialState, root_id: &[u8; 32]) -> u32 {
    if *root_id == guard.identity.local_root_id.into_bytes() {
        get_self_prefs(&guard.rel)
            .local_reporter_standing_q16
            .unwrap_or(crate::verified_kernels::DEFAULT_REPORTER_STANDING_Q16)
    } else {
        get_self_peer_edge(&guard.rel, root_id)
            .reporter_standing_q16
            .unwrap_or(crate::verified_kernels::DEFAULT_REPORTER_STANDING_Q16)
    }
}

fn sync_admission_mirror_from_stored_fact(guard: &SocialState, fact: &StoredRelFact) {
    let Ok(mut pf) = guard.purged_filter.write() else {
        return;
    };
    match fact.attr {
        ATTR_GROUP_ANCHOR => {
            if let Ok(ga) = fact.decode_value::<GroupAnchor>() {
                pf.group_anchors.insert(fact.primary_entity, ga);
            }
        }
        ATTR_GROUP_MEMBER => {
            if let Ok(gm) = fact.decode_value::<GroupMemberFacet>() {
                pf.group_members.insert((gm.group_id, gm.member_root), gm);
            }
        }
        ATTR_PEER_BLIND_VERTEX => {
            if let Ok(pbv) = fact.decode_value::<PeerBlindVertexFacet>()
                && pbv.owner_root != [0u8; 32]
                && pbv.blind_vertex != [0u8; 16]
            {
                pf.accused_blind_vertices
                    .insert(pbv.owner_root, pbv.blind_vertex);
            }
        }
        ATTR_CIVIC_JUROR_ROLL => {
            if let Ok(roll) = fact.decode_value::<CivicJurorRollFacet>() {
                if !roll.juror_sig_vk.is_empty()
                    && *blake3::hash(&roll.juror_sig_vk).as_bytes() == roll.juror_root
                {
                    pf.known_root_sig_vks
                        .insert(roll.juror_root, roll.juror_sig_vk);
                }
                if roll.juror_root != [0u8; 32] && roll.blind_vertex != [0u8; 16] {
                    pf.accused_blind_vertices
                        .entry(roll.juror_root)
                        .or_insert(roll.blind_vertex);
                }
            }
        }
        ATTR_REPORT_SIGNAL => {
            if let Ok(sig) = fact.decode_value::<ReportSignalFacet>() {
                if !sig.reporter_sig_vk.is_empty()
                    && *blake3::hash(&sig.reporter_sig_vk).as_bytes() == sig.reporter_root
                {
                    pf.known_root_sig_vks
                        .insert(sig.reporter_root, sig.reporter_sig_vk);
                }
                if sig.reporter_root != [0u8; 32] && sig.reporter_blind_vertex != [0u8; 16] {
                    pf.accused_blind_vertices
                        .entry(sig.reporter_root)
                        .or_insert(sig.reporter_blind_vertex);
                }
            }
        }
        ATTR_EVENT_ANCHOR => {
            if let Ok(ev) = fact.decode_value::<EventAnchor>() {
                for (rid, vk) in ev.signer_certs {
                    if !vk.is_empty() && *blake3::hash(&vk).as_bytes() == rid {
                        pf.known_root_sig_vks.insert(rid, vk);
                    }
                }
            }
        }
        ATTR_TRIBUNAL_DOSSIER => {
            if let Ok(d) = fact.decode_value::<TribunalDossierFacet>() {
                pf.dossier_discovery_digests
                    .insert(d.case_id, d.discovery_view.canonical_digest());
                if d.accused_blind_vertex != [0u8; 16] {
                    pf.accused_blind_vertices
                        .entry(d.accused_root)
                        .or_insert(d.accused_blind_vertex);
                }
                if has_indict_quorum_for_case_in_rel(&guard.rel, &d) {
                    pf.dossier_has_indict_quorum.insert(d.case_id);
                }
            }
        }
        ATTR_TRIBUNAL_BALLOT => {
            if let Some(df) = guard
                .rel
                .first_entity_attr_fact(&fact.primary_entity, ATTR_TRIBUNAL_DOSSIER)
                .filter(|f| !f.is_tombstone)
                && let Ok(d) = df.decode_value::<TribunalDossierFacet>()
            {
                if has_indict_quorum_for_case_in_rel(&guard.rel, &d) {
                    pf.dossier_has_indict_quorum.insert(d.case_id);
                } else {
                    pf.dossier_has_indict_quorum.remove(&d.case_id);
                }
            }
        }
        ATTR_INDICTMENT_CERT => {
            if let Ok(ic) = fact.decode_value::<IndictmentCertFacet>() {
                pf.dossier_has_indict_quorum.insert(ic.cert.case_id);
                let r = crate::domain::admission::AdmissionReachRestriction {
                    reach_tier: ic.cert.reach_tier.code(),
                    verdict_hlc_ms: ic.cert.verdict_hlc_ms,
                    expires_at_ms: if ic.is_permanent {
                        u64::MAX
                    } else {
                        ic.expires_at_ms
                    },
                    is_permanent: ic.is_permanent,
                };
                let list = pf
                    .reach_restrictions
                    .entry(ic.cert.accused_peer_id.0)
                    .or_default();
                if !list.contains(&r) {
                    list.push(r);
                }
                if ic.cert.reach_tier.code() >= 3 {
                    pf.blocked_or_revoked_roots.insert(ic.cert.accused_peer_id.0);
                }
            }
        }
        ATTR_PAIR_NO_CONTACT => {
            if let Ok(pnc) = fact.decode_value::<PairNoContactFacet>() {
                let lrid = guard.identity.local_root_id.into_bytes();
                let other = if pnc.initiator_root == lrid {
                    Some(pnc.target_root)
                } else if pnc.target_root == lrid {
                    Some(pnc.initiator_root)
                } else {
                    None
                };
                if let Some(orid) = other {
                    if pnc.active {
                        pf.blocked_or_revoked_roots.insert(orid);
                    } else if !is_peer_blocked(&guard.rel, &orid)
                        && !has_active_inbound_pair_no_contact(&guard.rel, &lrid, &orid)
                    {
                        pf.blocked_or_revoked_roots.remove(&orid);
                    }
                }
            }
        }
        ATTR_SELF_PEER_EDGE => {
            if let Ok(edge) = fact.decode_value::<SelfPeerEdge>() {
                let rid = fact.primary_entity;
                let lrid = guard.identity.local_root_id.into_bytes();
                if edge.is_blocked() {
                    pf.blocked_or_revoked_roots.insert(rid);
                    for &d in edge.blocked_devices() {
                        pf.blocked_or_revoked_roots.insert(d);
                    }
                } else if !has_active_inbound_pair_no_contact(&guard.rel, &lrid, &rid)
                    && !guard
                        .presence
                        .get(&RootId::from_raw_bytes(rid))
                        .is_some_and(|p| p.revocation.is_revoked())
                {
                    pf.blocked_or_revoked_roots.remove(&rid);
                }
                if edge.is_quarantined_or_non_standing() {
                    pf.non_standing_quarantined_roots.insert(rid);
                } else {
                    pf.non_standing_quarantined_roots.remove(&rid);
                }
            }
        }
        _ => {}
    }
}

pub(crate) fn sync_purged_filter_from_self_fact(guard: &SocialState, fact: &StoredRelFact) {
    if fact.attr == ATTR_SELF_PURGED_ENTITY {
        if let Ok(p) = fact.decode_value::<SelfPurgedEntity>() {
            if let Ok(mut pf) = guard.purged_filter.write() {
                if p.purged {
                    pf.purged_entities.insert(fact.primary_entity);
                } else {
                    pf.purged_entities.remove(&fact.primary_entity);
                }
            }
        }
    } else if fact.attr == ATTR_SELF_CHANNEL_EDGE {
        if let Ok(edge) = fact.decode_value::<SelfChannelEdge>() {
            if let Ok(mut pf) = guard.purged_filter.write() {
                if let Some(wm) = edge.clear_watermark {
                    pf.channel_clear_watermarks.insert(fact.primary_entity, wm);
                } else {
                    pf.channel_clear_watermarks.remove(&fact.primary_entity);
                }
            }
        }
    }
}

pub(crate) async fn validate_proximity_record_ingress(
    backend: &Arc<dyn SpacetimeBackend>,
    social: &Arc<AsyncMutex<SocialState>>,
    record: &FabricRecord,
) -> bool {
    if record.policy == ScopePolicy::ProximityBlindCustody {
        return false;
    }
    if record.policy != ScopePolicy::ProximityIsland {
        return true;
    }
    let opted_in = {
        let guard = social.lock().await;
        get_self_prefs(&guard.rel).local_board_opted_in
    };
    if !opted_in {
        return false;
    }
    if record.is_tombstone || !record.payload.as_bytes().starts_with(REL_WIRE_MAGIC) {
        return true;
    }
    let Ok(wf) = RelWireFact::decode_wire(record.payload.as_bytes()) else {
        return false;
    };
    if wf.attr == ATTR_CONTENT_ANCHOR {
        let Ok(anchor) = wf.decode_value::<ContentAnchor>() else {
            return false;
        };
        if let Some(ref seal_cbor) = anchor.pseudonym_seal_cbor {
            let Ok(seal) = ciborium::from_reader::<LocalPseudonymSeal, _>(seal_cbor.as_slice()) else {
                return false;
            };
            let principal = seal.principal_id();
            if backend.is_pseudonym_blocked(principal).await {
                return false;
            }
            let digest = compute_local_post_seal_digest(
                record.entity_id.into_bytes(),
                &anchor.body,
                anchor.media.as_ref(),
            );
            let ring_trusts = vec![ProximityConductanceQ16::new(32_768); seal.ring_pks.len()];
            if backend
                .verify_local_pseudonym_author(
                    &seal,
                    CapsuleDigest::from_raw_bytes(digest),
                    &ring_trusts,
                )
                .await
                .is_err()
            {
                return false;
            }
            if backend
                .record_rln_share_and_check_slash(
                    KeyImage32::from_raw_bytes(seal.key_image),
                    seal.rln_share.clone(),
                )
                .await
                .is_some()
            {
                return false;
            }
        }
    }
    true
}

pub(crate) fn apply_fabric_record_locked(
    guard: &mut SocialState,
    record: FabricRecord,
    mycblob: &MycblobStreamer,
    is_hydration: bool,
) -> RecordIngestSideEffects {
    let mut fx = RecordIngestSideEffects::default();
    if record.policy == ScopePolicy::ProximityBlindCustody {
        return fx;
    }
    if record.policy == ScopePolicy::ProximityIsland && !get_self_prefs(&guard.rel).local_board_opted_in {
        return fx;
    }
    let scope_bytes = record.scope_id.into_bytes();
    let entity_bytes = record.entity_id.into_bytes();
    let key = (scope_bytes, entity_bytes);
    let (rec_ms, rec_log) = (record.hlc.physical.get(), record.hlc.logical.get());
    let rec_author = record.author_root_id.into_bytes();
    let lrid = guard.identity.local_root_id.into_bytes();
    let tiebreak = payload_tiebreak_u64(record.payload.as_bytes());

    if record.is_tombstone {
        let prev_open_dossier: Option<TribunalDossierFacet> = guard
            .rel
            .get_record(&scope_bytes, &entity_bytes)
            .filter(|f| !f.is_tombstone && f.attr == ATTR_TRIBUNAL_DOSSIER)
            .and_then(|f| f.decode_value::<TribunalDossierFacet>().ok())
            .filter(|d| project_dossier_status_in_rel(&guard.rel, &d.case_id, None).is_open());
        let was_dossier = prev_open_dossier.is_some()
            || guard
                .rel
                .get_record(&scope_bytes, &entity_bytes)
                .is_some_and(|f| f.attr == ATTR_TRIBUNAL_DOSSIER)
            || scope_bytes == blake3::derive_key(TRIBUNAL_CASE_SCOPE_CONTEXT, &entity_bytes);
        let allow_cross_author_tombstone = guard
            .rel
            .get_record(&scope_bytes, &entity_bytes)
            .filter(|f| !f.is_tombstone)
            .is_some_and(|existing| {
                is_cross_author_tombstone_authorized(existing, rec_author)
                    && prev_open_dossier
                        .as_ref()
                        .is_none_or(|d| !has_indict_quorum_for_case_in_rel(&guard.rel, d))
            });
        let env_meta = derive_record_envelope_meta(&record);
        let outcome = guard.rel.apply_record_with_authority(
            scope_bytes,
            entity_bytes,
            rec_author,
            rec_ms,
            rec_log,
            true,
            tiebreak,
            None,
            allow_cross_author_tombstone,
            &[],
        );
        if outcome.accepted {
            guard.record_envelopes.insert(key, env_meta);
            fx.cas_records_to_purge = gc_orphaned_cids(guard, mycblob, &outcome.orphaned_cids);
            if was_dossier {
                fx.cas_records_to_purge.extend(purge_stale_report_signals_for_case_locked(
                    guard,
                    entity_bytes,
                    rec_ms,
                ));
            }
            if let Some(d) = prev_open_dossier
                && guard.slashed_exonerated_cases.insert(d.case_id)
                && !is_hydration
            {
                let mut cur_prefs = fx
                    .self_prefs_to_persist
                    .clone()
                    .unwrap_or_else(|| get_self_prefs(&guard.rel));
                if cur_prefs.record_accounted_verdict(d.case_id) {
                    let mut reporters: BTreeSet<[u8; 32]> =
                        d.reporter_roots.iter().copied().collect();
                    for tr in &d.trigger_reports {
                        reporters.insert(tr.reporter_root);
                    }
                    for rep_root in reporters {
                        if rep_root == [0u8; 32] {
                            continue;
                        }
                        let cur_st = reporter_standing_for_root(guard, &rep_root);
                        let next_st =
                            crate::verified_kernels::update_reporter_standing_on_verdict_kernel(
                                cur_st, false,
                            );
                        if rep_root == lrid {
                            cur_prefs.local_reporter_standing_q16 = Some(next_st);
                        } else {
                            let base = get_self_peer_edge(&guard.rel, &rep_root);
                            let mut edge = base.clone();
                            edge.reporter_standing_q16 = Some(next_st);
                            fx.self_peer_edges_to_persist
                                .push((rep_root, DeferredSelfPeerEdge::new(&base, edge)));
                        }
                    }
                    fx.self_prefs_to_persist = Some(cur_prefs);
                }
            }
            fx.record_changed = true;
            fx.deltas = outcome.deltas;
        }
        return fx;
    }

    // Raw non-MYR5 test capsules: track envelope only and skip relational indexing.
    if !record.payload.as_bytes().starts_with(REL_WIRE_MAGIC) {
        guard
            .record_envelopes
            .insert(key, derive_record_envelope_meta(&record));
        return fx;
    }

    // Fast-path: identical already-indexed live record can never alter lattice state;
    // skip `RelWireFact::decode_wire` (zstd + CBOR) and CAS BLAKE3 hashing completely.
    if let Some(existing) = guard.rel.get_record(&scope_bytes, &entity_bytes)
        && !existing.is_tombstone
        && existing.hlc_ms == rec_ms
        && existing.hlc_logical == rec_log
        && existing.tiebreak == tiebreak
    {
        return fx;
    }

    let Ok(mut wire_fact) = RelWireFact::decode_wire(record.payload.as_bytes()) else {
        return fx;
    };

    // Verify `ATTR_CAS_BLOB` and strip bytes from RAM; persist to `<vault_dir>/cas_store/` ONLY if accepted!
    let mut pending_cas_write: Option<(String, Vec<u8>)> = None;
    if wire_fact.attr == ATTR_CAS_BLOB {
        if let Ok(blob) = wire_fact.decode_value::<CasBlobWire>() {
            if Cid::from_mime_and_bytes(&blob.mime, &blob.bytes) == blob.cid
                && check_no_prohibited_audio(&blob.bytes, None, Some(&blob.mime)).is_ok()
            {
                let byte_len = u32::try_from(blob.bytes.len()).unwrap_or(u32::MAX);
                if let Ok(stub) = build_cas_blob_stub_fact(blob.cid, blob.mime.clone(), byte_len) {
                    pending_cas_write = Some((blob.mime, blob.bytes));
                    wire_fact = stub;
                }
            } else {
                return fx;
            }
        }
    }

    let authorized_tombstone_owners = authorized_tombstone_owners_for_wire_fact(&wire_fact);

    let outcome = guard.rel.apply_record_with_authority(
        scope_bytes,
        entity_bytes,
        rec_author,
        rec_ms,
        rec_log,
        false,
        tiebreak,
        Some(wire_fact),
        false,
        &authorized_tombstone_owners,
    );
    if !outcome.accepted {
        return fx;
    }

    if let Some((mime, bytes)) = pending_cas_write {
        let _ = mycblob.put_cas_blob(&mime, &bytes);
    }

    guard
        .record_envelopes
        .insert(key, derive_record_envelope_meta(&record));
    fx.cas_records_to_purge = gc_orphaned_cids(guard, mycblob, &outcome.orphaned_cids);
    fx.record_changed = true;
    fx.deltas = outcome.deltas;

    let Some(stored) = guard.rel.get_record(&scope_bytes, &entity_bytes).cloned() else {
        return fx;
    };
    sync_admission_mirror_from_stored_fact(guard, &stored);

    // Maintain incremental O(1) handle -> roots index across hydration and live updates.
    if stored.attr == ATTR_PROFILE_META {
        if let Ok(pm) = stored.decode_value::<ProfileMetaFacet>() {
            guard.index_root_handle(stored.primary_entity, &pm.handle);
        }
    } else if stored.attr == ATTR_SELF_PEER_EDGE {
        if guard
            .rel
            .first_entity_attr_fact(&stored.primary_entity, ATTR_PROFILE_META)
            .is_none()
            && let Ok(edge) = stored.decode_value::<SelfPeerEdge>()
            && let Some(ref hh) = edge.handle_hint
        {
            guard.index_root_handle(stored.primary_entity, hh);
        }
    } else if stored.attr == ATTR_INTRODUCTION
        && let Ok(intro) = stored.decode_value::<IntroductionFacet>()
    {
        for (r, hh) in [
            (intro.party_a_root, &intro.party_a_handle_hint),
            (intro.party_b_root, &intro.party_b_handle_hint),
        ] {
            if !guard.root_to_handle_key.contains_key(&r) && !hh.trim().is_empty() {
                guard.index_root_handle(r, hh);
            }
        }
    }

    // Always synchronize lock-free PurgedChatFilter & local_board_opted_in mirror from SelfOnly facts.
    if stored.attr == ATTR_SELF_PREFS {
        if let Ok(prefs) = stored.decode_value::<SelfPrefs>() {
            guard
                .local_board_opted_in_flag
                .store(prefs.local_board_opted_in, Ordering::Release);
            for cid in prefs.accounted_verdict_cases {
                guard.executed_indictment_cases.insert(cid);
                guard.slashed_exonerated_cases.insert(cid);
            }
            for (gid, ep) in prefs.group_governance_epochs {
                guard
                    .group_governance_epochs
                    .entry(gid)
                    .and_modify(|cur| *cur = (*cur).max(ep))
                    .or_insert(ep);
            }
        }
        return fx;
    }
    if stored.attr == ATTR_SELF_PURGED_ENTITY || stored.attr == ATTR_SELF_CHANNEL_EDGE {
        sync_purged_filter_from_self_fact(guard, &stored);
        return fx;
    }

    // Silent network-wide indictment enforcement runs on EVERY peer (hydration and live)
    // with strictly zero `notification_dispatch` events.
    if stored.attr == ATTR_INDICTMENT_CERT {
        fx.deltas.clear();
        apply_indictment_cert_locked(
            guard,
            mycblob,
            &stored,
            scope_bytes,
            rec_ms,
            rec_log,
            is_hydration,
            &mut fx,
        );
        return fx;
    }

    if stored.attr == ATTR_TRIBUNAL_DOSSIER
        && let Ok(d) = stored.decode_value::<TribunalDossierFacet>()
    {
        let writers: Vec<RootId> = d
            .drafted_jurors
            .iter()
            .copied()
            .chain(std::iter::once(rec_author))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .map(RootId::from_raw_bytes)
            .collect();
        if !writers.is_empty() {
            fx.deterministic_scopes_to_grant
                .push((ScopeId::from_raw_bytes(scope_bytes), writers));
        }
        fx.tribunal_cases_dirty.push(d.case_id);
    }
    if stored.attr == ATTR_TRIBUNAL_BALLOT {
        fx.tribunal_cases_dirty.push(stored.primary_entity);
    }

    if is_hydration {
        return fx;
    }

    let record_inbound_impulse = |fx: &mut RecordIngestSideEffects, g: &SocialState, imp: u64| {
        if rec_author != lrid
            && let Some(cf) = compute_closeness_impulse_facet(g, &rec_author, false, imp)
        {
            fx.self_peer_closeness_to_persist.push((rec_author, cf));
            fx.policy_dirty = true;
        }
    };

    // Live social side effects on newly accepted facts.
    match stored.attr {
        ATTR_CONTENT_ANCHOR => {
            if let Ok(anchor) = stored.decode_value::<ContentAnchor>() {
                match &anchor.surface {
                    ContentSurface::ChatMsg {
                        channel_scope,
                        channel_id,
                        ..
                    } => {
                        if rec_author != lrid {
                            record_inbound_impulse(&mut fx, guard, 65_536);
                            let cleared = is_entity_locally_purged(&guard.rel, &entity_bytes)
                                || get_self_channel_edge(&guard.rel, channel_scope)
                                    .clear_watermark
                                    .is_some_and(|(w, l)| (rec_ms, rec_log) <= (w, l));
                            if !cleared {
                                let pair_scope = SpacetimeScope::pair(&lrid, &rec_author);
                                let prev =
                                    prev_receipt_watermark(guard, pair_scope, *channel_scope, lrid);
                                let (prev_deliv_ms, prev_deliv_log) = prev
                                    .as_ref()
                                    .map_or((0, 0), |p| p.delivered_up_to);
                                let advances_deliv = (rec_ms > prev_deliv_ms
                                    && should_emit_receipt_advance(true, prev_deliv_ms, rec_ms))
                                    || (rec_ms == prev_deliv_ms && rec_log > prev_deliv_log);
                                // Ingest only emits DELIVERED receipts; READ receipts advance exclusively
                                // when the recipient UI reports `visibleUpToTimestampMs` after render.
                                if advances_deliv
                                    && let Some(pair_req) = build_pairwise_chat_receipt_request(
                                        guard,
                                        *channel_scope,
                                        channel_id,
                                        lrid,
                                        rec_author,
                                        rec_ms,
                                        rec_log,
                                        false,
                                    )
                                {
                                    fx.receipts_to_send.push(pair_req);
                                }
                            }
                        }
                    }
                    ContentSurface::FeedPost { .. } => record_inbound_impulse(&mut fx, guard, 16_384),
                    ContentSurface::Comment { .. } | ContentSurface::WallNote { .. } => {
                        record_inbound_impulse(&mut fx, guard, 32_768);
                    }
                    ContentSurface::Unknown { .. } => {}
                }
            }
        }
        ATTR_REACTION => record_inbound_impulse(&mut fx, guard, 32_768),
        ATTR_RECEIPT_WATERMARK => {
            if let Ok(wm) = stored.decode_value::<ReceiptWatermark>() {
                fx.chat_receipt_emitted = Some((wm.channel_id, wm.read_up_to.is_some()));
            }
        }
        ATTR_EVENT_ANCHOR => {
            if let Ok(ev) = stored.decode_value::<EventAnchor>() {
                let event_id = stored.primary_entity;
                let is_host = ev.host_root == lrid;
                if !is_host && !ev.is_local_island {
                    let inv_scope = derive_invite_channel_scope(&event_id);
                    let tier0_scope = if let Some(gid) = ev.parent_group {
                        SpacetimeScope::group(&gid, 0)
                    } else {
                        SpacetimeScope::group(&event_id, 0)
                    };
                    let prev_inv = prev_receipt_watermark(guard, tier0_scope, inv_scope, lrid);
                    let (prev_inv_ms, prev_inv_log) =
                        prev_inv.as_ref().map_or((0, 0), |p| p.delivered_up_to);
                    let advances_inv = (rec_ms > prev_inv_ms
                        && should_emit_receipt_advance(true, prev_inv_ms, rec_ms))
                        || (rec_ms == prev_inv_ms && rec_log > prev_inv_log);
                    if advances_inv {
                        let eid = EntityId::from_raw_bytes(derive_receipt_record_id(&inv_scope, &lrid));
                        let scope_id = ScopeId::from_raw_bytes(tier0_scope);
                        let (policy, extra_peers, scope_init) = if let Some(gid) = ev.parent_group {
                            let grp_peers: Vec<RootId> = get_active_group_members(&guard.rel, &gid)
                                .into_iter()
                                .map(|m| m.member_root)
                                .chain([ev.host_root, rec_author])
                                .collect::<BTreeSet<_>>()
                                .into_iter()
                                .filter(|&r| r != lrid)
                                .map(RootId::from_raw_bytes)
                                .collect();
                            (
                                ScopePolicy::ExplicitRatchetMembers,
                                grp_peers,
                                ReceiptScopeInit::Skip,
                            )
                        } else {
                            let writers: Vec<[u8; 32]> = ev
                                .invited_roots
                                .iter()
                                .copied()
                                .chain([ev.host_root, rec_author, lrid])
                                .collect::<BTreeSet<_>>()
                                .into_iter()
                                .collect();
                            let extra_peers: Vec<RootId> = writers
                                .iter()
                                .copied()
                                .filter(|&r| r != lrid)
                                .map(RootId::from_raw_bytes)
                                .collect();
                            (
                                ScopePolicy::ExplicitRoots(writers.clone()),
                                extra_peers,
                                ReceiptScopeInit::Deterministic {
                                    scope_id,
                                    writers: writers
                                        .into_iter()
                                        .map(RootId::from_raw_bytes)
                                        .collect(),
                                },
                            )
                        };
                        let mut targets = vec![RootId::from_raw_bytes(ev.host_root)];
                        if rec_author != ev.host_root && rec_author != lrid {
                            targets.push(RootId::from_raw_bytes(rec_author));
                        }
                        let wm = ReceiptWatermark {
                            channel_id: format!("inv:{}", hex::encode(event_id)),
                            delivered_up_to: (rec_ms, rec_log),
                            read_up_to: None,
                            receipt_hlc_ms: spacetime_now_ms(guard),
                            read_receipt_hlc_ms: None,
                        };
                        if let Ok(wf) = build_receipt_watermark_fact(inv_scope, lrid, &wm)
                            && let Ok(payload) = encode_rel_wire_fact(&wf)
                        {
                            fx.receipts_to_send.push((
                                PutRecordRequest {
                                    scope_id,
                                    entity_id: eid,
                                    parent_fold: ParentFold::zero(),
                                    edit_kind: RecordEditKind::Edit,
                                    policy,
                                    payload: OpaqueRecordPayload::from_vec(payload),
                                    custody_targets: targets,
                                    extra_direct_peers: extra_peers,
                                    custody_ack: CustodyAckTracking::Untracked,
                                },
                                scope_init,
                            ));
                        }
                    }
                }
            }
        }
        ATTR_EVENT_RSVP => {
            let event_id = stored.primary_entity;
            if let Some((_, ev)) = get_event_anchor(&guard.rel, &event_id).map(|(_, e)| ((), e)) {
                if ev.host_root == lrid && rec_author != lrid {
                    if let Some(addr) = find_host_exact_venue(guard, &event_id) {
                        if compute_effective_rsvp_for_root_fast(guard, &event_id, &ev, &rec_author)
                            == RSVP_STATUS_GOING
                        {
                            fx.venue_grant_to_send = Some((event_id, rec_author, addr));
                        }
                    }
                }
            }
        }
        ATTR_INTRODUCTION => {
            if let Ok(intro) = stored.decode_value::<IntroductionFacet>() {
                if intro.party_a_root == lrid || intro.party_b_root == lrid {
                    let (other_root, other_ticket) = if intro.party_a_root == lrid {
                        (intro.party_b_root, &intro.party_b_ticket_uri)
                    } else {
                        (intro.party_a_root, &intro.party_a_ticket_uri)
                    };
                    let base = get_self_peer_edge(&guard.rel, &other_root);
                    let mut edge = base.clone();
                    let not_blocked = !edge.is_blocked()
                        && !is_peer_blocked(&guard.rel, &other_root)
                        && !has_active_inbound_pair_no_contact(&guard.rel, &lrid, &other_root);
                    let mut edge_changed = false;
                    if edge.introduced_by_root.is_none() && not_blocked {
                        edge.introduced_by_root = Some(intro.introducer_root);
                        edge_changed = true;
                    }
                    if intro.status_code == INTRO_STATUS_PENDING {
                        let other_rid = RootId::from_raw_bytes(other_root);
                        let already_standing_friend = is_active_standing_edge(&edge)
                            || guard.presence.get(&other_rid).is_some_and(|p| {
                                !p.revocation.is_revoked()
                                    && !p.mode.is_soft_bridge()
                                    && !edge.is_soft_followed()
                            });
                        if not_blocked && !edge.is_intro_accepted() && !already_standing_friend {
                            if edge.transition_to_soft_followed() {
                                edge_changed = true;
                                fx.policy_dirty = true;
                            }
                            if !other_ticket.is_empty()
                                && let Ok(t) = LivePairTicket::decode_uri(other_ticket)
                            {
                                fx.tickets_to_dial.push((t, true));
                            }
                        }
                    } else if intro.status_code == INTRO_STATUS_ACCEPTED {
                        if not_blocked {
                            let hint_opt = sanitize_standing_ticket_uri(other_ticket);
                            if edge.is_soft_followed() || !edge.is_intro_accepted() {
                                let _ = edge.transition_to_standing(None);
                                edge_changed = true;
                                fx.policy_dirty = true;
                                fx.peers_to_promote_to_standing
                                    .push(RootId::from_raw_bytes(other_root));
                            }
                            if edge.set_ticket_hint_if_none(hint_opt) {
                                edge_changed = true;
                            }
                            if !other_ticket.is_empty()
                                && let Ok(t) = LivePairTicket::decode_uri(other_ticket)
                            {
                                fx.tickets_to_dial.push((t, false));
                            }
                        }
                    } else if intro.status_code == INTRO_STATUS_REJECTED {
                        if edge.clear_soft_followed() {
                            edge_changed = true;
                            fx.policy_dirty = true;
                        }
                        if !edge.is_intro_accepted() {
                            let other_peer = if intro.party_a_root == lrid {
                                intro.party_b_peer
                            } else {
                                intro.party_a_peer
                            };
                            let orid = RootId::from_raw_bytes(other_root);
                            fx.rejected_soft_peers.push((orid, DeviceId::from_raw_bytes(other_peer)));
                            if other_root != other_peer {
                                fx.rejected_soft_peers
                                    .push((orid, DeviceId::from_raw_bytes(other_root)));
                            }
                        }
                    }
                    if edge_changed {
                        fx.self_peer_edges_to_persist
                            .push((other_root, DeferredSelfPeerEdge::new(&base, edge)));
                    }
                }
            }
        }
        ATTR_FRIENDSHIP_DISSOLUTION => {
            if let Ok(fs) = stored.decode_value::<FriendshipDissolutionFacet>() {
                let other_cand = if fs.initiator_root == lrid {
                    fs.target_root
                } else {
                    fs.initiator_root
                };
                let pres_devs: Vec<[u8; 32]> = guard
                    .presence
                    .get(&RootId::from_raw_bytes(other_cand))
                    .map(|p| {
                        p.device_ids
                            .iter()
                            .map(|d| d.into_bytes())
                            .chain(std::iter::once(p.primary_device_id.into_bytes()))
                            .collect()
                    })
                    .unwrap_or_default();
                let step = evaluate_friendship_dissolution_fact_in_rel(
                    &guard.rel,
                    lrid,
                    rec_author,
                    scope_bytes,
                    entity_bytes,
                    rec_ms,
                    rec_log,
                    &fs,
                    &pres_devs,
                    sanitize_standing_ticket_uri,
                );
                fx.policy_dirty |= step.policy_dirty;
                if let Some(rem) = step.remove_presence_root {
                    guard.presence.remove(&RootId::from_raw_bytes(rem));
                }
                fx.dissolved_peers_to_purge.extend(
                    step.dissolved_devices_to_purge
                        .into_iter()
                        .map(DeviceId::from_raw_bytes),
                );
                if let Some(prom) = step.promote_to_standing_root {
                    fx.peers_to_promote_to_standing
                        .push(RootId::from_raw_bytes(prom));
                }
                fx.self_peer_edges_to_persist.extend(step.edges_to_persist);
            }
        }
        ATTR_GROUP_INDUCTION => {
            if let Ok(ind) = stored.decode_value::<GroupInductionFacet>()
                && is_unreconciled_accepted_group_induction(guard, &lrid, &stored, &ind)
            {
                fx.has_accepted_group_induction = true;
            }
        }
        ATTR_GROUP_ANCHOR => {
            if let Ok(ga) = stored.decode_value::<GroupAnchor>()
                && matches!(ga.join_policy, GroupJoinPolicy::MemberVouched { .. })
            {
                let gid = stored.primary_entity;
                for (member_root, hlc_ms, hlc_log) in collect_tier2_evicted_members_for_group_in_rel(&guard.rel, gid) {
                    evict_member_from_member_vouched_group_locked(guard, gid, member_root, stored.hlc_ms.max(hlc_ms), hlc_log, &mut fx);
                }
            }
        }
        ATTR_GROUP_MEMBER => {
            if let Ok(gm) = stored.decode_value::<GroupMemberFacet>() {
                let is_mv_evicted = gm.active
                    && get_group_anchor(&guard.rel, &gm.group_id).is_some_and(|(_, ga)| matches!(ga.join_policy, GroupJoinPolicy::MemberVouched { .. }))
                    && is_member_evicted_by_tier2_indictment_at_hlc(&guard.rel, &gm.member_root, stored.hlc_ms);
                if is_mv_evicted {
                    evict_member_from_member_vouched_group_locked(guard, gm.group_id, gm.member_root, stored.hlc_ms, stored.hlc_logical, &mut fx);
                } else if !gm.active && gm.member_root != lrid && is_active_group_member(&guard.rel, &gm.group_id, &lrid) {
                    fx.group_member_departures.push((gm.group_id, gm.member_root));
                }
            }
        }
        _ => {}
    }

    fx
}

pub(crate) fn snapshot_gathering_before_ingest(
    guard: &SocialState,
    rec_key: &([u8; 32], [u8; 32]),
) -> Option<(EventAnchor, bool)> {
    let fact = guard
        .rel
        .get_record(&rec_key.0, &rec_key.1)
        .filter(|f| !f.is_tombstone && f.attr == ATTR_EVENT_ANCHOR)?;
    let ev = fact.decode_value::<EventAnchor>().ok()?;
    let lrid = guard.identity.local_root_id.into_bytes();
    let was_host = ev.host_root == lrid;
    let in_parent_group = ev
        .parent_group
        .is_some_and(|gid| is_active_group_member(&guard.rel, &gid, &lrid));
    let was_target = !was_host
        && (ev.invited_roots.contains(&lrid)
            || in_parent_group
            || matches!(
                compute_effective_rsvp_for_root_fast(guard, &fact.primary_entity, &ev, &lrid),
                RSVP_STATUS_GOING | RSVP_STATUS_MAYBE
            ));
    Some((ev, was_target))
}

async fn ingest_records_and_drain_effects(
    backend: &Arc<dyn SpacetimeBackend>,
    social: &Arc<AsyncMutex<SocialState>>,
    events_tx: &broadcast::Sender<String>,
    persist_mutex: &Arc<AsyncMutex<()>>,
    raw_records: Vec<FabricRecord>,
    target_rev: Option<u64>,
    is_live_push: bool,
) {
    let mut admitted_records = Vec::with_capacity(raw_records.len());
    for rec in raw_records {
        if rec.policy.is_proximity_only()
            && !validate_proximity_record_ingress(backend, social, &rec).await
        {
            continue;
        }
        admitted_records.push(rec);
    }
    if is_live_push && admitted_records.is_empty() {
        return;
    }
    let (identity, presence, now_ms) = tokio::join!(
        backend.identity_snapshot(),
        backend.presence_snapshot(),
        backend.spacetime_now_ms()
    );
    let lrid = identity.local_root_id.into_bytes();
    let mut receipt_reqs: Vec<(PutRecordRequest, ReceiptScopeInit)> = Vec::new();
    let mut venue_grants = Vec::new();
    let mut policy_dirty = false;
    let mut tickets_to_dial = Vec::new();
    let mut dissolved_peers_to_purge: BTreeSet<DeviceId> = BTreeSet::new();
    let mut rejected_soft_peers: BTreeSet<(RootId, DeviceId)> = BTreeSet::new();
    let mut cas_records_to_purge: BTreeSet<(ScopeId, EntityId)> = BTreeSet::new();
    let mut self_peer_edges_to_persist: BTreeMap<[u8; 32], DeferredSelfPeerEdge> = BTreeMap::new();
    let mut self_peer_closeness_to_persist: BTreeMap<[u8; 32], SelfPeerClosenessFacet> =
        BTreeMap::new();
    let mut self_prefs_to_persist: Option<SelfPrefs> = None;
    let mut indictment_silent_purges: Vec<IndictmentSilentPurge> = Vec::new();
    let mut tier3_slashes: Vec<(RootId, VoucherChain)> = Vec::new();
    let mut member_vouched_group_evictions: Vec<([u8; 32], [u8; 32])> = Vec::new();
    let mut group_member_departures: Vec<([u8; 32], [u8; 32])> = Vec::new();
    let mut deterministic_scopes_to_grant: Vec<(ScopeId, Vec<RootId>)> = Vec::new();
    let mut tribunal_cases_dirty: BTreeSet<[u8; 32]> = BTreeSet::new();
    let mut peers_to_promote_to_standing: BTreeSet<RootId> = BTreeSet::new();
    let mut has_accepted_group_induction = false;
    let mut chat_receipts_emitted: Vec<(String, bool)> = Vec::new();
    let mut pushed_scopes: Vec<String> = Vec::new();
    let mut notif_dirty = false;
    {
        let mut guard = social.lock().await;
        let lh = identity.handle.as_str().to_string();
        guard.identity = identity;
        guard.presence = presence;
        guard.now_ms = now_ms.get().max(now_unix_ms());
        guard.index_root_handle(lrid, &lh);
        for rec in admitted_records {
            if is_live_push {
                pushed_scopes.push(hex::encode(rec.scope_id.as_bytes()));
            }
            let rec_key = (rec.scope_id.into_bytes(), rec.entity_id.into_bytes());
            let prev_gathering = snapshot_gathering_before_ingest(&guard, &rec_key);
            let rec_for_notif = (rec.is_tombstone && prev_gathering.is_some()).then(|| rec.clone());
            let is_tomb = rec.is_tombstone;
            let fx = apply_fabric_record_locked(&mut guard, rec, backend.blob_streamer(), false);
            if fx.record_changed {
                if is_tomb {
                    if let (Some((prev_ev, was_target)), Some(rec_notif)) =
                        (prev_gathering, rec_for_notif.as_ref())
                    {
                        notif_dirty |= maybe_emit_gathering_cancel_notification(
                            &mut guard,
                            events_tx,
                            rec_notif,
                            &prev_ev,
                            was_target,
                        );
                    }
                } else {
                    for delta in &fx.deltas {
                        if delta.weight > 0 {
                            notif_dirty |= maybe_emit_notification_from_delta(
                                &mut guard,
                                events_tx,
                                delta,
                                prev_gathering.as_ref().map(|(ev, _)| ev),
                            );
                        }
                    }
                }
            }
            policy_dirty |= fx.policy_dirty;
            tickets_to_dial.extend(fx.tickets_to_dial);
            for (peer_root, deferred) in fx.self_peer_edges_to_persist {
                self_peer_edges_to_persist
                    .entry(peer_root)
                    .and_modify(|prev| prev.chain_in_batch(deferred.clone()))
                    .or_insert(deferred);
            }
            for (peer_root, cf) in fx.self_peer_closeness_to_persist {
                self_peer_closeness_to_persist.insert(peer_root, cf);
            }
            if let Some(prefs) = fx.self_prefs_to_persist {
                self_prefs_to_persist = Some(prefs);
            }
            dissolved_peers_to_purge.extend(fx.dissolved_peers_to_purge);
            rejected_soft_peers.extend(fx.rejected_soft_peers);
            cas_records_to_purge.extend(fx.cas_records_to_purge);
            indictment_silent_purges.extend(fx.indictment_silent_purges);
            tier3_slashes.extend(fx.tier3_slashes);
            member_vouched_group_evictions.extend(fx.member_vouched_group_evictions);
            group_member_departures.extend(fx.group_member_departures);
            deterministic_scopes_to_grant.extend(fx.deterministic_scopes_to_grant);
            tribunal_cases_dirty.extend(fx.tribunal_cases_dirty);
            peers_to_promote_to_standing.extend(fx.peers_to_promote_to_standing);
            has_accepted_group_induction |= fx.has_accepted_group_induction;
            for (req, init) in fx.receipts_to_send {
                if let Some(slot) = receipt_reqs.iter_mut().find(|(existing, _)| {
                    existing.scope_id == req.scope_id && existing.entity_id == req.entity_id
                }) {
                    *slot = (req, init);
                } else {
                    receipt_reqs.push((req, init));
                }
            }
            if let Some(vg) = fx.venue_grant_to_send {
                venue_grants.push(vg);
            }
            if let Some(cr) = fx.chat_receipt_emitted {
                chat_receipts_emitted.push(cr);
            }
        }
        if let Some(rev) = target_rev {
            guard.synced_records_revision = guard.synced_records_revision.max(rev);
        }
    }
    let mut wrote_any = persist_self_peer_edges(
        backend,
        social,
        persist_mutex,
        self_peer_edges_to_persist,
    )
    .await;
    for (peer_root, cf) in self_peer_closeness_to_persist {
        if let Ok(wf) = build_self_peer_closeness_fact(peer_root, &cf) {
            let _ = put_self_rel_fact(
                backend,
                social,
                derive_self_peer_closeness_record_id(&peer_root),
                wf,
                PersistMode::Batched,
            )
            .await;
            wrote_any = true;
        }
    }
    if let Some(prefs) = self_prefs_to_persist
        && let Ok(wf) = build_self_prefs_fact(&prefs)
    {
        let _ = put_self_rel_fact(
            backend,
            social,
            derive_self_prefs_record_id(),
            wf,
            PersistMode::Batched,
        )
        .await;
        wrote_any = true;
    }
    for (gid, departed_root) in group_member_departures {
        let group_scope = ScopeId::from_group_id(GroupId(gid), ScopeTier::ZERO);
        let (remaining_roots, maybe_meta_update) = {
            let guard = social.lock().await;
            let active: Vec<[u8; 32]> = get_active_group_members(&guard.rel, &gid)
                .into_iter()
                .map(|m| m.member_root)
                .filter(|&r| r != departed_root)
                .collect();
            let gscope_bytes = group_scope.into_bytes();
            let meta_eid = derive_channel_meta_record_id(&gscope_bytes);
            let meta_opt = guard
                .rel
                .get_record(&gscope_bytes, &meta_eid)
                .filter(|f| !f.is_tombstone)
                .and_then(|f| f.decode_value::<ChannelMetaFacet>().ok())
                .filter(|cm| cm.member_roots != active)
                .map(|mut cm| {
                    cm.member_roots = active.clone();
                    (gscope_bytes, meta_eid, cm)
                });
            (active, meta_opt)
        };
        if !remaining_roots.is_empty() {
            let typed_rem: Vec<RootId> = remaining_roots
                .iter()
                .copied()
                .map(RootId::from_raw_bytes)
                .collect();
            let _ = backend
                .ensure_explicit_ratchet_scope(
                    group_scope,
                    typed_rem,
                    vec![RootId::from_raw_bytes(departed_root)],
                )
                .await;
            if let Some((gscope_bytes, meta_eid, cm)) = maybe_meta_update
                && let Ok(mwf) = build_channel_meta_fact(gscope_bytes, &cm)
                && let Ok(menc) = encode_rel_wire_fact(&mwf)
            {
                let targets: Vec<RootId> = remaining_roots
                    .iter()
                    .copied()
                    .filter(|&r| r != lrid)
                    .map(RootId::from_raw_bytes)
                    .collect();
                if let Ok(mrec) = backend
                    .put_record_with_persist(
                        PutRecordRequest {
                            scope_id: group_scope,
                            entity_id: EntityId::from_raw_bytes(meta_eid),
                            parent_fold: ParentFold::zero(),
                            edit_kind: RecordEditKind::Edit,
                            policy: ScopePolicy::ExplicitRatchetMembers,
                            payload: OpaqueRecordPayload::from_vec(menc),
                            custody_targets: targets.clone(),
                            extra_direct_peers: targets,
                            custody_ack: CustodyAckTracking::Untracked,
                        },
                        PersistMode::Batched,
                    )
                    .await
                {
                    let mut guard = social.lock().await;
                    let _ =
                        apply_fabric_record_locked(&mut guard, mrec, backend.blob_streamer(), false);
                }
            }
            wrote_any = true;
        }
    }
    if !peers_to_promote_to_standing.is_empty() {
        let confirmed_standing: Vec<RootId> = {
            let guard = social.lock().await;
            let lrid_now = guard.identity.local_root_id.into_bytes();
            peers_to_promote_to_standing
                .into_iter()
                .filter(|rid| {
                    let rb = rid.as_bytes();
                    !is_peer_blocked(&guard.rel, rb)
                        && !has_active_inbound_pair_no_contact(&guard.rel, &lrid_now, rb)
                        && is_active_standing_edge(&get_self_peer_edge(&guard.rel, rb))
                })
                .collect()
        };
        if !confirmed_standing.is_empty() {
            for rid in confirmed_standing {
                backend.promote_peer_to_standing(rid).await;
            }
            policy_dirty = true;
            wrote_any = true;
            emit_wrapped(
                events_tx,
                "contacts_changed",
                json!({ "source": "friend_invite_accepted" }),
            );
        }
    }
    for (sid, writers) in deterministic_scopes_to_grant {
        ensure_det_scope_with(backend, sid, writers).await;
    }
    let indict_plan = crate::verified_kernels::plan_indictment_effect_execution_order_kernel(
        !tier3_slashes.is_empty(),
        !indictment_silent_purges.is_empty(),
        !member_vouched_group_evictions.is_empty(),
        policy_dirty,
    );
    execute_indictment_side_effects(
        backend,
        social,
        indictment_silent_purges,
        tier3_slashes,
        member_vouched_group_evictions,
    )
    .await;
    if indict_plan.contact_policy_sync_phase == crate::verified_kernels::INDICT_PHASE_CONTACT_POLICY_SYNC {
        let mode = if rejected_soft_peers.is_empty() || !dissolved_peers_to_purge.is_empty() {
            PersistMode::Batched
        } else {
            PersistMode::Immediate
        };
        sync_contact_policy_with(backend, social, mode).await;
    }
    if !rejected_soft_peers.is_empty() {
        let standing_set: HashSet<RootId> = {
            let guard = social.lock().await;
            rejected_soft_peers
                .iter()
                .map(|(rid, _)| *rid)
                .filter(|rid| is_active_standing_edge(&get_self_peer_edge(&guard.rel, rid.as_bytes())))
                .collect()
        };
        for (rid, pid) in rejected_soft_peers {
            if !standing_set.contains(&rid) {
                backend
                    .disconnect_or_purge_peer(pid, PurgeDisposition::DisconnectOnly)
                    .await;
            }
        }
        sync_contact_policy_with(backend, social, PersistMode::Immediate).await;
    }
    if !cas_records_to_purge.is_empty() {
        backend
            .purge_local_records(cas_records_to_purge.into_iter().collect(), Vec::new())
            .await;
    }
    for cid in tribunal_cases_dirty {
        let _ = maybe_resolve_tribunal_case_with(backend, social, cid, 1, true).await;
    }
    if !dissolved_peers_to_purge.is_empty() {
        let purge_vec: Vec<DeviceId> = dissolved_peers_to_purge.into_iter().collect();
        let mode = if is_live_push {
            PersistMode::Immediate
        } else {
            PersistMode::Batched
        };
        backend
            .disconnect_or_purge_peers_with_persist(
                &purge_vec,
                PurgeDisposition::DissolveFriendship,
                mode,
            )
            .await;
        persist_notif_dedupe_ring(backend, social, persist_mutex).await;
        wrote_any = true;
        emit_wrapped(events_tx, "contacts_changed", json!({ "source": "dissolve" }));
    }
    for (ticket, soft) in tickets_to_dial {
        let mode = if soft {
            PairModeKind::SoftBridge
        } else {
            PairModeKind::StandingContact
        };
        backend.spawn_dial_ticket(ticket, mode);
    }
    for (req, init) in receipt_reqs {
        dispatch_receipt_with_scope_init_opt(backend, social, req, init, PersistMode::Batched)
            .await;
        wrote_any = true;
    }
    for (event_id, guest_root, addr) in venue_grants {
        wrote_any |= grant_tier1_venue_for_guest_with(
            backend,
            social,
            lrid,
            event_id,
            guest_root,
            addr,
            PersistMode::Batched,
        )
        .await;
    }
    wrote_any |= reconcile_missing_tier1_venue_grants_with(backend, social, false).await;
    let pending_accepted_induction = has_accepted_group_induction || {
        let guard = social.lock().await;
        has_unreconciled_accepted_group_inductions(&guard, &lrid)
    };
    if pending_accepted_induction {
        wrote_any |= reconcile_accepted_group_inductions_with(
            backend,
            social,
            PersistMode::Batched,
        )
        .await;
    }
    wrote_any |= top_up_and_reconcile_open_tribunal_panels_with(backend, social).await;
    if notif_dirty {
        persist_notif_dedupe_ring(backend, social, persist_mutex).await;
    }
    if wrote_any || notif_dirty || policy_dirty {
        backend.flush_pending_persistence().await;
    }
    if is_live_push {
        for (ch, is_read) in chat_receipts_emitted {
            emit_wrapped(events_tx, "chat_receipt", json!({ "channel": ch, "isRead": is_read }));
        }
        for scope_hex in pushed_scopes {
            emit_wrapped(events_tx, "feed_updated", json!({ "scopeId": scope_hex }));
        }
    }
}

pub(crate) async fn sync_backend_caches_with(
    backend: &Arc<dyn SpacetimeBackend>,
    social: &Arc<AsyncMutex<SocialState>>,
    events_tx: &broadcast::Sender<String>,
    persist_mutex: &Arc<AsyncMutex<()>>,
    is_live_push: bool,
) {
    let target_rev = backend.records_revision();
    let already_synced = {
        let guard = social.lock().await;
        target_rev != 0 && guard.synced_records_revision == target_rev
    };
    if already_synced {
        let (identity, presence, now_ms) = tokio::join!(
            backend.identity_snapshot(),
            backend.presence_snapshot(),
            backend.spacetime_now_ms(),
        );
        let has_pending_induction = {
            let mut guard = social.lock().await;
            let lh = identity.handle.as_str().to_string();
            let lrid = identity.local_root_id.into_bytes();
            guard.identity = identity;
            guard.presence = presence;
            guard.now_ms = now_ms.get().max(now_unix_ms());
            guard.index_root_handle(lrid, &lh);
            has_unreconciled_accepted_group_inductions(&guard, &lrid)
        };
        if has_pending_induction
            && reconcile_accepted_group_inductions_with(
                backend,
                social,
                PersistMode::Batched,
            )
            .await
        {
            backend.flush_pending_persistence().await;
        }
        return;
    }
    let mut records = backend.list_records().await;
    records.sort_by_key(|r| (r.hlc.physical.get(), r.hlc.logical.get()));
    ingest_records_and_drain_effects(
        backend,
        social,
        events_tx,
        persist_mutex,
        records,
        Some(target_rev),
        is_live_push,
    )
    .await;
}

pub(crate) async fn handle_fabric_event(
    backend: &Arc<dyn SpacetimeBackend>,
    social: &Arc<AsyncMutex<SocialState>>,
    events_tx: &broadcast::Sender<String>,
    persist_mutex: &Arc<AsyncMutex<()>>,
    ev: FabricEvent,
) {
    match ev {
        FabricEvent::RecordIngested { record } => {
            ingest_records_and_drain_effects(
                backend,
                social,
                events_tx,
                persist_mutex,
                vec![record],
                None,
                true,
            )
            .await;
        }
        FabricEvent::PresenceChanged
        | FabricEvent::ContactsChanged
        | FabricEvent::ConstellationChanged => {
            let (identity, presence, now_ms, seeds) = tokio::join!(
                backend.identity_snapshot(),
                backend.presence_snapshot(),
                backend.spacetime_now_ms(),
                backend.persisted_standing_friend_seeds(),
            );
            let (emitted_new_friend, standing_edges_to_heal, stale_dev_edges) = {
                let mut guard = social.lock().await;
                let lh = identity.handle.as_str().to_string();
                let lrid_bytes = identity.local_root_id.into_bytes();
                if let Ok(mut pf) = guard.purged_filter.write() {
                    pf.known_root_sig_vks.insert(
                        lrid_bytes,
                        identity.suite03_vk.as_bytes().to_vec(),
                    );
                    for p in presence.values() {
                        if *blake3::hash(p.sig_vk.as_bytes()).as_bytes() == p.root_id.into_bytes() {
                            pf.known_root_sig_vks
                                .insert(p.root_id.into_bytes(), p.sig_vk.as_bytes().to_vec());
                        }
                        if p.revocation.is_revoked() {
                            pf.blocked_or_revoked_roots.insert(p.root_id.into_bytes());
                        }
                    }
                }
                guard.identity = identity;
                guard.presence = presence;
                guard.now_ms = now_ms.get().max(now_unix_ms());
                guard.index_root_handle(lrid_bytes, &lh);
                #[derive(Default)]
                struct PeerEdgeHealDelta {
                    promote_standing: bool,
                    primary_device_hint: Option<[u8; 32]>,
                    standing_ticket_hint: Option<String>,
                    handle_hint: Option<String>,
                    display_name_hint: Option<String>,
                }
                let mut edges_to_heal: BTreeMap<[u8; 32], PeerEdgeHealDelta> = BTreeMap::new();
                let mut stale_devs: Vec<[u8; 32]> = Vec::new();
                for seed in &seeds {
                    let dev_b = seed.device_id.into_bytes();
                    let rid_b = seed
                        .root_id
                        .map(RootId::into_bytes)
                        .or_else(|| {
                            guard
                                .presence
                                .values()
                                .find(|p| {
                                    p.primary_device_id == seed.device_id
                                        || p.device_ids.contains(&seed.device_id)
                                })
                                .map(|p| p.root_id.into_bytes())
                        })
                        .unwrap_or(dev_b);
                    if rid_b == [0u8; 32]
                        || rid_b == lrid_bytes
                        || is_peer_blocked(&guard.rel, &rid_b)
                        || has_active_inbound_pair_no_contact(&guard.rel, &lrid_bytes, &rid_b)
                    {
                        continue;
                    }
                    let edge = get_self_peer_edge(&guard.rel, &rid_b);
                    if edge.is_quarantined_or_non_standing() {
                        continue;
                    }
                    let mut delta = PeerEdgeHealDelta::default();
                    let mut changed = false;
                    if !edge.is_intro_accepted() {
                        delta.promote_standing = true;
                        changed = true;
                    }
                    if dev_b != [0u8; 32] && edge.primary_device_hint != Some(dev_b) {
                        delta.primary_device_hint = Some(dev_b);
                        changed = true;
                    }
                    if edge.standing_ticket_hint().is_none()
                        && let Some(clean) = seed
                            .ticket_uri
                            .as_ref()
                            .and_then(|u| sanitize_standing_ticket_uri(u.as_str()))
                    {
                        delta.standing_ticket_hint = Some(clean);
                        changed = true;
                    }
                    if edge.handle_hint.is_none()
                        && let Some(ref sh) = seed.handle
                        && !sh.as_str().trim().is_empty()
                    {
                        delta.handle_hint = Some(sh.as_str().to_string());
                        changed = true;
                    }
                    if edge.display_name_hint.is_none()
                        && let Some(ref dn) = seed.display_name_hint
                        && !dn.as_str().trim().is_empty()
                    {
                        delta.display_name_hint = Some(dn.as_str().to_string());
                        changed = true;
                    }
                    if changed {
                        let entry = edges_to_heal.entry(rid_b).or_default();
                        entry.promote_standing |= delta.promote_standing;
                        if delta.primary_device_hint.is_some() {
                            entry.primary_device_hint = delta.primary_device_hint;
                        }
                        if entry.standing_ticket_hint.is_none() {
                            entry.standing_ticket_hint = delta.standing_ticket_hint;
                        }
                        if entry.handle_hint.is_none() {
                            entry.handle_hint = delta.handle_hint;
                        }
                        if entry.display_name_hint.is_none() {
                            entry.display_name_hint = delta.display_name_hint;
                        }
                    }
                }
                for (&typed_rid, pres) in &guard.presence {
                    let rid_b = typed_rid.into_bytes();
                    let dev_b = pres.primary_device_id.into_bytes();
                    let has_unaccepted_intro = guard
                        .rel
                        .attr_facts(ATTR_INTRODUCTION)
                        .into_iter()
                        .filter(|f| !f.is_tombstone)
                        .filter_map(|f| f.decode_value::<IntroductionFacet>().ok())
                        .any(|intro| {
                            let involves_pair = (intro.party_a_root == lrid_bytes && intro.party_b_root == rid_b)
                                || (intro.party_b_root == lrid_bytes && intro.party_a_root == rid_b);
                            involves_pair && intro.status_code != crate::verified_kernels::INTRO_STATUS_ACCEPTED
                        });
                    if rid_b == [0u8; 32]
                        || rid_b == lrid_bytes
                        || !pres.online.is_online()
                        || pres.revocation.is_revoked()
                        || pres.mode.is_soft_bridge()
                        || has_unaccepted_intro
                        || is_peer_blocked(&guard.rel, &rid_b)
                        || has_active_inbound_pair_no_contact(&guard.rel, &lrid_bytes, &rid_b)
                    {
                        continue;
                    }
                    let edge = get_self_peer_edge(&guard.rel, &rid_b);
                    let mut removed_stale_for_this_peer = false;
                    let mut migrated_ticket = None;
                    let mut migrated_handle = None;
                    let mut migrated_dn = None;
                    if dev_b != [0u8; 32]
                        && dev_b != rid_b
                        && guard
                            .rel
                            .first_entity_attr_fact(&dev_b, ATTR_SELF_PEER_EDGE)
                            .is_some_and(|f| !f.is_tombstone)
                    {
                        let dev_edge = get_self_peer_edge(&guard.rel, &dev_b);
                        if edge.standing_ticket_hint().is_none() {
                            migrated_ticket = dev_edge.standing_ticket_hint().map(ToString::to_string);
                        }
                        if edge.handle_hint.is_none() {
                            migrated_handle = dev_edge.handle_hint;
                        }
                        if edge.display_name_hint.is_none() {
                            migrated_dn = dev_edge.display_name_hint;
                        }
                        stale_devs.push(dev_b);
                        removed_stale_for_this_peer = true;
                    }
                    if edge.is_quarantined_or_non_standing() {
                        continue;
                    }
                    let mut changed = removed_stale_for_this_peer;
                    let mut promote_standing = false;
                    if !edge.is_intro_accepted() {
                        promote_standing = true;
                        changed = true;
                    }
                    let next_dev_hint =
                        (dev_b != [0u8; 32] && edge.primary_device_hint != Some(dev_b))
                            .then_some(dev_b);
                    if next_dev_hint.is_some() {
                        changed = true;
                    }
                    if migrated_dn.is_none()
                        && edge.display_name_hint.is_none()
                        && let Some(ref dn) = pres.display_name_hint
                        && !dn.as_str().trim().is_empty()
                    {
                        migrated_dn = Some(dn.as_str().to_string());
                        changed = true;
                    }
                    if changed {
                        let entry = edges_to_heal.entry(rid_b).or_default();
                        entry.promote_standing |= promote_standing;
                        if next_dev_hint.is_some() {
                            entry.primary_device_hint = next_dev_hint;
                        }
                        if entry.standing_ticket_hint.is_none() {
                            entry.standing_ticket_hint = migrated_ticket;
                        }
                        if entry.handle_hint.is_none() {
                            entry.handle_hint = migrated_handle;
                        }
                        if entry.display_name_hint.is_none() {
                            entry.display_name_hint = migrated_dn;
                        }
                    }
                }
                let current_friends = collect_active_bilateral_friend_roots(&guard);
                guard
                    .known_bilateral_friend_roots
                    .retain(|r| current_friends.contains(r));
                let mut new_roots: Vec<[u8; 32]> = current_friends
                    .iter()
                    .copied()
                    .filter(|r| !guard.known_bilateral_friend_roots.contains(r))
                    .collect();
                new_roots.sort();
                let mut emitted = false;
                for rid in new_roots {
                    let notif = {
                        let g = &mut *guard;
                        let view = SocialNotifView::new(&g.identity, &g.presence, &g.rel, g.now_ms, g.active_conversation_id.as_deref(), g.app_in_foreground);
                        evaluate_new_friend_notification(&view, &mut g.notif_zset, &mut g.notified_dedupe_ring, rid, g.now_ms)
                    };
                    guard.known_bilateral_friend_roots.insert(rid);
                    if let Some(payload) = notif {
                        guard.notif_outbox.send(events_tx, payload.to_string());
                        emitted = true;
                    }
                }
                (emitted, edges_to_heal, stale_devs)
            };
            if !standing_edges_to_heal.is_empty() || !stale_dev_edges.is_empty() {
                let self_scope = ScopeId::self_root(backend.local_root_id().await);
                for dev_b in stale_dev_edges {
                    if let Ok(tomb) = backend
                        .delete_record(
                            self_scope,
                            EntityId::from_raw_bytes(derive_self_peer_edge_record_id(&dev_b)),
                            ParentFold::zero(),
                            ScopePolicy::SelfOnly,
                            Vec::new(),
                        )
                        .await
                    {
                        let mut g = social.lock().await;
                        let _ = apply_fabric_record_locked(&mut g, tomb, backend.blob_streamer(), false);
                    }
                }
                for (rid_b, delta) in standing_edges_to_heal {
                    // Serialize under `persist_mutex` (`persist_mutex` -> `social.lock()`) and apply healing
                    // as a targeted delta merge against the current live `SelfPeerEdge`, never clobbering
                    // concurrent block/dissolve/invite/mute/follow mutations (`SM-22`).
                    let _lk = persist_mutex.lock().await;
                    let wf_opt = {
                        let guard = social.lock().await;
                        let lrid_now = guard.identity.local_root_id.into_bytes();
                        if is_peer_blocked(&guard.rel, &rid_b)
                            || has_active_inbound_pair_no_contact(&guard.rel, &lrid_now, &rid_b)
                        {
                            None
                        } else {
                            let mut live_edge = get_self_peer_edge(&guard.rel, &rid_b);
                            if live_edge.is_quarantined_or_non_standing() {
                                None
                            } else {
                                let mut merged_changed = false;
                                if delta.promote_standing && !live_edge.is_intro_accepted() {
                                    merged_changed |= live_edge.transition_to_standing(None);
                                }
                                if let Some(dev_h) = delta.primary_device_hint
                                    && live_edge.primary_device_hint != Some(dev_h)
                                {
                                    live_edge.primary_device_hint = Some(dev_h);
                                    merged_changed = true;
                                }
                                if live_edge.set_ticket_hint_if_none(delta.standing_ticket_hint) {
                                    merged_changed = true;
                                }
                                if live_edge.handle_hint.is_none()
                                    && let Some(hh) = delta.handle_hint
                                {
                                    live_edge.handle_hint = Some(hh);
                                    merged_changed = true;
                                }
                                if live_edge.display_name_hint.is_none()
                                    && let Some(dn) = delta.display_name_hint
                                {
                                    live_edge.display_name_hint = Some(dn);
                                    merged_changed = true;
                                }
                                merged_changed
                                    .then(|| {
                                        build_self_peer_edge_fact_in_rel(
                                            &guard.rel, rid_b, &live_edge,
                                        )
                                        .ok()
                                    })
                                    .flatten()
                            }
                        }
                    };
                    if let Some(wf) = wf_opt {
                        let _ = put_self_rel_fact(
                            backend,
                            social,
                            derive_self_peer_edge_record_id(&rid_b),
                            wf,
                            PersistMode::Batched,
                        )
                        .await;
                    }
                }
                backend.flush_pending_persistence().await;
            }
            sync_contact_policy_with(backend, social, PersistMode::Immediate).await;
            let _ = reconcile_missing_tier1_venue_grants_with(backend, social, true).await;
            let has_pending_reconcile_inductions = {
                let guard = social.lock().await;
                let lrid = guard.identity.local_root_id.into_bytes();
                guard.rel.attr_facts(ATTR_GROUP_INDUCTION).into_iter().any(|f| {
                    !f.is_tombstone
                        && f.decode_value::<GroupInductionFacet>().is_ok_and(|ind| {
                            ind.status_code == mycelium_data::GROUP_INDUCTION_STATUS_ACCEPTED
                                && ind.inductor_root == lrid
                        })
                })
            };
            if has_pending_reconcile_inductions
                && reconcile_accepted_group_inductions_with(
                    backend,
                    social,
                    PersistMode::Batched,
                )
                .await
            {
                backend.flush_pending_persistence().await;
            }
            let _ = top_up_and_reconcile_open_tribunal_panels_with(backend, social).await;
            if emitted_new_friend {
                persist_notif_dedupe_ring(backend, social, persist_mutex).await;
            }
            emit_wrapped(events_tx, "feed_updated", json!({ "source": "contacts" }));
        }
        FabricEvent::CustodyAcked { entity_id } => {
            let now_ms = backend.spacetime_now_ms().await.get().max(now_unix_ms());
            let eid = entity_id.into_bytes();
            social.lock().await.custody_acked_ms.entry(eid).or_insert(now_ms);
            emit_wrapped(
                events_tx,
                "feed_updated",
                json!({ "custodyAcked": hex::encode(eid) }),
            );
        }
        FabricEvent::ApkUpdateReady(status) => {
            emit_wrapped(events_tx, "apk_update_ready", status);
        }
    }
}

// ---------------------------------------------------------------------------
// Micro-DBSP Z-Set Single-Fire Notification Adapter -> domain::notifications
// ---------------------------------------------------------------------------

struct SocialNotifView<'a> {
    identity: &'a FabricIdentitySnapshot,
    presence: &'a BTreeMap<RootId, PrincipalPresence>,
    rel: &'a SpacetimeRelStore,
    now_ms: u64,
    active_conversation_id: Option<&'a str>,
    app_in_foreground: bool,
    local_display_name: String,
}

impl<'a> SocialNotifView<'a> {
    fn new(
        identity: &'a FabricIdentitySnapshot,
        presence: &'a BTreeMap<RootId, PrincipalPresence>,
        rel: &'a SpacetimeRelStore,
        now_ms: u64,
        active_conversation_id: Option<&'a str>,
        app_in_foreground: bool,
    ) -> Self {
        let lrid = identity.local_root_id.into_bytes();
        let local_display_name = rel
            .first_entity_attr_fact(&lrid, ATTR_PROFILE_META)
            .and_then(|f| f.decode_value::<ProfileMetaFacet>().ok())
            .map(|m| m.display_name)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| {
                let d = identity.display_name.as_str().trim();
                if d.is_empty() {
                    identity.handle.as_str().to_string()
                } else {
                    d.to_string()
                }
            });
        Self {
            identity,
            presence,
            rel,
            now_ms,
            active_conversation_id,
            app_in_foreground,
            local_display_name,
        }
    }
}

impl NotificationLookup for SocialNotifView<'_> {
    fn local_root_id(&self) -> [u8; 32] { self.identity.local_root_id.into_bytes() }
    fn local_display_name(&self) -> &str { &self.local_display_name }
    fn rel(&self) -> &SpacetimeRelStore { self.rel }
    fn app_in_foreground(&self) -> bool { self.app_in_foreground }
    fn active_conversation_id(&self) -> Option<&str> { self.active_conversation_id }
    fn resolve_identity(&self, root_id: &[u8; 32]) -> NotificationIdentity {
        let (root_hex, handle, display_name) = resolve_identity_strings_from_parts(self.identity, self.presence, self.rel, root_id);
        NotificationIdentity { root_hex, handle, display_name }
    }
    fn is_peer_blocked(&self, root_id: &[u8; 32]) -> bool { is_peer_blocked(self.rel, root_id) }
    fn is_peer_muted(&self, root_id: &[u8; 32], handle: &str) -> bool { is_peer_muted_in_rel(self.rel, root_id, handle) }
    fn is_known_friend(&self, root_id: &[u8; 32]) -> bool { is_known_friend_from_parts(self.identity, self.presence, self.rel, root_id) }
    fn is_close_friend(&self, root_id: &[u8; 32]) -> bool {
        is_close_friend_from_parts(self.identity.local_root_id, self.presence, self.rel, self.now_ms.max(now_unix_ms()) / 1000, root_id)
    }
    fn effective_rsvp_status(&self, event_id: &[u8; 32], ev: &EventAnchor, root_id: &[u8; 32]) -> u8 {
        evaluate_effective_rsvp_in_rel(self.rel, ScopeId::local_board().into_bytes(), event_id, ev, root_id, self.now_ms.max(now_unix_ms()))
    }
    fn is_content_owned_by_local(&self, content_id: &[u8; 32]) -> bool {
        let lrid = self.identity.local_root_id.into_bytes();
        self.rel.first_entity_attr_fact(content_id, ATTR_CONTENT_ANCHOR).is_some_and(|f| f.author_root == lrid)
    }
    fn is_wall_note_on_local_wall(&self, content_id: &[u8; 32]) -> bool {
        let lrid = self.identity.local_root_id.into_bytes();
        get_content_anchor(self.rel, content_id)
            .is_some_and(|(_, a)| matches!(a.surface, ContentSurface::WallNote { wall_owner } if wall_owner == lrid))
    }
    fn find_local_chat_target(&self, msg_entity_id: &[u8; 32]) -> Option<([u8; 32], String, Option<[u8; 32]>)> {
        let lrid = self.identity.local_root_id.into_bytes();
        let (fact, anchor) = get_content_anchor(self.rel, msg_entity_id)?;
        if fact.author_root != lrid { return None; }
        match anchor.surface {
            ContentSurface::ChatMsg { channel_scope, channel_id, channel_kind, .. } => {
                let ev_id = if let ChannelKind::Event(eid) = channel_kind { Some(eid) } else { None };
                Some((channel_scope, channel_id, ev_id))
            }
            _ => None,
        }
    }
    fn channel_archived(&self, channel_scope: &[u8; 32]) -> bool { get_self_channel_edge(self.rel, channel_scope).archived }
    fn channel_title(&self, channel_scope: &[u8; 32]) -> Option<String> { get_channel_meta(self.rel, channel_scope).and_then(|(_, cm)| cm.title) }
    fn content_id_str_for(&self, content_id: &[u8; 32]) -> String { resolve_content_id_str(self.rel, content_id) }
    fn event_anchor(&self, event_id: &[u8; 32]) -> Option<EventAnchor> { get_event_anchor(self.rel, event_id).map(|(_, ev)| ev) }
    fn local_board_opted_in(&self) -> bool { get_self_prefs(self.rel).local_board_opted_in }
    fn group_title(&self, group_id: &[u8; 32]) -> Option<String> { get_group_anchor(self.rel, group_id).map(|(_, g)| g.title) }
    fn is_active_group_member(&self, group_id: &[u8; 32], root_id: &[u8; 32]) -> bool { is_active_group_member(self.rel, group_id, root_id) }
}

pub(crate) fn seed_hydrated_notification_dedupe_keys(state: &mut SocialState) {
    for k in collect_hydrated_notification_dedupe_keys(&state.rel, state.identity.local_root_id.into_bytes()) {
        let _ = domain_fire_notif_zset(&mut state.notif_zset, &mut state.notified_dedupe_ring, k);
    }
}

pub(crate) fn maybe_emit_gathering_cancel_notification(
    guard: &mut SocialState,
    events_tx: &broadcast::Sender<String>,
    record: &FabricRecord,
    prev_ev: &EventAnchor,
    was_target: bool,
) -> bool {
    if !record.is_tombstone { return false; }
    let view = SocialNotifView::new(&guard.identity, &guard.presence, &guard.rel, guard.now_ms, guard.active_conversation_id.as_deref(), guard.app_in_foreground);
    if let Some(payload) = evaluate_gathering_cancel_notification(
        &view, &mut guard.notif_zset, &mut guard.notified_dedupe_ring,
        record.entity_id.into_bytes(), record.author_root_id.into_bytes(), record.hlc.physical.get(), prev_ev, was_target,
    ) {
        guard.notif_outbox.send(events_tx, payload.to_string());
        true
    } else {
        false
    }
}

pub(crate) fn maybe_emit_notification_from_delta(
    guard: &mut SocialState,
    events_tx: &broadcast::Sender<String>,
    delta: &RelZDelta,
    prev_event: Option<&EventAnchor>,
) -> bool {
    let view = SocialNotifView::new(&guard.identity, &guard.presence, &guard.rel, guard.now_ms, guard.active_conversation_id.as_deref(), guard.app_in_foreground);
    let payloads = evaluate_delta_notifications(&view, &mut guard.notif_zset, &mut guard.notified_dedupe_ring, delta, prev_event);
    let emitted = !payloads.is_empty();
    for p in payloads {
        guard.notif_outbox.send(events_tx, p.to_string());
    }
    emitted
}

fn resolve_identity_strings_from_parts(
    identity: &FabricIdentitySnapshot,
    presence: &BTreeMap<RootId, PrincipalPresence>,
    rel: &SpacetimeRelStore,
    root_id: &[u8; 32],
) -> (String, String, String) {
    let lrid = identity.local_root_id.into_bytes();
    if *root_id == lrid {
        let handle = identity.handle.as_str().to_string();
        let dn = identity.display_name.as_str().trim();
        let display_name = if dn.is_empty() { handle.clone() } else { dn.to_string() };
        return (hex::encode(lrid), handle, display_name);
    }
    let dom_pres = presence
        .get(&RootId::from_raw_bytes(*root_id))
        .filter(|p| !p.revocation.is_revoked())
        .map(principal_presence_to_domain);
    let core = resolve_remote_identity_from_store(rel, root_id, dom_pres.as_ref());
    (core.root_hex, core.handle, core.display_name)
}

// ---------------------------------------------------------------------------
// Total Left-Outer-Join Identity Projection & Covering-Index View Builders
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub(crate) struct ProjectedIdentity {
    pub(crate) root_id: [u8; 32],
    pub(crate) root_hex: String,
    pub(crate) peer_id_hex: String,
    pub(crate) handle: String,
    pub(crate) display_name: String,
    pub(crate) bio: String,
    pub(crate) avatar_data_url: Option<String>,
    pub(crate) avatar_color_hex: String,
    pub(crate) short_tag: String,
    pub(crate) initials: String,
    pub(crate) is_online: bool,
}

/// Canonical Total Left-Outer-Join Identity Projection backed by `domain::contacts_view::resolve_remote_identity_from_store`.
/// Used everywhere so profile updates propagate instantaneously to all historical content with zero stale copies.
pub(crate) fn resolve_identity_projection(
    guard: &SocialState,
    mycblob: &MycblobStreamer,
    root_id: &[u8; 32],
) -> ProjectedIdentity {
    let lrid = guard.identity.local_root_id.into_bytes();
    if *root_id == lrid {
        let (root_hex, handle, display_name) =
            resolve_identity_strings_from_parts(&guard.identity, &guard.presence, &guard.rel, root_id);
        let initials = initials_for_name(&display_name, &handle);
        return ProjectedIdentity {
            root_id: lrid,
            avatar_color_hex: avatar_color_hex_for_seed(&root_hex),
            short_tag: short_tag_for_root(&lrid),
            root_hex,
            peer_id_hex: hex::encode(guard.identity.local_peer_id.as_bytes()),
            handle,
            display_name,
            bio: guard.identity.bio.as_str().to_string(),
            avatar_data_url: hydrate_data_url_opt(
                guard
                    .identity
                    .avatar_bytes
                    .as_ref()
                    .map(ProfileImageBytes::as_bytes),
                guard.identity.avatar_mime.as_ref().map(MimeType::as_str),
            ),
            initials,
            is_online: true,
        };
    }

    let dom_pres = guard
        .presence
        .get(&RootId::from_raw_bytes(*root_id))
        .filter(|p| !p.revocation.is_revoked())
        .map(principal_presence_to_domain);
    let core = resolve_remote_identity_from_store(&guard.rel, root_id, dom_pres.as_ref());
    let avatar_data_url = hydrate_cas_data_url(mycblob, core.avatar_ref.as_ref());
    ProjectedIdentity {
        root_id: core.root_id,
        root_hex: core.root_hex,
        peer_id_hex: hex::encode(core.primary_device_id),
        handle: core.handle,
        display_name: core.display_name,
        bio: core.bio,
        avatar_data_url,
        avatar_color_hex: core.avatar_color_hex,
        short_tag: core.short_tag,
        initials: core.initials,
        is_online: core.is_online,
    }
}

pub(crate) fn resolve_intro_partner_root(guard: &SocialState, id: &[u8; 32]) -> Option<[u8; 32]> {
    resolve_intro_partner_root_in_rel(&guard.rel, guard.identity.local_root_id.as_bytes(), id)
}

pub(crate) fn resolve_id_to_root(guard: &SocialState, id: &[u8; 32]) -> [u8; 32] {
    let did = DeviceId::from_raw_bytes(*id);
    let rid = RootId::from_raw_bytes(*id);
    if did == guard.identity.local_peer_id || rid == guard.identity.local_root_id {
        return guard.identity.local_root_id.into_bytes();
    }
    if guard
        .identity
        .device_manifest
        .devices
        .iter()
        .any(|d| d.device_id == *id)
    {
        return guard.identity.local_root_id.into_bytes();
    }
    if let Some(p) = guard.presence.get(&rid).or_else(|| {
        guard
            .presence
            .values()
            .find(|p| p.primary_device_id == did || p.device_ids.contains(&did))
    }) {
        if p.root_id.as_bytes() != p.primary_device_id.as_bytes() {
            return p.root_id.into_bytes();
        }
        return resolve_intro_partner_root(guard, id).unwrap_or_else(|| p.root_id.into_bytes());
    }
    if let Some(rid) = resolve_intro_partner_root(guard, id) {
        return rid;
    }
    for (peer_root, edge) in all_self_peer_edges(&guard.rel) {
        if edge.primary_device_hint.as_ref() == Some(id)
            || edge
                .standing_ticket_hint()
                .and_then(crate::domain::contacts_view::extract_pair_ticket_peer_id)
                .as_ref()
                == Some(id)
            || edge.dissolved_devices().contains(id)
            || edge.blocked_devices().contains(id)
        {
            return peer_root;
        }
    }
    *id
}

pub(crate) fn apply_indictment_cert_locked(
    guard: &mut SocialState,
    mycblob: &MycblobStreamer,
    stored: &StoredRelFact,
    scope_bytes: [u8; 32],
    rec_ms: u64,
    rec_log: u32,
    is_hydration: bool,
    fx: &mut RecordIngestSideEffects,
) {
    let Ok(ic) = stored.decode_value::<IndictmentCertFacet>() else {
        return;
    };
    let accused_root = ic.cert.accused_peer_id.0;
    let tier = ic.cert.reach_tier.code();
    let entry = guard.indicted_restrictions.entry(accused_root).or_default();
    if tier > entry.reach_tier
        || (tier == entry.reach_tier
            && (ic.is_permanent || ic.expires_at_ms > entry.expires_at_ms))
    {
        entry.reach_tier = tier;
        entry.expires_at_ms = if ic.is_permanent {
            u64::MAX
        } else {
            ic.expires_at_ms
        };
        entry.is_permanent = ic.is_permanent;
    }

    let mut target_eids: BTreeSet<[u8; 32]> = BTreeSet::new();
    let mut target_bao_roots: BTreeSet<[u8; 32]> = BTreeSet::new();
    let is_safe_accused_entity = |rel: &SpacetimeRelStore, entity_id: [u8; 32]| -> bool {
        entity_id != [0u8; 32]
            && entity_id != accused_root
            && !rel.entity_facts(&entity_id).into_iter().any(|f| {
                !f.is_tombstone
                    && matches!(
                        f.attr,
                        ATTR_CONTENT_ANCHOR
                            | ATTR_EVENT_ANCHOR
                            | ATTR_GROUP_ANCHOR
                            | ATTR_PROFILE_META
                            | ATTR_PROFILE_MEDIA
                            | ATTR_CHANNEL_META
                    )
                    && f.author_root != accused_root
            })
    };
    for cand_eid in std::iter::once(ic.primary_entity_id).chain(ic.purge_entity_ids.iter().copied()) {
        if is_safe_accused_entity(&guard.rel, cand_eid) {
            target_eids.insert(cand_eid);
        }
    }
    if let Some(dossier_fact) = guard
        .rel
        .first_entity_attr_fact(&ic.cert.case_id, ATTR_TRIBUNAL_DOSSIER)
        .filter(|f| !f.is_tombstone)
        && let Ok(d) = dossier_fact.decode_value::<TribunalDossierFacet>()
    {
        for eid in collect_indictment_purge_entity_ids_from_rel(&guard.rel, &d) {
            if is_safe_accused_entity(&guard.rel, eid) {
                target_eids.insert(eid);
            }
        }
    }
    fx.cas_records_to_purge
        .extend(purge_stale_report_signals_for_case_locked(
            guard,
            ic.cert.case_id,
            rec_ms,
        ));

    // Harvest any local CAS Cids / BaoRoots attached to the indicted entities BEFORE purging them!
    let mut cas_blob_eids: BTreeSet<[u8; 32]> = BTreeSet::new();
    for &eid in &target_eids {
        for f in guard.rel.entity_facts(&eid) {
            for edge in &f.edges {
                if edge.kind == EDGE_MEDIA_CID && edge.target != [0u8; 32] {
                    let cid_bytes = edge.target;
                    target_bao_roots.insert(cid_bytes);
                    cas_blob_eids.insert(derive_cas_blob_record_id(&Cid(cid_bytes)));
                    if let Ok(Some((_, _raw_bytes, bao_root))) = mycblob.get_cas_blob(&cid_bytes)
                        && bao_root != [0u8; 32]
                    {
                        target_bao_roots.insert(bao_root);
                    }
                    let _ = mycblob.delete_cas_blob(&cid_bytes);
                }
            }
        }
    }

    let rel_eids: Vec<[u8; 32]> = target_eids.iter().copied().collect();
    if !rel_eids.is_empty() {
        let purge_out =
            guard
                .rel
                .silent_indictment_purge_entities(scope_bytes, &rel_eids, rec_ms, rec_log);
        let orphaned_keys = gc_orphaned_cids(guard, mycblob, &purge_out.orphaned_cids);
        fx.cas_records_to_purge.extend(orphaned_keys);
    }
    target_eids.extend(cas_blob_eids);

    let newly_executed = guard.executed_indictment_cases.insert(ic.cert.case_id);
    if newly_executed || is_hydration {
        fx.policy_dirty = true;
        if newly_executed && !is_hydration {
            let mut cur_prefs = fx
                .self_prefs_to_persist
                .clone()
                .unwrap_or_else(|| get_self_prefs(&guard.rel));
            if cur_prefs.record_accounted_verdict(ic.cert.case_id) {
                let lrid = guard.identity.local_root_id.into_bytes();
                let mut reporters: BTreeSet<[u8; 32]> =
                    ic.trigger_reports.iter().map(|r| r.reporter_root).collect();
                reporters.remove(&[0u8; 32]);
                for rep_root in reporters {
                    let cur_st = reporter_standing_for_root(guard, &rep_root);
                    let next_st = crate::verified_kernels::update_reporter_standing_on_verdict_kernel(
                        cur_st, true,
                    );
                    if rep_root == lrid {
                        cur_prefs.local_reporter_standing_q16 = Some(next_st);
                    } else {
                        let base = get_self_peer_edge(&guard.rel, &rep_root);
                        let mut edge = base.clone();
                        edge.reporter_standing_q16 = Some(next_st);
                        fx.self_peer_edges_to_persist
                            .push((rep_root, DeferredSelfPeerEdge::new(&base, edge)));
                    }
                }
                fx.self_prefs_to_persist = Some(cur_prefs);
            }
        }
        if !target_eids.is_empty() || !target_bao_roots.is_empty() {
            let entities = target_eids.into_iter().map(EntityId::from_raw_bytes).collect();
            let bao_roots = target_bao_roots
                .into_iter()
                .map(BaoRoot::from_raw_bytes)
                .collect();
            fx.indictment_silent_purges
                .push(IndictmentSilentPurge::new(entities, bao_roots));
        }
        if tier >= 2 {
            let mv_groups: Vec<[u8; 32]> = guard
                .rel
                .attr_facts(ATTR_GROUP_ANCHOR)
                .into_iter()
                .filter(|f| !f.is_tombstone)
                .filter_map(|f| {
                    let ga = f.decode_value::<GroupAnchor>().ok()?;
                    matches!(ga.join_policy, GroupJoinPolicy::MemberVouched { .. })
                        .then_some(f.primary_entity)
                })
                .collect();
            let cert_ms = rec_ms.max(ic.cert.verdict_hlc_ms);
            for gid in mv_groups {
                evict_member_from_member_vouched_group_locked(
                    guard,
                    gid,
                    accused_root,
                    cert_ms,
                    rec_log,
                    fx,
                );
            }
        }
        if tier >= 3 {
            let chain: Vec<RootId> = build_voucher_chain_for_accused(guard, accused_root)
                .into_iter()
                .filter(|&r| r != [0u8; 32] && r != accused_root)
                .map(RootId::from_raw_bytes)
                .collect();
            fx.tier3_slashes.push((
                RootId::from_raw_bytes(accused_root),
                VoucherChain::new(chain),
            ));
        }
    }
}

fn evict_member_from_member_vouched_group_locked(
    guard: &mut SocialState,
    gid: [u8; 32],
    accused_root: [u8; 32],
    cause_hlc_ms: u64,
    cause_hlc_log: u32,
    fx: &mut RecordIngestSideEffects,
) {
    if let Some(updated_gm) = deactivate_group_member_in_rel(&mut guard.rel, gid, accused_root, cause_hlc_ms, cause_hlc_log) {
        sync_admission_mirror_from_stored_fact(guard, &updated_gm);
        fx.member_vouched_group_evictions.push((gid, accused_root));
        let lrid = guard.identity.local_root_id.into_bytes();
        if accused_root != lrid && is_active_group_member(&guard.rel, &gid, &lrid) {
            fx.group_member_departures.push((gid, accused_root));
        }
    }
}

pub(crate) async fn execute_indictment_side_effects(
    backend: &Arc<dyn SpacetimeBackend>,
    social: &Arc<AsyncMutex<SocialState>>,
    purges: Vec<IndictmentSilentPurge>,
    slashes: Vec<(RootId, VoucherChain)>,
    evictions: Vec<([u8; 32], [u8; 32])>,
) {
    let plan = crate::verified_kernels::plan_indictment_effect_execution_order_kernel(
        !slashes.is_empty(), !purges.is_empty(), !evictions.is_empty(), false,
    );
    if plan.tier3_slash_phase == crate::verified_kernels::INDICT_PHASE_TIER3_SLASH {
        for (accused, chain) in slashes { let _ = backend.apply_tier3_indictment_slash(accused, chain).await; }
    }
    if plan.silent_purge_phase == crate::verified_kernels::INDICT_PHASE_SILENT_PURGE {
        for purge in purges { let _ = backend.silent_indictment_purge(purge).await; }
    }
    if plan.group_evict_phase == crate::verified_kernels::INDICT_PHASE_GROUP_EVICT {
        let lrid = backend.local_root_id().await.into_bytes();
        for (gid, accused_root) in evictions {
            let can_evict = social.lock().await.rel.first_entity_attr_fact(&group_member_entity_id(gid, lrid), ATTR_GROUP_MEMBER)
                .filter(|f| !f.is_tombstone).and_then(|f| f.decode_value::<GroupMemberFacet>().ok())
                .is_some_and(|gm| gm.active && gm.role.is_steward_or_founder());
            if can_evict {
                let accused_rid = RootId::from_raw_bytes(accused_root);
                let _ = backend.evict_group_voucher_branch(ScopeId::from_group_id(GroupId(gid), ScopeTier::ZERO), vec![accused_rid]).await;
                let _ = backend.evict_group_voucher_branch(ScopeId::from_raw_bytes(SpacetimeScope::group(&gid, 1)), vec![accused_rid]).await;
            }
        }
    }
}

pub(crate) fn resolve_online_peer_sets(guard: &SocialState) -> (HashSet<[u8; 32]>, HashSet<[u8; 32]>) {
    let mut online_pids = HashSet::new();
    let mut online_rids = HashSet::new();
    for p in guard.presence.values() {
        if p.online.is_online() {
            online_pids.insert(p.primary_device_id.into_bytes());
            for d in &p.device_ids {
                online_pids.insert(d.into_bytes());
            }
            online_rids.insert(p.root_id.into_bytes());
        }
    }
    (online_pids, online_rids)
}


pub(crate) fn build_voucher_chain_for_accused(
    guard: &SocialState,
    accused_root: [u8; 32],
) -> Vec<[u8; 32]> {
    build_voucher_chain_from_rel(&guard.rel, accused_root)
}

pub(crate) fn derive_local_juror_ecvrf_keypair(guard: &SocialState) -> EcvrfKeypair {
    derive_juror_ecvrf_keypair_from_sk(guard.identity.suite03_sk.as_bytes())
}

pub(crate) fn all_known_direct_contacts_for_local(guard: &SocialState) -> Vec<[u8; 32]> {
    let lrid = guard.identity.local_root_id.into_bytes();
    let mut out = BTreeSet::new();
    for row in join_state_contacts_6nf(guard) {
        if row.is_friend && row.root_id != lrid && row.root_id != [0u8; 32] {
            out.insert(row.root_id);
        }
    }
    for (rid, edge) in all_self_peer_edges(&guard.rel) {
        if rid != lrid && rid != [0u8; 32] && is_active_standing_edge(&edge) {
            out.insert(rid);
        }
    }
    out.into_iter().collect()
}

pub(crate) fn all_connected_non_self_peer_roots(guard: &SocialState) -> Vec<RootId> {
    let lrid = guard.identity.local_root_id;
    let mut set = BTreeSet::new();
    for (&rid, p) in &guard.presence {
        if rid != lrid && !p.revocation.is_revoked() && !is_peer_blocked(&guard.rel, rid.as_bytes())
        {
            set.insert(rid);
        }
    }
    for row in join_state_contacts_6nf(guard) {
        let tr = RootId::from_raw_bytes(row.root_id);
        if tr != lrid && !is_peer_blocked(&guard.rel, &row.root_id) {
            set.insert(tr);
        }
    }
    set.into_iter().collect()
}

pub(crate) fn local_blind_vertex(guard: &SocialState) -> [u8; 16] {
    derive_blind_vertex_from_sk(guard.identity.suite03_sk.as_bytes())
}

pub(crate) fn build_observed_blind_graph(
    guard: &SocialState,
    excluded_root: Option<[u8; 32]>,
) -> (
    HashMap<[u8; 16], BTreeSet<[u8; 16]>>,
    HashMap<[u8; 32], [u8; 16]>,
) {
    let lrid = guard.identity.local_root_id.into_bytes();
    let lbv = local_blind_vertex(guard);
    let direct = all_known_direct_contacts_for_local(guard);
    let active_edges: Vec<([u8; 32], Vec<[u8; 32]>)> = join_state_contacts_6nf(guard)
        .into_iter()
        .map(|r| (r.root_id, r.active_contact_roots))
        .collect();
    build_observed_blind_graph_from_rel(&guard.rel, lrid, lbv, &direct, &active_edges, excluded_root)
}

pub(crate) fn draft_eligible_jurors_locked(
    guard: &SocialState, case_id: [u8; 32], panel_round: u8, target_size: usize, accused_root: [u8; 32],
    reporter_roots: &[[u8; 32]], reporter_blind_vertices: &[[u8; 16]], existing_jurors: &[[u8; 32]],
) -> (Vec<[u8; 32]>, Vec<JurorDraftTicket>) {
    let (g_blind, root_to_blind) = build_observed_blind_graph(guard, None);
    let direct = all_known_direct_contacts_for_local(guard);
    draft_eligible_jurors_from_rel(
        &guard.rel, &g_blind, &root_to_blind, guard.identity.local_root_id.into_bytes(),
        guard.identity.suite03_vk.as_bytes(), guard.identity.suite03_sk.as_bytes(), &direct,
        spacetime_now_ms(guard), case_id, panel_round, target_size, accused_root,
        reporter_roots, reporter_blind_vertices, existing_jurors,
        |r| active_reach_restriction_for_root(guard, r).0 > 0,
    )
}

pub(crate) async fn top_up_and_reconcile_open_tribunal_panels_with(
    backend: &Arc<dyn SpacetimeBackend>, social: &Arc<AsyncMutex<SocialState>>,
) -> bool {
    let top_ups = {
        let guard = social.lock().await;
        let dossiers = guard.rel.attr_facts(ATTR_TRIBUNAL_DOSSIER);
        if dossiers.is_empty() { return false; }
        let lrid = guard.identity.local_root_id.into_bytes();
        let finalized = collect_finalized_indictment_case_ids_in_rel(&guard.rel);
        let has_local_underfilled = dossiers.iter().any(|df| {
            !df.is_tombstone && df.author_root == lrid
                && df.decode_value::<TribunalDossierFacet>().is_ok_and(|d| {
                    project_dossier_status_in_rel(&guard.rel, &d.case_id, Some(&finalized)).is_open()
                        && d.drafted_jurors.len() < usize::from(d.panel_target_size)
                })
        });
        if !has_local_underfilled { Vec::new() } else {
            let (g_blind, root_to_blind) = build_observed_blind_graph(&guard, None);
            let direct = all_known_direct_contacts_for_local(&guard);
            let base_targets: Vec<[u8; 32]> = all_connected_non_self_peer_roots(&guard).into_iter().map(RootId::into_bytes).collect();
            plan_underfilled_tribunal_top_ups(
                &guard.rel, &g_blind, &root_to_blind, lrid,
                guard.identity.suite03_vk.as_bytes(), guard.identity.suite03_sk.as_bytes(),
                &direct, &base_targets, spacetime_now_ms(&guard),
                |r| active_reach_restriction_for_root(&guard, r).0 > 0,
            )
        }
    };

    let mut wrote_any = false;
    for item in top_ups {
        let case_scope = ScopeId::from_raw_bytes(item.case_scope_bytes);
        let d_writers: Vec<RootId> = item.writer_roots.into_iter().map(RootId::from_raw_bytes).collect();
        let d_targets: Vec<RootId> = item.target_roots.into_iter().map(RootId::from_raw_bytes).collect();
        ensure_det_scope_with(backend, case_scope, d_writers).await;
        let req = PutRecordRequest {
            scope_id: case_scope, entity_id: EntityId::from_raw_bytes(item.case_id),
            parent_fold: ParentFold::zero(), edit_kind: RecordEditKind::Edit,
            policy: ScopePolicy::Contacts2HopFoaf, payload: OpaqueRecordPayload::from_vec(item.dossier_enc),
            custody_targets: Vec::new(), extra_direct_peers: d_targets, custody_ack: CustodyAckTracking::Untracked,
        };
        if let Ok(rec) = backend.put_record_with_persist(req, PersistMode::Immediate).await {
            let mut guard = social.lock().await;
            let _ = apply_fabric_record_locked(&mut guard, rec, backend.blob_streamer(), false);
            wrote_any = true;
        }
    }

    let open_cases: Vec<[u8; 32]> = {
        let guard = social.lock().await;
        let lrid = guard.identity.local_root_id.into_bytes();
        let finalized = collect_finalized_indictment_case_ids_in_rel(&guard.rel);
        guard.rel.attr_facts(ATTR_TRIBUNAL_DOSSIER).into_iter()
            .filter(|f| !f.is_tombstone)
            .filter_map(|f| f.decode_value::<TribunalDossierFacet>().ok())
            .filter(|d| {
                if !project_dossier_status_in_rel(&guard.rel, &d.case_id, Some(&finalized)).is_open()
                    || !d.drafted_jurors.contains(&lrid)
                {
                    return false;
                }
                let ballot_eid = derive_tribunal_ballot_record_id(&d.case_id, &lrid);
                guard.rel.entity_attr_facts(&d.case_id, ATTR_TRIBUNAL_BALLOT).into_iter().any(|bf| {
                    !bf.is_tombstone && bf.record_id == ballot_eid
                        && bf.decode_value::<TribunalBallotFacet>().is_ok_and(|b| {
                            b.phase1_choice_code != crate::domain::tribunal_schema::BALLOT_CHOICE_INDICT || b.phase2_sentence.is_some()
                        })
                })
            })
            .map(|d| d.case_id)
            .collect()
    };
    for cid in open_cases {
        if matches!(maybe_resolve_tribunal_case_with(backend, social, cid, 1, true).await, Ok(Some(_))) {
            wrote_any = true;
        }
    }
    wrote_any
}

pub(crate) async fn maybe_resolve_tribunal_case_with(
    backend: &Arc<dyn SpacetimeBackend>, social: &Arc<AsyncMutex<SocialState>>,
    case_id: [u8; 32], phase: u64, require_local_complete_vote: bool,
) -> Result<Option<Value>, UiError> {
    use mycelium_data::CAPSULE_TOMBSTONE_WIRE_BYTES;
    let plan = {
        let guard = social.lock().await;
        let (g_blind, root_to_blind) = build_observed_blind_graph(&guard, None);
        let direct = all_known_direct_contacts_for_local(&guard);
        let initial_targets: Vec<[u8; 32]> = guard.presence.iter()
            .filter(|(r, p)| **r != guard.identity.local_root_id && !p.revocation.is_revoked() && !is_peer_blocked(&guard.rel, r.as_bytes()))
            .map(|(r, _)| r.into_bytes()).collect();
        plan_tribunal_case_resolution_from_rel(
            &guard.rel, &g_blind, &root_to_blind, guard.identity.local_root_id.into_bytes(),
            guard.identity.suite03_vk.as_bytes(), guard.identity.suite03_sk.as_bytes(),
            &direct, spacetime_now_ms(&guard), case_id, require_local_complete_vote, &initial_targets,
            |r| active_reach_restriction_for_root(&guard, r).0 > 0,
        )?
    };

    match plan {
        TribunalResolutionPlan::Wait => Ok(None),
        TribunalResolutionPlan::ExpandPanel { case_scope_bytes, case_id, next_round, next_target_size, dossier_enc, dossier_writers, target_roots } => {
            let case_scope = ScopeId::from_raw_bytes(case_scope_bytes);
            let writers: Vec<RootId> = dossier_writers.into_iter().map(RootId::from_raw_bytes).collect();
            let targets: Vec<RootId> = target_roots.into_iter().map(RootId::from_raw_bytes).collect();
            ensure_det_scope_with(backend, case_scope, writers).await;
            let req = PutRecordRequest {
                scope_id: case_scope, entity_id: EntityId::from_raw_bytes(case_id),
                parent_fold: ParentFold::zero(), edit_kind: RecordEditKind::Edit,
                policy: ScopePolicy::Contacts2HopFoaf, payload: OpaqueRecordPayload::from_vec(dossier_enc),
                custody_targets: Vec::new(), extra_direct_peers: targets, custody_ack: CustodyAckTracking::Untracked,
            };
            let rec = backend.put_record_with_persist(req, PersistMode::Immediate).await?;
            let _ = apply_fabric_record_locked(&mut *social.lock().await, rec, backend.blob_streamer(), false);
            Ok(Some(json!({ "ok": true, "caseId": hex::encode(case_id), "phase": phase, "verdict": "panel_expanded", "panelRound": next_round, "panelTargetSize": next_target_size })))
        }
        TribunalResolutionPlan::Exonerate { prefs_wf, dossier_scope_bytes, dossier_writers, target_roots } => {
            if let Some(pwf) = prefs_wf {
                let _ = put_self_rel_fact(backend, social, derive_self_prefs_record_id(), pwf, PersistMode::Batched).await;
            }
            let dossier_scope = ScopeId::from_raw_bytes(dossier_scope_bytes);
            let writers: Vec<RootId> = dossier_writers.into_iter().map(RootId::from_raw_bytes).collect();
            let targets: Vec<RootId> = target_roots.into_iter().map(RootId::from_raw_bytes).collect();
            ensure_det_scope_with(backend, dossier_scope, writers).await;
            let tomb_rec = backend.delete_record(dossier_scope, EntityId::from_raw_bytes(case_id), ParentFold::zero(), ScopePolicy::Contacts2HopFoaf, targets).await?;
            let _ = apply_fabric_record_locked(&mut *social.lock().await, tomb_rec, backend.blob_streamer(), false);
            Ok(Some(json!({ "ok": true, "caseId": hex::encode(case_id), "phase": phase, "verdict": "exonerated", "dossierTombstoned": true, "tombstoneWireBytes": CAPSULE_TOMBSTONE_WIRE_BYTES })))
        }
        TribunalResolutionPlan::Indict { prefs_wf, cert_eid, cert_enc, reach_tier, is_perm, exp_ms, log_dur_q16, foaf_scope_bytes, target_roots } => {
            if let Some(pwf) = prefs_wf {
                let _ = put_self_rel_fact(backend, social, derive_self_prefs_record_id(), pwf, PersistMode::Batched).await;
            }
            let targets: Vec<RootId> = target_roots.into_iter().map(RootId::from_raw_bytes).collect();
            let req = PutRecordRequest {
                scope_id: ScopeId::from_raw_bytes(foaf_scope_bytes), entity_id: EntityId::from_raw_bytes(cert_eid),
                parent_fold: ParentFold::zero(), edit_kind: RecordEditKind::Edit,
                policy: ScopePolicy::Contacts2HopFoaf, payload: OpaqueRecordPayload::from_vec(cert_enc),
                custody_targets: Vec::new(), extra_direct_peers: targets, custody_ack: CustodyAckTracking::Untracked,
            };
            let cert_rec = backend.put_record_with_persist(req, PersistMode::Immediate).await?;
            let (purges, slashes, evictions, cas_keys, policy_dirty) = {
                let mut guard = social.lock().await;
                let fx = apply_fabric_record_locked(&mut guard, cert_rec, backend.blob_streamer(), false);
                (fx.indictment_silent_purges, fx.tier3_slashes, fx.member_vouched_group_evictions, fx.cas_records_to_purge, fx.policy_dirty)
            };
            if !cas_keys.is_empty() { backend.purge_local_records(cas_keys, Vec::new()).await; }
            execute_indictment_side_effects(backend, social, purges, slashes, evictions).await;
            if policy_dirty { sync_contact_policy_with(backend, social, PersistMode::Immediate).await; }
            Ok(Some(json!({ "ok": true, "caseId": hex::encode(case_id), "phase": 2, "verdict": "indicted", "reachTier": reach_tier, "isPermanent": is_perm, "expiresAtMs": exp_ms, "logDurationQ16": log_dur_q16 })))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use crate::apk_updater::PeerTrustLineage;
    use crate::fabric::mesh::MeshSpacetimeBackend;
    use crate::fabric::types::{EndpointSpec, FabricHandle, MlDsaVerifyingKey, VaultDirPath};
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
    use mycelium_data::derive_canonical_pair_dm_channel;
    use mycelium_data::relational::EDGE_CHANNEL;
    use crate::cap_isolation::WindowLabel;
    use crate::domain::conversations::short_tag_for_root_hex;
    use crate::fabric::CasCid;
    use crate::ipc::projections::*;
    use crate::mycblob::parse_bao_root_hex;
    use crate::verified_kernels::RSVP_DEADLINE_MODE_NONE;
    use std::time::Duration;
    use crate::apk_updater::evaluate_disjoint_quorum;
    use crate::cap_isolation::is_window_command_authorized;
    use crate::verified_kernels::should_seed_default_home_relay;

    static TEMP_DIR_SEQ: AtomicU64 = AtomicU64::new(1);
    const LOCAL_SOCIAL_STATE_FILE: &str = "local_social_state.mycenc";

    async fn wait_until<F, Fut>(timeout_ms: u64, mut pred: F)
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = bool>,
    {
        let effective_timeout_ms = timeout_ms.max(25_000);
        let start = std::time::Instant::now();
        while !pred().await {
            assert!(
                start.elapsed().as_millis() < u128::from(effective_timeout_ms),
                "timed out after {effective_timeout_ms}ms waiting for mesh condition"
            );
            tokio::time::sleep(Duration::from_millis(35)).await;
        }
    }

    async fn pair_nodes(a: &SovereignUiRuntime, b: &SovereignUiRuntime) -> String {
        let minted = a.dispatch_ipc(WindowLabel::MainShell, "pair_ticket_mint", json!({})).await.unwrap();
        let uri = minted["uri"].as_str().unwrap().to_string();
        let conn = b.dispatch_ipc(WindowLabel::MainShell, "pair_ticket_connect", json!({ "uri": uri })).await.unwrap();
        let a_pid = a.transport().local_peer_id();
        let b_pid = b.transport().local_peer_id();
        let a_rid = a.local_root_id().await;
        let b_rid = b.local_root_id().await;
        if conn["status"] == json!("invite_sent") {
            wait_until(8_000, || async {
                a.sync_backend_caches().await;
                let _ = a.trigger_consensus_pulse().await;
                let _ = b.trigger_consensus_pulse().await;
                let guard = a.social.lock().await;
                get_self_peer_edge(&guard.rel, &b_rid).is_pending_inbound_invite()
            })
            .await;
            a.dispatch_ipc(
                WindowLabel::MainShell,
                "friend_invite_accept",
                json!({ "rootId": hex::encode(b_rid), "peerId": hex::encode(b_rid) }),
            )
            .await
            .unwrap();
        }
        wait_until(8_000, || async {
            a.sync_backend_caches().await;
            b.sync_backend_caches().await;
            let _ = a.trigger_consensus_pulse().await;
            let _ = b.trigger_consensus_pulse().await;
            let a_sees_b = a.has_peer_root_in_live_peers(&b_pid, &b_rid).await
                && is_known_friend_root(&*a.social.lock().await, &b_rid)
                && a.social
                    .lock()
                    .await
                    .rel
                    .first_entity_attr_fact(&b_rid, ATTR_PROFILE_META)
                    .is_some();
            let b_sees_a = b.has_peer_root_in_live_peers(&a_pid, &a_rid).await
                && is_known_friend_root(&*b.social.lock().await, &a_rid)
                && b.social
                    .lock()
                    .await
                    .rel
                    .first_entity_attr_fact(&a_rid, ATTR_PROFILE_META)
                    .is_some();
            a_sees_b && b_sees_a
        })
        .await;
        let _ = a.trigger_consensus_pulse().await;
        let _ = b.trigger_consensus_pulse().await;
        uri
    }

    async fn induct_and_accept_group_member(
        inductor: &SovereignUiRuntime,
        candidate: &SovereignUiRuntime,
        group_id_hex: &str,
    ) {
        let gid = parse_bao_root_hex(group_id_hex).unwrap();
        let cand_rid = candidate.local_root_id().await;
        let cand_hex = hex::encode(cand_rid);
        let already_active_or_pending = {
            let guard = inductor.social.lock().await;
            is_active_group_member(&guard.rel, &gid, &cand_rid)
                || guard.rel.attr_facts(ATTR_GROUP_INDUCTION).into_iter().any(|f| {
                    !f.is_tombstone
                        && f.decode_value::<GroupInductionFacet>().is_ok_and(|ind| {
                            ind.group_id == gid
                                && ind.candidate_root == cand_rid
                                && ind.status_code != mycelium_data::GROUP_INDUCTION_STATUS_REJECTED
                        })
                })
        };
        if !already_active_or_pending {
            inductor
                .dispatch_ipc(
                    WindowLabel::MainShell,
                    "group_member_induct",
                    json!({
                        "groupId": group_id_hex,
                        "candidateRoot": cand_hex,
                        "memberRoot": cand_hex,
                        "peerId": cand_hex,
                    }),
                )
                .await
                .unwrap();
        }
        let mut induction_id_hex = String::new();
        let deadline = tokio::time::Instant::now() + Duration::from_millis(8_000);
        loop {
            {
                let guard = candidate.social.lock().await;
                if is_active_group_member(&guard.rel, &gid, &cand_rid) {
                    break;
                }
                if let Some(id_hex) = guard
                    .rel
                    .attr_facts(ATTR_GROUP_INDUCTION)
                    .into_iter()
                    .filter(|f| !f.is_tombstone)
                    .filter_map(|f| f.decode_value::<GroupInductionFacet>().ok())
                    .find(|ind| {
                        ind.group_id == gid
                            && ind.candidate_root == cand_rid
                            && ind.status_code == mycelium_data::GROUP_INDUCTION_STATUS_PENDING
                    })
                    .map(|ind| hex::encode(ind.induction_id))
                {
                    induction_id_hex = id_hex;
                    break;
                }
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for pending group induction"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        if !induction_id_hex.is_empty() {
            candidate
                .dispatch_ipc(
                    WindowLabel::MainShell,
                    "group_induction_accept",
                    json!({ "inductionId": induction_id_hex, "id": induction_id_hex }),
                )
                .await
                .unwrap();
        }
        wait_until(8_000, || async {
            let _ = inductor.trigger_consensus_pulse().await;
            let _ = candidate.trigger_consensus_pulse().await;
            is_active_group_member(&inductor.social.lock().await.rel, &gid, &cand_rid)
                && is_active_group_member(&candidate.social.lock().await.rel, &gid, &cand_rid)
        })
        .await;
    }

    fn minimal_valid_png() -> Vec<u8> {
        use flate2::{Compression, write::ZlibEncoder};
        use std::io::Write;
        fn crc32(data: &[u8]) -> u32 {
            let mut crc = 0xffff_ffffu32;
            for &b in data {
                crc ^= u32::from(b);
                for _ in 0..8 {
                    crc = if (crc & 1) != 0 { (crc >> 1) ^ 0xedb8_8320 } else { crc >> 1 };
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
        enc.write_all(&[0, 42, 180, 99]).unwrap();
        chunk(b"IDAT", &enc.finish().unwrap(), &mut png);
        chunk(b"IEND", &[], &mut png);
        png
    }

    fn temp_test_dir(tag: &str) -> PathBuf {
        let seq = TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("myc-rt-{tag}-{}-{seq}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn test_01_pairing_cold_restart_and_rootid_canonical_dms() {
        let alice_dir = temp_test_dir("01-alice");
        let bob_dir = temp_test_dir("01-bob");
        let relay_dir = temp_test_dir("01-relay");

        let relay = SovereignUiRuntime::new_in_dir_with_options(&relay_dir, "127.0.0.1:0", "@relay.myc").await.unwrap();
        relay.live_mesh().set_relay_server_mode(true);
        let relay_spec = relay.udp_listen_addr().to_string();

        let alice = SovereignUiRuntime::new_in_dir_with_options(&alice_dir, "127.0.0.1:0", "@alice.myc").await.unwrap();
        let bob = SovereignUiRuntime::new_in_dir_with_options(&bob_dir, "127.0.0.1:0", "@bob.myc").await.unwrap();
        alice.dispatch_ipc(WindowLabel::MainShell, "mesh_update_endpoints", json!({ "relayAddrs": [relay_spec] })).await.unwrap();
        bob.dispatch_ipc(WindowLabel::MainShell, "mesh_update_endpoints", json!({ "relayAddrs": [relay_spec] })).await.unwrap();
        alice.live_mesh().register_with_bridges_and_friends().await;
        bob.live_mesh().register_with_bridges_and_friends().await;

        pair_nodes(&alice, &bob).await;

        let bob_root_hex = hex::encode(bob.local_root_id().await);
        let send1 = alice.dispatch_ipc(WindowLabel::MainShell, "chat_send", json!({ "recipientPeerId": bob_root_hex, "body": "DM before reboot" })).await.unwrap();
        let dm_conv_id = send1["conversationId"].as_str().unwrap().to_string();
        assert_eq!(dm_conv_id, derive_canonical_pair_dm_channel(&alice.local_root_id().await, &bob.local_root_id().await));

        wait_until(8_000, || async {
            let bs = bob.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            bs["chatMessages"].as_array().is_some_and(|a| a.iter().any(|m| m["channel"] == dm_conv_id && m["body"] == "DM before reboot"))
        }).await;

        assert!(bob_dir.join(LOCAL_SOCIAL_STATE_FILE).exists());
        assert!(!bob_dir.join("conversations.json").exists());
        assert!(!bob_dir.join("known_peer_profiles.cbor").exists());
        let old_bob_port = bob.udp_listen_addr().port();
        drop(bob);

        // Alice renames handle while Bob is offline and sends another DM + post!
        alice.dispatch_ipc(WindowLabel::MainShell, "profile_update", json!({ "handle": "@alice-renamed.myc", "displayName": "Alice Renamed" })).await.unwrap();
        let send2 = alice.dispatch_ipc(WindowLabel::MainShell, "chat_send", json!({ "conversationId": dm_conv_id, "body": "DM after handle rename" })).await.unwrap();
        assert_eq!(send2["conversationId"].as_str(), Some(dm_conv_id.as_str()));
        alice.dispatch_ipc(WindowLabel::MainShell, "feed_publish", json!({ "body": "Post while Bob offline", "ring": "RING_FRIENDS" })).await.unwrap();

        let bob2 = SovereignUiRuntime::new_in_dir_with_options(&bob_dir, "127.0.0.1:0", "@bob.myc").await.unwrap();
        assert_ne!(bob2.udp_listen_addr().port(), old_bob_port);

        wait_until(12_000, || async {
            let _ = alice.trigger_consensus_pulse().await;
            let _ = bob2.trigger_consensus_pulse().await;
            let bs = bob2.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            let has_post = bs["posts"].as_array().unwrap().iter().any(|p| p["body"] == "Post while Bob offline");
            let msgs = bs["chatMessages"].as_array();
            let has_dm = msgs.is_some_and(|a| a.iter().any(|m| m["channel"] == dm_conv_id && m["body"] == "DM after handle rename"));
            // Single canonical thread invariant across handle rename!
            let dm_conv_count = bs["conversations"].as_array().unwrap().iter().filter(|c| c["kind"] == "dm").count();
            has_post && has_dm && dm_conv_count == 1
        }).await;

        let _ = std::fs::remove_dir_all(&alice_dir);
        let _ = std::fs::remove_dir_all(&bob_dir);
        let _ = std::fs::remove_dir_all(&relay_dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn test_02_media_attachments_mycblob_ranges_and_audio_prohibition() {
        let alice = SovereignUiRuntime::new_temp("02-alice").await.unwrap();
        let bob = SovereignUiRuntime::new_temp("02-bob").await.unwrap();
        pair_nodes(&alice, &bob).await;

        let png = minimal_valid_png();
        let uploaded = alice.dispatch_ipc(WindowLabel::MainShell, "media_upload_scrub", json!({
            "dataBase64": BASE64_STANDARD.encode(&png),
            "filename": "photo.png",
            "mime": "image/png",
        })).await.unwrap();
        let media_uri = uploaded["mediaUri"].as_str().unwrap();
        let range = alice.dispatch_ipc(WindowLabel::MainShell, "mycblob_range_read", json!({
            "uri": media_uri, "range": "bytes=0-15",
        })).await.unwrap();
        assert_eq!(range["status"].as_u64(), Some(206));

        // Arbitrary file upload allowed in chat (allowAnyFile = true), rejected on feed without allowAnyFile.
        let pdf_bytes = b"%PDF-1.4 simulated document attachment payload";
        let file_up = alice.dispatch_ipc(WindowLabel::MainShell, "media_upload_scrub", json!({
            "dataBase64": BASE64_STANDARD.encode(pdf_bytes), "filename": "notes.pdf",
            "mime": "application/pdf", "allowAnyFile": true,
        })).await.unwrap();
        assert_eq!(file_up["mediaKind"], "file");

        // Audio prohibition enforcement!
        let fake_mp3 = b"ID3\x03\x00\x00\x00\x00\x00\x00\xff\xfb\x90\x00";
        assert!(alice.dispatch_ipc(WindowLabel::MainShell, "media_upload_scrub", json!({
            "dataBase64": BASE64_STANDARD.encode(fake_mp3), "filename": "voice.mp3", "mime": "audio/mpeg", "allowAnyFile": true,
        })).await.is_err());

        // > 12 MiB post-compression cap rejection (incompressible cryptographic stream)
        let mut huge = vec![0u8; 13 * 1024 * 1024];
        blake3::Hasher::new().update(b"incompressible-13m").finalize_xof().fill(&mut huge);
        assert!(alice.dispatch_ipc(WindowLabel::MainShell, "chat_send", json!({
            "recipientPeerId": hex::encode(bob.local_root_id().await),
            "mediaBase64": BASE64_STANDARD.encode(&huge), "mediaFilename": "huge.bin", "mediaMime": "application/octet-stream",
        })).await.is_err());

        // Real 2-step client flow: `media_upload_scrub` -> `mediaUri` -> `feed_publish`, `chat_send`, `feed_comment`, `wall_post_publish`
        let img_only_post = alice.dispatch_ipc(WindowLabel::MainShell, "feed_publish", json!({
            "body": "", "ring": "RING_FRIENDS",
            "mediaUri": media_uri,
            "mediaMime": uploaded["mediaMime"],
            "mediaFilename": uploaded["mediaFilename"],
        })).await.unwrap();
        let img_post_id = img_only_post["post"]["id"].as_str().unwrap().to_string();
        assert!(img_only_post["post"]["mediaDataUrl"].as_str().is_some_and(|s| s.starts_with("data:image/")));

        alice.dispatch_ipc(WindowLabel::MainShell, "feed_publish", json!({
            "body": "Photo post", "ring": "RING_FRIENDS",
            "mediaUri": media_uri,
            "mediaMime": uploaded["mediaMime"],
            "mediaFilename": uploaded["mediaFilename"],
        })).await.unwrap();

        let img_comment = alice.dispatch_ipc(WindowLabel::MainShell, "feed_comment", json!({
            "postId": img_post_id,
            "body": "",
            "mediaUri": media_uri,
            "mediaMime": uploaded["mediaMime"],
        })).await.unwrap();
        assert!(img_comment["comment"]["mediaDataUrl"].as_str().is_some_and(|s| s.starts_with("data:image/")));

        let bob_rid = hex::encode(bob.local_root_id().await);
        let img_wall = alice.dispatch_ipc(WindowLabel::MainShell, "wall_post_publish", json!({
            "peerId": bob_rid,
            "body": "",
            "mediaUri": media_uri,
            "mediaMime": uploaded["mediaMime"],
        })).await.unwrap();
        assert!(img_wall["wallPost"]["mediaDataUrl"].as_str().is_some_and(|s| s.starts_with("data:image/")));

        // PDF scrubbed with allowAnyFile=true must be rejected on feed_publish, accepted on chat_send via mediaUri
        assert!(alice.dispatch_ipc(WindowLabel::MainShell, "feed_publish", json!({
            "body": "Should reject PDF on feed", "ring": "RING_FRIENDS",
            "mediaUri": file_up["mediaUri"], "mediaMime": file_up["mediaMime"], "mediaFilename": file_up["mediaFilename"],
        })).await.is_err());

        let ch = alice.dispatch_ipc(WindowLabel::MainShell, "chat_send", json!({
            "recipientPeerId": bob_rid,
            "body": "Here is PDF",
            "mediaUri": file_up["mediaUri"], "mediaFilename": file_up["mediaFilename"], "mediaMime": file_up["mediaMime"],
        })).await.unwrap()["conversationId"].as_str().unwrap().to_string();

        wait_until(8_000, || async {
            let bs = bob.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            let posts = bs["posts"].as_array().unwrap();
            let has_img = posts.iter().any(|p| p["body"] == "Photo post" && p["mediaDataUrl"].as_str().is_some_and(|s| s.starts_with("data:image/")));
            let has_img_only = posts.iter().any(|p| p["id"] == img_post_id && p["body"] == "" && p["mediaDataUrl"].as_str().is_some_and(|s| s.starts_with("data:image/")));
            let has_img_comment = posts.iter().any(|p| p["id"] == img_post_id && p["comments"].as_array().is_some_and(|cs| cs.iter().any(|c| c["mediaDataUrl"].as_str().is_some_and(|s| s.starts_with("data:image/")))));
            let has_file = bs["chatMessages"].as_array().is_some_and(|a| a.iter().any(|m| m["channel"] == ch && m["mediaKind"] == "file" && m["mediaFilename"] == "notes.pdf"));
            has_img && has_img_only && has_img_comment && has_file
        }).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn test_03_threads_reposts_mentions_and_persisted_unique_notifications() {
        let alice_dir = temp_test_dir("03-alice");
        let alice = SovereignUiRuntime::new_in_dir_with_options(&alice_dir, "127.0.0.1:0", "@alice.myc").await.unwrap();
        let bob = SovereignUiRuntime::new_temp("03-bob").await.unwrap();
        pair_nodes(&alice, &bob).await;

        let mut alice_events = alice.subscribe_events();
        let root_post = alice.dispatch_ipc(WindowLabel::MainShell, "feed_publish", json!({ "body": "Root post", "ring": "RING_FRIENDS" })).await.unwrap();
        let root_id = root_post["post"]["id"].as_str().unwrap().to_string();

        wait_until(8_000, || async {
            let bs = bob.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            bs["posts"].as_array().unwrap().iter().any(|p| p["id"] == root_id)
        }).await;

        // Bob sends depth-1 reply, then depth-2 reply, plus @alice.myc mention & comment
        let rep1 = bob.dispatch_ipc(WindowLabel::MainShell, "feed_publish", json!({
            "body": "Depth 1 reply @alice.myc", "parentPostId": root_id, "ring": "RING_FRIENDS",
        })).await.unwrap();
        let rep1_id = rep1["post"]["id"].as_str().unwrap().to_string();
        bob.dispatch_ipc(WindowLabel::MainShell, "feed_publish", json!({
            "body": "Depth 2 nested reply", "parentPostId": rep1_id, "ring": "RING_FRIENDS",
        })).await.unwrap();
        bob.dispatch_ipc(WindowLabel::MainShell, "feed_comment", json!({
            "postId": root_id, "body": "Direct comment!",
        })).await.unwrap();

        // Bob SELF_ONLY mention MUST NOT leak or notify Alice!
        bob.dispatch_ipc(WindowLabel::MainShell, "feed_publish", json!({
            "body": "Secret @alice.myc note", "ring": "RING_SELF",
        })).await.unwrap();

        wait_until(8_000, || async {
            let tr = alice.dispatch_ipc(WindowLabel::MainShell, "feed_thread", json!({ "postId": root_id })).await;
            tr.is_ok_and(|t| {
                t["replies"].as_array().is_some_and(|r| r.len() >= 2 && r[0]["depth"] == 1 && r[1]["depth"] == 2)
                    && t["comments"].as_array().is_some_and(|c| !c.is_empty())
            })
        }).await;

        let mut notifs = Vec::new();
        while let Ok(raw) = alice_events.try_recv() {
            let v: Value = serde_json::from_str(&raw).unwrap();
            if v["type"] == "notification_dispatch" { notifs.push(v); }
        }
        assert!(notifs.iter().any(|n| {
            ((n["category"] == "mention"
                && n["dedupeKey"].as_str().is_some_and(|k| k.starts_with("mention:")))
                || (n["category"] == "post_reply"
                    && n["dedupeKey"].as_str().is_some_and(|k| k.starts_with("comment:"))))
                && n["title"].as_str().is_some_and(|t| !t.is_empty())
                && n["body"].as_str().is_some_and(|b| !b.is_empty())
        }));
        assert!(!notifs.iter().any(|n| n["body"].as_str().is_some_and(|b| b.contains("Secret"))));

        // Persist notifications & restart Alice -> zero notification storm on reconnect!
        alice.flush_pending_persistence().await;
        drop(alice);
        let alice2 = SovereignUiRuntime::new_in_dir_with_options(&alice_dir, "127.0.0.1:0", "@alice.myc").await.unwrap();
        let mut a2_events = alice2.subscribe_events();
        let _ = alice2.trigger_consensus_pulse().await;
        let _ = bob.trigger_consensus_pulse().await;
        tokio::time::sleep(Duration::from_millis(350)).await;
        let mut restart_notifs = 0usize;
        while let Ok(raw) = a2_events.try_recv() {
            let v: Value = serde_json::from_str(&raw).unwrap();
            if v["type"] == "notification_dispatch" { restart_notifs += 1; }
        }
        assert_eq!(restart_notifs, 0, "persisted dedupe must block restart notification storms");
        let _ = std::fs::remove_dir_all(&alice_dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn test_04_universal_spacetime_edit_tombstone_shedding_and_preimage_forgery_rejection() {
        let alice = SovereignUiRuntime::new_temp("04-alice").await.unwrap();
        let bob = SovereignUiRuntime::new_temp("04-bob").await.unwrap();
        pair_nodes(&alice, &bob).await;

        // 1. Feed edit & delete -> 56B envelope + 0B tombstone payload shedding (`152B`)
        let p = alice.dispatch_ipc(WindowLabel::MainShell, "feed_publish", json!({ "body": "Initial post", "ring": "RING_FRIENDS" })).await.unwrap();
        let pid = p["post"]["id"].as_str().unwrap().to_string();
        alice.dispatch_ipc(WindowLabel::MainShell, "feed_edit", json!({ "postId": pid, "body": "Edited post" })).await.unwrap();
        wait_until(8_000, || async {
            let bs = bob.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            bs["posts"].as_array().unwrap().iter().any(|x| x["id"] == pid && x["body"] == "Edited post" && x["isEdited"] == true)
        }).await;
        alice.dispatch_ipc(WindowLabel::MainShell, "feed_delete", json!({ "postId": pid })).await.unwrap();
        wait_until(8_000, || async {
            let bs = bob.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            !bs["posts"].as_array().unwrap().iter().any(|x| x["id"] == pid)
        }).await;

        let post_scope = SpacetimeScope::feed(&alice.local_root_id().await, SCOPE_RING_FRIENDS);
        let post_eid = derive_entity_id(&pid);
        let tomb = bob.stored_capsule(&post_scope, &post_eid).await.unwrap();
        assert!(tomb.header.is_tombstone());
        assert_eq!(tomb.auth_envelope_56.len(), 56);
        assert!(tomb.encrypted_payload.is_empty() && tomb.encrypted_payload.capacity() == 0);
        assert_eq!(tomb.header.to_bytes().len() + tomb.auth_envelope_56.len(), 152);
        // Tombstone absorbs subsequent live edits!
        assert!(alice.upsert_scoped_capsule(post_scope, post_eid, [0u8; 16], b"resurrect attempt", true).await.is_err());

        // 2. Dual-authority Wall Post delete: Bob posts on Alice's wall -> Alice (wall owner) deletes!
        let wp = bob.dispatch_ipc(WindowLabel::MainShell, "wall_post_publish", json!({
            "targetRootId": hex::encode(alice.local_root_id().await),
            "body": "Hello Alice's wall!",
        })).await.unwrap();
        let wid = wp["wallPost"]["id"].as_str().unwrap().to_string();
        wait_until(8_000, || async {
            let s = alice.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            s["localProfile"]["wallPosts"].as_array().unwrap().iter().any(|w| w["id"] == wid)
        }).await;
        alice.dispatch_ipc(WindowLabel::MainShell, "wall_post_delete", json!({ "wallPostId": wid })).await.unwrap();
        wait_until(8_000, || async {
            let s = bob.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            let ahex = hex::encode(alice.live_mesh().local_peer_id());
            s["peers"][&ahex]["wallPosts"].as_array().is_some_and(|w| !w.iter().any(|x| x["id"] == wid))
        }).await;

        // 3. 192-bit preimage-nonce insider forgery rejection!
        let dm_scope = SpacetimeScope::pair(&alice.local_root_id().await, &bob.local_root_id().await);
        // Register Alice's P_0 on Bob by having Alice send a DM first, then Bob attempts to forge a frame pretending author=Alice & sender_device=Alice!
        let alice_dm = alice.dispatch_ipc(WindowLabel::MainShell, "chat_send", json!({
            "recipientPeerId": hex::encode(bob.local_root_id().await), "body": "legit anchor establishment",
        })).await.unwrap();
        let mid = alice_dm["message"]["id"].as_str().unwrap().to_string();
        wait_until(8_000, || async { bob.stored_capsule(&dm_scope, &derive_entity_id(&mid)).await.is_some() }).await;

        let mut forged = bob.stored_capsule(&dm_scope, &derive_entity_id(&mid)).await.unwrap();
        forged.header.entity_id = [0x99u8; 32];
        forged.auth_envelope_56[16..40].copy_from_slice(&[0x77u8; 24]); // bogus random nonce!
        assert!(
            alice.backend().ingest_external_capsule(forged).await.is_err(),
            "forged 192-bit preimage nonce MUST be rejected"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn test_05_dm_custody_pin_archive_and_spacetime_receipts() {
        let alice = SovereignUiRuntime::new_temp("05-alice").await.unwrap();
        let bob = SovereignUiRuntime::new_temp("05-bob").await.unwrap();
        pair_nodes(&alice, &bob).await;

        let bob_rid = hex::encode(bob.local_root_id().await);
        let s1 = alice.dispatch_ipc(WindowLabel::MainShell, "chat_send", json!({ "recipientPeerId": bob_rid, "body": "Receipt test 1" })).await.unwrap();
        let ch = s1["conversationId"].as_str().unwrap().to_string();
        let m1_id = s1["message"]["id"].as_str().unwrap().to_string();
        let m1_ts = s1["message"]["timestampMs"].as_u64().unwrap_or(0);

        // Bob receives -> Alice advances to "received"; Bob focuses conversation -> Alice advances to "read"!
        wait_until(8_000, || async {
            let bs = bob.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            bs["chatMessages"].as_array().is_some_and(|a| a.iter().any(|m| m["channel"] == ch && m["id"] == m1_id))
        }).await;
        wait_until(8_000, || async {
            let al = alice.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            al["chatMessages"].as_array().is_some_and(|a| a.iter().any(|m| m["channel"] == ch && m["id"] == m1_id && m["receiptStatus"] == "received"))
        }).await;

        // Focusing without `visibleUpToTimestampMs` must NOT emit READ receipts (prevents receipt-before-render race).
        bob.dispatch_ipc(WindowLabel::MainShell, "ui_focus_state", json!({ "activeConversationId": ch, "appInForeground": true })).await.unwrap();
        let _ = alice.trigger_consensus_pulse().await;
        tokio::time::sleep(Duration::from_millis(120)).await;
        let al_pre_vis = alice.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
        assert!(
            al_pre_vis["chatMessages"].as_array().is_some_and(|a| a.iter().any(|m| m["channel"] == ch && m["id"] == m1_id && m["receiptStatus"] == "received")),
            "focus without visibleUpToTimestampMs must keep status at received (never race ahead of UI render)"
        );

        // Once UI reports the message as rendered via `visibleUpToTimestampMs`, READ advances.
        bob.dispatch_ipc(WindowLabel::MainShell, "ui_focus_state", json!({ "activeConversationId": ch, "appInForeground": true, "visibleUpToTimestampMs": m1_ts })).await.unwrap();
        wait_until(8_000, || async {
            let al = alice.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            al["chatMessages"].as_array().is_some_and(|a| a.iter().any(|m| m["channel"] == ch && m["id"] == m1_id && m["receiptStatus"] == "read"))
        }).await;

        // Pin & Archive toggles
        let pin = bob.dispatch_ipc(WindowLabel::MainShell, "conversation_pin_toggle", json!({ "conversationId": ch })).await.unwrap();
        assert_eq!(pin["pinned"], true);
        let arch = bob.dispatch_ipc(WindowLabel::MainShell, "conversation_archive_toggle", json!({ "conversationId": ch })).await.unwrap();
        assert_eq!(arch["archived"], true);
        let bs = bob.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
        assert!(bs["archivedConversations"].as_array().unwrap().iter().any(|c| c["id"] == ch));

        // Bob cannot locally OR remotely delete/tombstone Alice's authored DM, whereas Alice's author delete DOES sync to Bob!
        let dm_scope = SpacetimeScope::pair(&alice.local_root_id().await, &bob.local_root_id().await);
        assert!(
            bob.dispatch_ipc(WindowLabel::MainShell, "chat_delete", json!({ "messageId": m1_id }))
                .await
                .is_err(),
            "non-author partner must not be able to chat_delete author's DM"
        );
        assert!(
            bob.tombstone_scoped_capsule(dm_scope, derive_entity_id(&m1_id))
                .await
                .is_err(),
            "partner local delete_record must reject tombstoning author's DM"
        );
        assert!(alice.decrypted_capsule_payload(&dm_scope, &derive_entity_id(&m1_id)).await.is_some());
        alice.dispatch_ipc(WindowLabel::MainShell, "chat_delete", json!({ "messageId": m1_id })).await.unwrap();
        wait_until(8_000, || async {
            let bs_del = bob.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            !bs_del["chatMessages"].as_array().unwrap().iter().any(|m| m["id"] == m1_id)
        }).await;

        let s2 = alice.dispatch_ipc(WindowLabel::MainShell, "chat_send", json!({ "recipientPeerId": bob_rid, "body": "Receipt test 2" })).await.unwrap();
        let m2_id = s2["message"]["id"].as_str().unwrap().to_string();
        wait_until(8_000, || async {
            let bs_new = bob.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            bs_new["chatMessages"].as_array().is_some_and(|a| a.iter().any(|m| m["id"] == m2_id))
        }).await;
        bob.dispatch_ipc(WindowLabel::MainShell, "conversation_delete", json!({ "conversationId": ch })).await.unwrap();
        let _ = alice.trigger_consensus_pulse().await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        let bs2 = bob.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
        assert!(!bs2["chatMessages"].as_array().unwrap().iter().any(|m| m["channel"] == ch));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn online_receipt_watermark_skips_cloaked_custody_bundle() {
        use crate::fabric::trace::{FabricTraceKind, FabricTraceSink};
        let alice = SovereignUiRuntime::new_temp("receipt-no-custody-a").await.unwrap();
        let bob = SovereignUiRuntime::new_temp("receipt-no-custody-b").await.unwrap();
        pair_nodes(&alice, &bob).await;
        let sink = Arc::new(FabricTraceSink::new_enabled(crate::fabric::types::RecordCount::new(256)));
        bob.backend().attach_trace_sink(Some(Arc::clone(&sink)));
        let bob_rid = hex::encode(bob.local_root_id().await);
        let sent = alice
            .dispatch_ipc(
                WindowLabel::MainShell,
                "chat_send",
                json!({ "recipientPeerId": bob_rid, "body": "Receipt custody skip check" }),
            )
            .await
            .unwrap();
        let msg_id = sent["message"]["id"].as_str().unwrap().to_string();
        wait_until(8_000, || async {
            let bs = bob.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            bs["chatMessages"].as_array().is_some_and(|a| a.iter().any(|m| m["id"] == msg_id))
        })
        .await;
        wait_until(8_000, || async {
            let al = alice.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            al["chatMessages"].as_array().is_some_and(|a| {
                a.iter()
                    .any(|m| m["id"] == msg_id && m["receiptStatus"] == "received")
            })
        })
        .await;
        let events = sink.snapshot();
        assert!(
            events.iter().any(|ev| matches!(
                ev.kind,
                FabricTraceKind::RecordSealed { custody_fanout, .. } if custody_fanout.get() == 0
            )),
            "online receipt watermark must be sealed without a cloaked custody bundle"
        );
        assert!(
            !events.iter().any(|ev| matches!(ev.kind, FabricTraceKind::CustodyStored { .. })),
            "online receipt watermark must not store/fanout a cloaked custody capsule"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn v102_responder_standing_endpoints_hydrate_into_friends_on_upgrade_boot() {
        let personal_dir = temp_test_dir("v102-upg-personal");
        let bob_dir = temp_test_dir("v102-upg-bob");
        let carol_dir = temp_test_dir("v102-upg-carol");
        let personal = SovereignUiRuntime::new_in_dir_with_options(&personal_dir, "127.0.0.1:0", "@personal.myc").await.unwrap();
        let bob = SovereignUiRuntime::new_in_dir_with_options(&bob_dir, "127.0.0.1:0", "@bob.myc").await.unwrap();
        let carol = SovereignUiRuntime::new_in_dir_with_options(&carol_dir, "127.0.0.1:0", "@carol.myc").await.unwrap();
        personal.backend().set_inbound_invite_quarantine(InboundInviteQuarantine::AcceptAsStanding).await;
        let (p_ticket, _) = personal.backend().mint_pair_ticket().await.unwrap();
        bob.backend().connect_pair_ticket(&p_ticket, PairModeKind::StandingContact).await.unwrap();
        carol.backend().connect_pair_ticket(&p_ticket, PairModeKind::StandingContact).await.unwrap();
        let b_rid = bob.local_root_id().await;
        let c_rid = carol.local_root_id().await;
        wait_until(8_000, || async {
            let pres = personal.backend().presence_snapshot().await;
            pres.contains_key(&RootId::from_raw_bytes(b_rid))
                && pres.contains_key(&RootId::from_raw_bytes(c_rid))
        }).await;
        assert!(!is_active_standing_edge(&SelfPeerEdge::default()));
        personal.flush_pending_persistence().await;
        drop(bob);
        drop(carol);
        drop(personal);

        // Simulate a pre-upgrade v1.0.2 vault whose responder persisted default `SelfPeerEdge`
        // (no `intro_accepted`, no `standing_ticket_hint`) despite standing transport endpoints.
        // Rewrite the persisted edges offline (no live runtime presence healer can race the rewrite).
        {
            let offline_backend = MeshSpacetimeBackend::new_in_dir_with_options(
                &VaultDirPath::new(personal_dir.clone()),
                &EndpointSpec::try_from_str("127.0.0.1:0").unwrap(),
                &FabricHandle::try_from_social_str("@personal.myc").unwrap(),
            )
            .await
            .unwrap();
            let lrid = offline_backend.local_root_id().await.into_bytes();
            let self_scope = ScopeId::self_root(RootId::from_raw_bytes(lrid));
            for fr_rid in [b_rid, c_rid] {
                let wf = build_self_peer_edge_fact(fr_rid, &SelfPeerEdge::default()).unwrap();
                let enc = encode_rel_wire_fact(&wf).unwrap();
                offline_backend
                    .put_record_with_persist(
                        PutRecordRequest {
                            scope_id: self_scope,
                            entity_id: EntityId::from_raw_bytes(derive_self_peer_edge_record_id(&fr_rid)),
                            parent_fold: ParentFold::zero(),
                            edit_kind: RecordEditKind::Edit,
                            policy: ScopePolicy::SelfOnly,
                            payload: OpaqueRecordPayload::from_vec(enc),
                            custody_targets: Vec::new(),
                            extra_direct_peers: Vec::new(),
                            custody_ack: CustodyAckTracking::Untracked,
                        },
                        PersistMode::Immediate,
                    )
                    .await
                    .unwrap();
            }
            offline_backend.flush_pending_persistence().await;
        }

        let upgraded = SovereignUiRuntime::new_in_dir_with_options(&personal_dir, "127.0.0.1:0", "@personal.myc").await.unwrap();
        let st = upgraded.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
        let peers = st["peers"].as_object().unwrap();
        assert!(
            peers.values().any(|p| p["rootId"] == hex::encode(b_rid) && p["isFriend"] == json!(true)),
            "Bob must hydrate from endpoints.mycenc standing entries as friend on upgrade boot: {peers:?}"
        );
        assert!(
            peers.values().any(|p| p["rootId"] == hex::encode(c_rid) && p["isFriend"] == json!(true)),
            "Carol must hydrate from endpoints.mycenc standing entries as friend on upgrade boot: {peers:?}"
        );
        assert_eq!(st["pendingFriendInvites"], json!([]));
        let _ = std::fs::remove_dir_all(&personal_dir);
        let _ = std::fs::remove_dir_all(&bob_dir);
        let _ = std::fs::remove_dir_all(&carol_dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn test_06_gatherings_tier1_going_only_venue_secrecy_and_rsvp_deadlines() {
        let alice = SovereignUiRuntime::new_temp("06-alice").await.unwrap();
        let bob = SovereignUiRuntime::new_temp("06-bob").await.unwrap();
        let carol = SovereignUiRuntime::new_temp("06-carol").await.unwrap();
        pair_nodes(&alice, &bob).await;
        pair_nodes(&alice, &carol).await;

        let bob_rid_hex = hex::encode(bob.local_root_id().await);
        let carol_rid_hex = hex::encode(carol.local_root_id().await);
        let starts = now_unix_secs() + 7_200;
        let created = alice.dispatch_ipc(WindowLabel::MainShell, "gathering_create", json!({
            "title": "Solstice Supper", "publicAreaHint": "Eastside Park",
            "exactVenueAddress": "42 Secret Grove", "startsUnixS": starts,
            "rsvpDeadlineMode": 1, "rsvpDeadlineValue": 1_800,
            "invitedRoots": [bob_rid_hex, carol_rid_hex],
        })).await.unwrap();
        let ev_id = created["gathering"]["eventId"].as_str().unwrap().to_string();

        // Both Bob and Carol see public hint, NEITHER sees Tier-1 exactVenueAddress before RSVP Going!
        wait_until(8_000, || async {
            let bs = bob.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            let cs = carol.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            bs["gatherings"].as_array().unwrap().iter().any(|g| g["eventId"] == ev_id && g["venueUnlocked"] == false && g["exactVenueAddress"].is_null())
                && cs["gatherings"].as_array().unwrap().iter().any(|g| g["eventId"] == ev_id && g["venueUnlocked"] == false && g["exactVenueAddress"].is_null())
        }).await;

        // Bob RSVPs Going -> Tier-1 key granted ONLY to Bob; Carol still cannot see secret address!
        bob.dispatch_ipc(WindowLabel::MainShell, "gathering_rsvp", json!({ "eventId": ev_id, "status": "going" })).await.unwrap();
        carol.dispatch_ipc(WindowLabel::MainShell, "gathering_rsvp", json!({ "eventId": ev_id, "status": "maybe" })).await.unwrap();

        wait_until(8_000, || async {
            let bs = bob.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            bs["gatherings"].as_array().unwrap().iter().any(|g| g["eventId"] == ev_id && g["venueUnlocked"] == true && g["exactVenueAddress"] == "42 Secret Grove")
                && bs["conversations"].as_array().unwrap().iter().any(|c| c["eventId"] == ev_id)
        }).await;
        let cs = carol.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
        assert!(cs["gatherings"].as_array().unwrap().iter().any(|g| g["eventId"] == ev_id && g["exactVenueAddress"].is_null()));

        // Advance simulated clock past RSVP deadline -> `maybe` transition strictly rejected and existing `maybe` collapses to `not_going`!
        carol.set_simulated_clock_skew_ms(7_000_000).await;
        assert!(carol.dispatch_ipc(WindowLabel::MainShell, "gathering_rsvp", json!({ "eventId": ev_id, "status": "maybe" })).await.is_err());
        let cs_late = carol.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
        assert!(cs_late["gatherings"].as_array().unwrap().iter().any(|g| g["eventId"] == ev_id && g["myRsvp"] == "not_going"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn test_07_introductions_group_isolation_dht_follow_and_closeness() {
        let alice = SovereignUiRuntime::new_temp("07-alice").await.unwrap();
        let bob = SovereignUiRuntime::new_temp("07-bob").await.unwrap();
        let carol = SovereignUiRuntime::new_temp("07-carol").await.unwrap();
        let dave = SovereignUiRuntime::new_temp("07-dave").await.unwrap();
        pair_nodes(&alice, &bob).await;
        pair_nodes(&alice, &carol).await;
        pair_nodes(&alice, &dave).await;

        // 1. Alice introduces Bob & Carol -> Bob accepts -> soft-bridge DM works with provenance!
        let intro = alice.dispatch_ipc(WindowLabel::MainShell, "friend_introduce", json!({
            "peerAId": hex::encode(bob.local_root_id().await),
            "peerBId": hex::encode(carol.local_root_id().await),
            "note": "Meet each other!",
        })).await.unwrap();
        let intro_id = intro["introId"].as_str().unwrap().to_string();

        wait_until(8_000, || async {
            let bs = bob.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            bs["introductions"].as_array().unwrap().iter().any(|i| i["introId"] == intro_id)
        }).await;
        bob.dispatch_ipc(WindowLabel::MainShell, "introduction_accept", json!({ "introId": intro_id })).await.unwrap();
        let bob_s = bob.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
        let c_pid = hex::encode(carol.live_mesh().local_peer_id());
        assert_eq!(bob_s["peers"][&c_pid]["introducedByRootId"], hex::encode(alice.local_root_id().await));

        // 2. Strict 3-way Group Chat participant isolation (Alice, Bob, Carol only — Dave excluded!)
        let grp = alice.dispatch_ipc(WindowLabel::MainShell, "chat_send", json!({
            "participantRootIds": [hex::encode(bob.local_root_id().await), hex::encode(carol.local_root_id().await)],
            "title": "Secret Trio", "body": "Group secret message",
        })).await.unwrap();
        let grp_ch = grp["conversationId"].as_str().unwrap().to_string();
        wait_until(8_000, || async {
            let bs = bob.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            let cs = carol.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            bs["chatMessages"].as_array().is_some_and(|a| a.iter().any(|m| m["channel"] == grp_ch))
                && cs["chatMessages"].as_array().is_some_and(|a| a.iter().any(|m| m["channel"] == grp_ch))
        }).await;
        let ds = dave.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
        assert!(!ds["chatMessages"].as_array().unwrap().iter().any(|m| m["channel"] == grp_ch));

        // 3. PQ TreeKEM Group confidentiality: Alice creates a Group with Bob (excluding Carol) -> Group post reaches Bob and excludes Carol!
        let grp_res = alice
            .dispatch_ipc(
                WindowLabel::MainShell,
                "group_create",
                json!({
                    "title": "Alice & Bob Studio",
                    "memberRoots": [hex::encode(bob.local_root_id().await)]
                }),
            )
            .await
            .unwrap();
        let secret_gid = grp_res["group"]["id"].as_str().unwrap().to_string();
        induct_and_accept_group_member(&alice, &bob, &secret_gid).await;
        alice
            .dispatch_ipc(
                WindowLabel::MainShell,
                "feed_publish",
                json!({ "body": "Close circle only", "groupId": secret_gid }),
            )
            .await
            .unwrap();
        wait_until(8_000, || async {
            let bs = bob.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            bs["posts"].as_array().unwrap().iter().any(|p| p["body"] == "Close circle only")
        }).await;
        let _ = alice.trigger_consensus_pulse().await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        let cs_after = carol.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
        assert!(!cs_after["posts"].as_array().unwrap().iter().any(|p| p["body"] == "Close circle only"));

        // 4. Global DHT search + non-friend RING_PUBLIC follow!
        let frank = SovereignUiRuntime::new_temp("07-frank").await.unwrap();
        pair_nodes(&alice, &frank).await;
        alice.dispatch_ipc(WindowLabel::MainShell, "feed_publish", json!({ "body": "Public DHT note", "ring": "RING_PUBLIC" })).await.unwrap();
        let search = frank.dispatch_ipc(WindowLabel::MainShell, "feed_search", json!({ "query": alice.local_handle().await })).await.unwrap();
        assert!(!search["authors"].as_array().unwrap().is_empty());
        frank.dispatch_ipc(WindowLabel::MainShell, "author_follow", json!({ "rootId": hex::encode(alice.local_root_id().await) })).await.unwrap();
        let fs = frank.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
        assert!(fs["posts"].as_array().unwrap().iter().any(|p| p["body"] == "Public DHT note"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn introductions_soft_bridge_dm_accept_and_client_dto_parity() {
        let alice = SovereignUiRuntime::new_with_udp("127.0.0.1:0", "alice").await.unwrap();
        let bob = SovereignUiRuntime::new_with_udp("127.0.0.1:0", "bob").await.unwrap();
        let carol = SovereignUiRuntime::new_with_udp("127.0.0.1:0", "carol").await.unwrap();
        alice.dispatch_ipc(WindowLabel::MainShell, "profile_update", json!({ "displayName": "Alice" })).await.unwrap();
        bob.dispatch_ipc(WindowLabel::MainShell, "profile_update", json!({ "displayName": "Bob" })).await.unwrap();
        carol.dispatch_ipc(WindowLabel::MainShell, "profile_update", json!({ "displayName": "Carol" })).await.unwrap();

        pair_nodes(&bob, &alice).await;
        pair_nodes(&bob, &carol).await;

        let alice_pid = hex::encode(alice.live_mesh().local_peer_id());
        let alice_rid = hex::encode(alice.local_root_id().await);
        let bob_pid = hex::encode(bob.live_mesh().local_peer_id());
        let bob_rid = hex::encode(bob.local_root_id().await);
        let carol_pid = hex::encode(carol.live_mesh().local_peer_id());
        let carol_rid = hex::encode(carol.local_root_id().await);

        let intro = bob.dispatch_ipc(WindowLabel::MainShell, "friend_introduce", json!({
            "peerAId": alice_rid,
            "peerBId": carol_rid,
            "note": "You two should meet!",
        })).await.unwrap();
        let intro_id = intro["introId"].as_str().unwrap().to_string();

        // 1. Both Alice and Carol receive the pending intro with full client DTO parity; Bob sees isIntroducer=true.
        wait_until(8_000, || async {
            let als = alice.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            let cs = carol.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            als["introductions"].as_array().unwrap().iter().any(|i| i["id"] == intro_id)
                && cs["introductions"].as_array().unwrap().iter().any(|i| i["id"] == intro_id)
        }).await;

        let als = alice.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
        let a_intro = als["introductions"].as_array().unwrap().iter().find(|i| i["id"] == intro_id).unwrap();
        assert_eq!(a_intro["introId"], intro_id);
        assert_eq!(a_intro["isIntroducer"], false);
        assert_eq!(a_intro["introducerPeerId"], bob_pid);
        assert_eq!(a_intro["introducerRootId"], bob_rid);
        assert_eq!(a_intro["introducerDisplayName"], "Bob");
        assert_eq!(a_intro["otherPeerId"], carol_pid);
        assert_eq!(a_intro["otherRootId"], carol_rid);
        assert_eq!(a_intro["otherDisplayName"], "Carol");
        assert!(a_intro["createdAtMs"].as_u64().unwrap_or(0) > 0);
        assert_eq!(a_intro["status"], "pending");
        assert_eq!(a_intro["canAccept"], true);
        assert_eq!(a_intro["canReject"], true);

        let cs = carol.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
        let c_intro = cs["introductions"].as_array().unwrap().iter().find(|i| i["id"] == intro_id).unwrap();
        assert_eq!(c_intro["id"], intro_id);
        assert_eq!(c_intro["isIntroducer"], false);
        assert_eq!(c_intro["otherPeerId"], alice_pid);
        assert_eq!(c_intro["otherRootId"], alice_rid);
        assert_eq!(c_intro["otherDisplayName"], "Alice");
        assert!(c_intro["createdAtMs"].as_u64().unwrap_or(0) > 0);
        assert_eq!(c_intro["canAccept"], true);
        assert_eq!(c_intro["canReject"], true);

        let bs = bob.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
        let b_intro = bs["introductions"].as_array().unwrap().iter().find(|i| i["id"] == intro_id).unwrap();
        assert_eq!(b_intro["isIntroducer"], true);
        assert_eq!(b_intro["canAccept"], false);
        assert_eq!(b_intro["canReject"], false);

        // 2. Before accepting: neither Alice nor Carol has isFriend=true for the other,
        //    Friends-only posts stay isolated, YET soft-bridge DM + reply succeed!
        assert_ne!(als["peers"].get(&carol_pid).and_then(|p| p["isFriend"].as_bool()), Some(true));
        assert_ne!(cs["peers"].get(&alice_pid).and_then(|p| p["isFriend"].as_bool()), Some(true));
        alice.dispatch_ipc(WindowLabel::MainShell, "feed_publish", json!({
            "body": "Friends only before accept", "ring": "RING_FRIENDS",
        })).await.unwrap();

        let dm1 = alice.dispatch_ipc(WindowLabel::MainShell, "chat_send", json!({
            "recipientPeerId": carol_pid,
            "body": "Hi Carol before accept!",
        })).await.unwrap();
        let dm_ch = dm1["conversationId"].as_str().unwrap().to_string();
        wait_until(8_000, || async {
            let cs_m = carol.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            cs_m["chatMessages"].as_array().is_some_and(|a| a.iter().any(|m| m["channel"] == dm_ch && m["body"] == "Hi Carol before accept!"))
        }).await;

        carol.dispatch_ipc(WindowLabel::MainShell, "chat_send", json!({
            "conversationId": dm_ch,
            "body": "Hey Alice, got it!",
        })).await.unwrap();
        wait_until(8_000, || async {
            let als_m = alice.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            als_m["chatMessages"].as_array().is_some_and(|a| a.iter().any(|m| m["channel"] == dm_ch && m["body"] == "Hey Alice, got it!"))
        }).await;

        let als_pre = alice.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
        let cs_pre = carol.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
        assert_ne!(als_pre["peers"].get(&carol_pid).and_then(|p| p["isFriend"].as_bool()), Some(true));
        assert_ne!(cs_pre["peers"].get(&alice_pid).and_then(|p| p["isFriend"].as_bool()), Some(true));
        assert!(!cs_pre["posts"].as_array().unwrap().iter().any(|p| p["body"] == "Friends only before accept"));

        // 3. Alice accepts -> BOTH Alice and Carol become standing friends with Bob provenance + status="accepted".
        let acc = alice.dispatch_ipc(WindowLabel::MainShell, "introduction_accept", json!({ "introId": intro_id })).await.unwrap();
        assert_eq!(acc["ok"], true);
        assert_eq!(acc["id"], intro_id);
        assert_eq!(acc["status"], "accepted");

        wait_until(8_000, || async {
            let als_post = alice.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            let cs_post = carol.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            als_post["peers"].get(&carol_pid).is_some_and(|p| p["isFriend"] == true && p["introducedByPeerId"] == bob_pid && p["introducedByDisplayName"] == "Bob")
                && cs_post["peers"].get(&alice_pid).is_some_and(|p| p["isFriend"] == true && p["introducedByPeerId"] == bob_pid && p["introducedByDisplayName"] == "Bob")
                && als_post["introductions"].as_array().unwrap().iter().any(|i| i["id"] == intro_id && i["status"] == "accepted" && i["canAccept"] == false)
                && cs_post["introductions"].as_array().unwrap().iter().any(|i| i["id"] == intro_id && i["status"] == "accepted" && i["canAccept"] == false)
        }).await;

        // 4. Reject cleans up soft-intro without promoting to friend.
        let dave = SovereignUiRuntime::new_with_udp("127.0.0.1:0", "dave").await.unwrap();
        dave.dispatch_ipc(WindowLabel::MainShell, "profile_update", json!({ "displayName": "Dave" })).await.unwrap();
        pair_nodes(&bob, &dave).await;
        let dave_pid = hex::encode(dave.live_mesh().local_peer_id());
        let dave_rid = hex::encode(dave.local_root_id().await);
        let intro2 = bob.dispatch_ipc(WindowLabel::MainShell, "friend_introduce", json!({
            "peerAId": alice_rid,
            "peerBId": dave_rid,
            "note": "Optional intro",
        })).await.unwrap();
        let intro2_id = intro2["introId"].as_str().unwrap().to_string();
        wait_until(8_000, || async {
            let als2 = alice.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            als2["introductions"].as_array().unwrap().iter().any(|i| i["id"] == intro2_id)
        }).await;
        let rej = alice.dispatch_ipc(WindowLabel::MainShell, "introduction_reject", json!({ "introId": intro2_id })).await.unwrap();
        assert_eq!(rej["ok"], true);
        assert_eq!(rej["status"], "rejected");
        wait_until(8_000, || async {
            let ds = dave.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            ds["introductions"].as_array().unwrap().iter().any(|i| i["id"] == intro2_id && i["status"] == "rejected")
        }).await;
        let als_rej = alice.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
        let ds_rej = dave.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
        assert_ne!(als_rej["peers"].get(&dave_pid).and_then(|p| p["isFriend"].as_bool()), Some(true));
        assert_ne!(ds_rej["peers"].get(&alice_pid).and_then(|p| p["isFriend"].as_bool()), Some(true));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn test_08_constellation_self_recovery_and_pq_device_revoke() {
        let relay = SovereignUiRuntime::new_temp("08-relay").await.unwrap();
        relay.live_mesh().set_relay_server_mode(true);
        let rspec = relay.udp_listen_addr().to_string();

        let alice1 = SovereignUiRuntime::new_temp("08-alice1").await.unwrap();
        let bob = SovereignUiRuntime::new_temp("08-bob").await.unwrap();
        for n in [&alice1, &bob] {
            n.dispatch_ipc(WindowLabel::MainShell, "mesh_update_endpoints", json!({ "relayAddrs": [rspec] })).await.unwrap();
            n.live_mesh().register_with_bridges_and_friends().await;
        }
        pair_nodes(&alice1, &bob).await;

        let pub_res = alice1.dispatch_ipc(WindowLabel::VaultAdmin, "profile_backup_publish", json!({})).await.unwrap();
        let code = pub_res["recoveryCode"].as_str().unwrap().to_string();
        let slot_id = parse_bao_root_hex(pub_res["slotIdHex"].as_str().unwrap()).unwrap();
        wait_until(8_000, || async {
            bob.custodian_capsules_snapshot().await.iter().any(|c| c.header.scope_id == slot_id)
        }).await;

        let orig_root = alice1.local_root_id().await;
        let alice1_dev = alice1.live_mesh().local_peer_id();
        drop(alice1); // Owner is completely OFFLINE!

        let alice2 = SovereignUiRuntime::new_temp("08-alice2").await.unwrap();
        alice2.dispatch_ipc(WindowLabel::MainShell, "mesh_update_endpoints", json!({ "relayAddrs": [rspec] })).await.unwrap();
        alice2.live_mesh().register_with_bridges_and_friends().await;
        pair_nodes(&alice2, &bob).await;

        let restored = alice2.dispatch_ipc(WindowLabel::VaultAdmin, "profile_backup_restore", json!({ "recoveryCode": code })).await.unwrap();
        assert_eq!(restored["rootId"], hex::encode(orig_root));
        assert_ne!(alice2.live_mesh().local_peer_id(), alice1_dev);
        assert_eq!(alice2.backend().identity_snapshot().await.device_manifest.devices.len(), 2);

        // Revoke stale device alice1_dev with PQ ScopeEpochCommitFrame amputation!
        let rev = alice2.dispatch_ipc(WindowLabel::VaultAdmin, "device_revoke", json!({ "deviceId": hex::encode(alice1_dev) })).await.unwrap();
        assert!(rev["deviceEpoch"].as_u64().unwrap() >= 2);
        assert!(alice2.is_device_revoked(&alice1_dev).await);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn test_09_rateless_iblt_90_delta_quiescent_equilibrium_and_apk_quorum() {
        let alice = SovereignUiRuntime::new_temp("09-alice").await.unwrap();
        let bob = SovereignUiRuntime::new_temp("09-bob").await.unwrap();

        // 1. Insert 90 distinct valid MYR5 capsules (> 64 initial prefix cells) before connecting -> exercises RatelessDemandFrame extension!
        let alice_root = alice.local_root_id().await;
        let feed_scope = SpacetimeScope::feed(&alice_root, SCOPE_RING_FRIENDS);
        for i in 0..90u32 {
            let mut eid = [0u8; 32];
            eid[..4].copy_from_slice(&i.to_le_bytes());
            let anchor = ContentAnchor {
                surface: ContentSurface::FeedPost {
                    ring: SCOPE_RING_FRIENDS,
                    reply_to: None,
                    group_id: None,
                    is_local_island: false,
                },
                body: format!("item-{i}"),
                repost_of: None,
                quote_of: None,
                media: None,
                mentions: Vec::new(),
                external_id: None,
                pseudonym_seal_cbor: None,
                pseudonym_label: None,
            };
            let wf = build_content_anchor_fact(eid, alice_root, &anchor).unwrap();
            let encoded = encode_rel_wire_fact(&wf).unwrap();
            alice.upsert_scoped_capsule(feed_scope, eid, [0u8; 16], &encoded, false).await.unwrap();
        }
        // Also create a Gathering with non-Going Bob AND a disconnected offline friend Carol!
        let carol_fake_id = [0xccu8; 32];
        alice.dispatch_ipc(WindowLabel::MainShell, "gathering_create", json!({
            "title": "Quiescence Check", "exactVenueAddress": "Hidden Venue",
            "invitedRoots": [hex::encode(carol_fake_id)],
        })).await.unwrap();

        pair_nodes(&alice, &bob).await;
        let poll_seq = AtomicU64::new(0);
        wait_until(12_000, || async {
            let seq = poll_seq.fetch_add(1, Ordering::Relaxed);
            if seq > 0 && seq.is_multiple_of(100) {
                let _ = alice.trigger_consensus_pulse().await;
                let _ = bob.trigger_consensus_pulse().await;
            }
            let mut synced = 0usize;
            for i in 0..90u32 {
                let mut eid = [0u8; 32];
                eid[..4].copy_from_slice(&i.to_le_bytes());
                if bob.decrypted_capsule_payload(&feed_scope, &eid).await.is_some() { synced += 1; }
            }
            synced == 90
        }).await;

        // 2. Zero-packet quiescent equilibrium check after convergence & transfer drain!
        let bob_pid = bob.live_mesh().local_peer_id();
        let alice_pid = alice.live_mesh().local_peer_id();
        tokio::time::sleep(Duration::from_millis(350)).await;
        wait_until(10_000, || async {
            !alice.live_mesh().has_pending_outbound_transfers(&bob_pid).await
                && !bob.live_mesh().has_pending_outbound_transfers(&alice_pid).await
        }).await;
        tokio::time::sleep(Duration::from_millis(450)).await;
        wait_until(5_000, || async {
            !alice.live_mesh().has_pending_outbound_transfers(&bob_pid).await
                && !bob.live_mesh().has_pending_outbound_transfers(&alice_pid).await
        }).await;
        let (tx0, rx0) = alice.live_mesh().session_packet_counts(&bob_pid).await.unwrap_or((0, 0));
        tokio::time::sleep(Duration::from_millis(400)).await;
        let (tx1, rx1) = alice.live_mesh().session_packet_counts(&bob_pid).await.unwrap_or((0, 0));
        assert_eq!((tx1 - tx0, rx1 - rx0), (0, 0), "quiescent converged mesh must emit 0 packets");

        // 3. Tauri capability isolation + Five-Lock APK quorum & equivocation slashing!
        assert!(!is_window_command_authorized(WindowLabel::MainShell, "vault_unlock"));
        assert!(is_window_command_authorized(WindowLabel::VaultAdmin, "device_revoke"));
        assert!(alice.dispatch_ipc(WindowLabel::MainShell, "vault_unlock", json!({})).await.is_err());

        let seeder = PeerTrustLineage {
            root_id: [1; 32], self_mesh_owner_id: [11; 32], first_hop_voucher_id: [21; 32], ip_prefix_bucket: [31; 8],
            hardware_attested: true, damp_slashed: false, eigentrust_q32: u32::MAX, mbml_ratio_q16: 65_536,
        };
        let w1 = PeerTrustLineage { root_id: [2; 32], self_mesh_owner_id: [12; 32], first_hop_voucher_id: [22; 32], ip_prefix_bucket: [32; 8], ..seeder };
        let w2 = PeerTrustLineage { root_id: [3; 32], self_mesh_owner_id: [13; 32], first_hop_voucher_id: [23; 32], ip_prefix_bucket: [33; 8], ..seeder };
        let w3 = PeerTrustLineage { root_id: [4; 32], self_mesh_owner_id: [14; 32], first_hop_voucher_id: [24; 32], ip_prefix_bucket: [34; 8], ..seeder };
        let eval = evaluate_disjoint_quorum(&[(seeder, true), (w1, false), (w2, false), (w3, false)]);
        assert!(eval.selection.is_some());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn relay_server_and_loopback_clients_skip_default_home_relay_while_non_loopback_client_gate_seeds() {
        let base = std::env::temp_dir().join(format!("myc-relay-seed-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let relay_dir = base.join("relay");
        let client_dir = base.join("client");

        let relay = SovereignUiRuntime::new_relay_in_dir(relay_dir, "0.0.0.0:0", "@relay.myc").await.unwrap();
        assert!(relay.live_mesh().is_relay_server_mode());
        assert!(relay.live_mesh().bootstrap_bridge_specs().await.is_empty());

        let loopback_client = SovereignUiRuntime::new_in_dir_with_options(&client_dir, "127.0.0.1:0", "@client.myc").await.unwrap();
        assert!(!loopback_client.live_mesh().is_relay_server_mode());
        assert!(loopback_client.live_mesh().bootstrap_bridge_specs().await.is_empty());

        assert!(should_seed_default_home_relay(false, false, false, false, true));
        assert!(!should_seed_default_home_relay(false, false, false, true, true));
        assert!(!should_seed_default_home_relay(false, false, true, false, true));

        drop(relay);
        drop(loopback_client);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn friend_follow_unfollow_toggles_live_peer_projection_and_feed_tab() {
        let alice = SovereignUiRuntime::new_temp("follow-alice").await.unwrap();
        let bob = SovereignUiRuntime::new_temp("follow-bob").await.unwrap();
        pair_nodes(&alice, &bob).await;

        let bob_pid = hex::encode(bob.live_mesh().local_peer_id());
        let pub_res = bob.dispatch_ipc(WindowLabel::MainShell, "feed_publish", json!({
            "body": "Bob friend post",
            "ring": "RING_FRIENDS",
        })).await.unwrap();
        let bob_post_id = pub_res["post"]["id"].as_str().unwrap().to_string();

        wait_until(8_000, || async {
            let st = alice.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            st["posts"].as_array().is_some_and(|a| a.iter().any(|p| p["id"] == bob_post_id))
        }).await;

        // Fresh paired friend defaults to following == true and appears in Following tab
        let st_initial = alice.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
        assert_eq!(st_initial["peers"][&bob_pid]["isFollowing"], json!(true));
        assert_eq!(st_initial["peers"][&bob_pid]["following"], json!(true));
        assert_eq!(st_initial["peers"][&bob_pid]["isFollowingAuthor"], json!(true));
        let fl_before = alice.dispatch_ipc(WindowLabel::MainShell, "feed_list", json!({ "tab": "following" })).await.unwrap();
        assert!(fl_before["posts"].as_array().unwrap().iter().any(|p| p["id"] == bob_post_id));

        // friend_unfollow flips projection to false and hides from Following tab (while staying in Friends tab)
        let unfollow = alice.dispatch_ipc(WindowLabel::MainShell, "friend_unfollow", json!({ "peerId": bob_pid })).await.unwrap();
        assert_eq!(unfollow["following"], json!(false));
        let st_unfollowed = alice.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
        assert_eq!(st_unfollowed["peers"][&bob_pid]["isFollowing"], json!(false));
        assert_eq!(st_unfollowed["peers"][&bob_pid]["following"], json!(false));
        assert_eq!(st_unfollowed["peers"][&bob_pid]["isFollowingAuthor"], json!(false));
        let fl_unfollowed = alice.dispatch_ipc(WindowLabel::MainShell, "feed_list", json!({ "tab": "following" })).await.unwrap();
        assert!(!fl_unfollowed["posts"].as_array().unwrap().iter().any(|p| p["id"] == bob_post_id));
        let fr_unfollowed = alice.dispatch_ipc(WindowLabel::MainShell, "feed_list", json!({ "tab": "friends" })).await.unwrap();
        assert!(fr_unfollowed["posts"].as_array().unwrap().iter().any(|p| p["id"] == bob_post_id));

        // friend_follow flips projection back to true and restores to Following tab
        let refollow = alice.dispatch_ipc(WindowLabel::MainShell, "friend_follow", json!({ "peerId": bob_pid })).await.unwrap();
        assert_eq!(refollow["following"], json!(true));
        let st_refollowed = alice.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
        assert_eq!(st_refollowed["peers"][&bob_pid]["isFollowing"], json!(true));
        assert_eq!(st_refollowed["peers"][&bob_pid]["following"], json!(true));
        assert_eq!(st_refollowed["peers"][&bob_pid]["isFollowingAuthor"], json!(true));
        let fl_after = alice.dispatch_ipc(WindowLabel::MainShell, "feed_list", json!({ "tab": "following" })).await.unwrap();
        assert!(fl_after["posts"].as_array().unwrap().iter().any(|p| p["id"] == bob_post_id));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn chat_send_resolves_android_and_web_draft_dm_payloads() {
        let alice = SovereignUiRuntime::new_in_dir_with_options(&temp_test_dir("dm-alice"), "127.0.0.1:0", "@alice.myc").await.unwrap();
        let bob = SovereignUiRuntime::new_in_dir_with_options(&temp_test_dir("dm-bob"), "127.0.0.1:0", "@bob.myc").await.unwrap();
        let carol = SovereignUiRuntime::new_in_dir_with_options(&temp_test_dir("dm-carol"), "127.0.0.1:0", "@carol.myc").await.unwrap();
        let dave = SovereignUiRuntime::new_in_dir_with_options(&temp_test_dir("dm-dave"), "127.0.0.1:0", "@dave.myc").await.unwrap();
        pair_nodes(&alice, &bob).await;
        pair_nodes(&alice, &carol).await;
        pair_nodes(&alice, &dave).await;

        let alice_pid = hex::encode(alice.live_mesh().local_peer_id());
        let alice_rid = alice.local_root_id().await;

        // 1. Android draft payload: channel = "dm:<16hex>", participantPeerIds = [bob_pid], participantHandles = [bob_handle]
        let bob_pid = hex::encode(bob.live_mesh().local_peer_id());
        let bob_rid = bob.local_root_id().await;
        let bob_handle = bob.local_handle().await;
        let expected_bob_ch = derive_canonical_pair_dm_channel(&alice_rid, &bob_rid);
        let android_res = alice.dispatch_ipc(WindowLabel::MainShell, "chat_send", json!({
            "channel": format!("dm:{}", &bob_pid[..16]),
            "participantPeerIds": [bob_pid],
            "participantHandles": [bob_handle],
            "body": "Android first draft DM",
        })).await.unwrap();
        assert_eq!(android_res["conversationId"], json!(expected_bob_ch));
        assert_eq!(android_res["conversation"]["id"], json!(expected_bob_ch));
        assert_eq!(android_res["message"]["body"], json!("Android first draft DM"));

        // 2. Web draft payload + [local, partner] participantPeerIds must resolve as 1:1 DM (not group chat!)
        let carol_pid = hex::encode(carol.live_mesh().local_peer_id());
        let carol_rid = carol.local_root_id().await;
        let carol_handle = carol.local_handle().await;
        let expected_carol_ch = derive_canonical_pair_dm_channel(&alice_rid, &carol_rid);
        let web_res = alice.dispatch_ipc(WindowLabel::MainShell, "chat_send", json!({
            "channel": format!("dm:{carol_handle}"),
            "participantPeerIds": [alice_pid, carol_pid],
            "participantHandles": [carol_handle],
            "body": "Web first draft DM",
        })).await.unwrap();
        assert_eq!(web_res["conversationId"], json!(expected_carol_ch));
        assert_eq!(web_res["conversation"]["id"], json!(expected_carol_ch));

        // 3. Bare {"channel": "dm:<handle>", "body": "..."} without participantPeerIds/Handles
        let dave_rid = dave.local_root_id().await;
        let dave_handle = dave.local_handle().await;
        let expected_dave_ch = derive_canonical_pair_dm_channel(&alice_rid, &dave_rid);
        let bare_res = alice.dispatch_ipc(WindowLabel::MainShell, "chat_send", json!({
            "channel": format!("dm:{dave_handle}"),
            "body": "Bare handle draft DM",
        })).await.unwrap();
        assert_eq!(bare_res["conversationId"], json!(expected_dave_ch));
        assert_eq!(bare_res["conversation"]["id"], json!(expected_dave_ch));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn feed_publish_repost_of_id_and_chat_send_shared_post_id() {
        let alice = SovereignUiRuntime::new_temp("share-alice").await.unwrap();
        let bob = SovereignUiRuntime::new_temp("share-bob").await.unwrap();
        pair_nodes(&alice, &bob).await;

        let orig = bob.dispatch_ipc(WindowLabel::MainShell, "feed_publish", json!({
            "body": "Original post to quote and share",
            "ring": "RING_FRIENDS",
        })).await.unwrap();
        let orig_id = orig["post"]["id"].as_str().unwrap().to_string();

        wait_until(8_000, || async {
            let st = alice.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            st["posts"].as_array().is_some_and(|a| a.iter().any(|p| p["id"] == orig_id))
        }).await;

        // Quote-post via repostOfId with empty body
        let quote_res = alice.dispatch_ipc(WindowLabel::MainShell, "feed_publish", json!({
            "repostOfId": orig_id,
            "body": "",
        })).await.unwrap();
        assert_eq!(quote_res["ok"], json!(true));
        assert_eq!(quote_res["post"]["repostOfId"], json!(orig_id));
        assert_eq!(quote_res["post"]["quotedPost"]["id"], json!(orig_id));
        assert_eq!(quote_res["post"]["quotedPost"]["body"], json!("Original post to quote and share"));

        // Share-to-chat via sharedPostId with empty body
        let bob_rid = hex::encode(bob.local_root_id().await);
        let share_res = alice.dispatch_ipc(WindowLabel::MainShell, "chat_send", json!({
            "recipientPeerId": bob_rid,
            "sharedPostId": orig_id,
            "body": "",
        })).await.unwrap();
        assert_eq!(share_res["ok"], json!(true));
        assert_eq!(share_res["message"]["sharedPost"]["id"], json!(orig_id));
        assert_eq!(share_res["message"]["sharedPost"]["body"], json!("Original post to quote and share"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn feed_thread_and_feed_search_match_cross_platform_schema() {
        let alice = SovereignUiRuntime::new_temp("thread-alice").await.unwrap();
        let bob = SovereignUiRuntime::new_temp("thread-bob").await.unwrap();
        pair_nodes(&alice, &bob).await;

        let root = alice.dispatch_ipc(WindowLabel::MainShell, "feed_publish", json!({
            "body": "Root thread alpha",
            "ring": "RING_FRIENDS",
        })).await.unwrap();
        let root_id = root["post"]["id"].as_str().unwrap().to_string();

        let child = alice.dispatch_ipc(WindowLabel::MainShell, "feed_publish", json!({
            "body": "Child reply alpha",
            "parentPostId": root_id,
            "ring": "RING_FRIENDS",
        })).await.unwrap();
        let child_id = child["post"]["id"].as_str().unwrap().to_string();

        let grandchild = alice.dispatch_ipc(WindowLabel::MainShell, "feed_publish", json!({
            "body": "Grandchild reply",
            "parentPostId": child_id,
            "ring": "RING_FRIENDS",
        })).await.unwrap();
        let grandchild_id = grandchild["post"]["id"].as_str().unwrap().to_string();

        // Focusing middle post populates ancestors, focal, post, rootPostId, focalPostId, and flattened replies[{post, depth}]
        let thread_mid = alice.dispatch_ipc(WindowLabel::MainShell, "feed_thread", json!({ "postId": child_id })).await.unwrap();
        assert_eq!(thread_mid["focalPostId"], json!(child_id));
        assert_eq!(thread_mid["rootPostId"], json!(root_id));
        assert_eq!(thread_mid["focal"]["id"], json!(child_id));
        assert_eq!(thread_mid["post"]["id"], json!(child_id));
        let ancs = thread_mid["ancestors"].as_array().unwrap();
        assert_eq!(ancs.len(), 1);
        assert_eq!(ancs[0]["id"], json!(root_id));
        let mid_replies = thread_mid["replies"].as_array().unwrap();
        assert_eq!(mid_replies.len(), 1);
        assert_eq!(mid_replies[0]["post"]["id"], json!(grandchild_id));
        assert_eq!(mid_replies[0]["depth"], json!(1));

        // Focusing root post returns DFS flattened replies at depth 1 and depth 2
        let thread_root = alice.dispatch_ipc(WindowLabel::MainShell, "feed_thread", json!({ "postId": root_id })).await.unwrap();
        assert_eq!(thread_root["focalPostId"], json!(root_id));
        assert_eq!(thread_root["rootPostId"], json!(root_id));
        assert!(thread_root["ancestors"].as_array().unwrap().is_empty());
        let root_replies = thread_root["replies"].as_array().unwrap();
        assert_eq!(root_replies.len(), 2);
        assert_eq!(root_replies[0]["post"]["id"], json!(child_id));
        assert_eq!(root_replies[0]["depth"], json!(1));
        assert_eq!(root_replies[1]["post"]["id"], json!(grandchild_id));
        assert_eq!(root_replies[1]["depth"], json!(2));

        // Create matching gathering + DM message/conversation and test feed_search schema
        alice.dispatch_ipc(WindowLabel::MainShell, "gathering_create", json!({
            "title": "Alpha Picnic",
            "publicAreaHint": "Alpha Meadow",
            "exactVenueAddress": "123 Alpha Lane",
        })).await.unwrap();
        let bob_rid = hex::encode(bob.local_root_id().await);
        alice.dispatch_ipc(WindowLabel::MainShell, "chat_send", json!({
            "recipientPeerId": bob_rid,
            "body": "See you at alpha gate",
        })).await.unwrap();

        let search = alice.dispatch_ipc(WindowLabel::MainShell, "feed_search", json!({ "query": "alpha" })).await.unwrap();
        assert_eq!(search["ok"], json!(true));
        assert_eq!(search["friends"], search["authors"]);
        assert!(search["posts"].as_array().unwrap().len() >= 2);
        assert!(search["events"].as_array().unwrap().iter().any(|e| e["title"] == "Alpha Picnic"));
        assert!(search["messages"].as_array().unwrap().iter().any(|m| m["body"] == "See you at alpha gate"));
        assert!(!search["conversations"].as_array().unwrap().is_empty());

        let bob_handle = bob.local_handle().await;
        let search_peer = alice.dispatch_ipc(WindowLabel::MainShell, "feed_search", json!({ "query": bob_handle })).await.unwrap();
        assert_eq!(search_peer["friends"], search_peer["authors"]);
        assert!(!search_peer["friends"].as_array().unwrap().is_empty());

        // Leading '@' and '@handle#shortTag' queries match contact and post
        let bob_tag = short_tag_for_root_hex(&bob_rid);
        let bob_post = bob.dispatch_ipc(WindowLabel::MainShell, "feed_publish", json!({
            "body": "Forest hike report",
            "ring": "RING_FRIENDS",
        })).await.unwrap();
        let bob_post_id = bob_post["post"]["id"].as_str().unwrap().to_string();
        let mut saw_bob_post = false;
        for _ in 0..40 {
            let feed = alice.dispatch_ipc(WindowLabel::MainShell, "feed_list", json!({})).await.unwrap();
            if feed["posts"].as_array().unwrap().iter().any(|p| p["id"] == bob_post_id) {
                saw_bob_post = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(saw_bob_post, "alice must receive bob's post before @handle#tag search");

        let bare_bob_prefix = bob_handle.trim_end_matches(".myc");
        let at_query = format!("@{bare_bob_prefix}");
        let at_search = alice.dispatch_ipc(WindowLabel::MainShell, "feed_search", json!({ "query": at_query })).await.unwrap();
        assert!(
            at_search["friends"].as_array().unwrap().iter().any(|f| f["rootId"] == bob_rid),
            "feed_search({at_query}) must match contact"
        );
        assert!(
            at_search["posts"].as_array().unwrap().iter().any(|p| p["id"] == bob_post_id),
            "feed_search({at_query}) must match author's post"
        );

        let tag_query = format!("@{bare_bob_prefix}#{bob_tag}");
        let tag_search = alice.dispatch_ipc(WindowLabel::MainShell, "feed_search", json!({ "query": tag_query })).await.unwrap();
        assert!(
            tag_search["friends"].as_array().unwrap().iter().any(|f| f["rootId"] == bob_rid),
            "feed_search({tag_query}) must match contact"
        );
        assert!(
            tag_search["posts"].as_array().unwrap().iter().any(|p| p["id"] == bob_post_id),
            "feed_search({tag_query}) must match author's post"
        );

        let wrong_tag = if bob_tag == "0000" { "ffff" } else { "0000" };
        let wrong_tag_query = format!("@{bare_bob_prefix}#{wrong_tag}");
        let wrong_tag_search = alice.dispatch_ipc(WindowLabel::MainShell, "feed_search", json!({ "query": wrong_tag_query })).await.unwrap();
        assert!(
            !wrong_tag_search["friends"].as_array().unwrap().iter().any(|f| f["rootId"] == bob_rid),
            "feed_search({wrong_tag_query}) must not match wrong shortTag"
        );
        assert!(
            !wrong_tag_search["posts"].as_array().unwrap().iter().any(|p| p["id"] == bob_post_id),
            "feed_search({wrong_tag_query}) must not match wrong shortTag"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn notification_dispatch_emits_flat_cross_platform_schema() {
        let alice_dir = temp_test_dir("notif-alice");
        let bob_dir = temp_test_dir("notif-bob");
        let carol_dir = temp_test_dir("notif-carol");
        let alice = SovereignUiRuntime::new_in_dir_with_options(&alice_dir, "127.0.0.1:0", "@alice.myc").await.unwrap();
        let bob = SovereignUiRuntime::new_in_dir_with_options(&bob_dir, "127.0.0.1:0", "@bob.myc").await.unwrap();
        let carol = SovereignUiRuntime::new_in_dir_with_options(&carol_dir, "127.0.0.1:0", "@carol.myc").await.unwrap();
        pair_nodes(&alice, &bob).await;
        pair_nodes(&alice, &carol).await;

        let mut bob_events = bob.subscribe_events();
        let mut alice_events = alice.subscribe_events();

        let bob_rid = hex::encode(bob.local_root_id().await);
        let alice_rid = hex::encode(alice.local_root_id().await);
        let carol_rid = hex::encode(carol.local_root_id().await);
        let bob_handle = bob.local_handle().await;

        // 1. Text DM + media-only DM (empty body) from Alice -> Bob
        let dm1 = alice.dispatch_ipc(WindowLabel::MainShell, "chat_send", json!({
            "recipientPeerId": bob_rid,
            "body": "Hey Bob!",
        })).await.unwrap();
        let dm_ch = dm1["conversationId"].as_str().unwrap().to_string();
        let png = minimal_valid_png();
        alice.dispatch_ipc(WindowLabel::MainShell, "chat_send", json!({
            "recipientPeerId": bob_rid,
            "body": "",
            "mediaDataUrl": format!("data:image/png;base64,{}", BASE64_STANDARD.encode(&png)),
        })).await.unwrap();

        // 2. Bob publishes a post -> Alice replies with comment + Alice mentions Bob
        let bob_post = bob.dispatch_ipc(WindowLabel::MainShell, "feed_publish", json!({
            "body": "Bob root post",
            "ring": "RING_FRIENDS",
        })).await.unwrap();
        let bob_post_id = bob_post["post"]["id"].as_str().unwrap().to_string();
        wait_until(8_000, || async {
            let s = alice.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            s["posts"].as_array().unwrap().iter().any(|p| p["id"] == bob_post_id)
        }).await;
        alice.dispatch_ipc(WindowLabel::MainShell, "feed_comment", json!({
            "postId": bob_post_id,
            "body": "Nice post Bob!",
        })).await.unwrap();
        alice.dispatch_ipc(WindowLabel::MainShell, "feed_publish", json!({
            "body": format!("Ping @{}", bob_handle.trim_start_matches('@')),
            "ring": "RING_FRIENDS",
        })).await.unwrap();

        // 3. Pending introduction from Alice introducing Bob <-> Carol
        alice.dispatch_ipc(WindowLabel::MainShell, "friend_introduce", json!({
            "peerAId": bob_rid,
            "peerBId": carol_rid,
            "note": "You two should meet!",
        })).await.unwrap();

        // 4. Gathering + RSVP by Bob -> host receives `event_rsvp` notification
        let starts = now_unix_secs() + 7_200;
        let g_res = alice.dispatch_ipc(WindowLabel::MainShell, "gathering_create", json!({
            "title": "RSVP Supper",
            "publicAreaHint": "Westside",
            "exactVenueAddress": "99 Quiet Ave",
            "startsUnixS": starts,
            "invitedRoots": [&bob_rid],
        })).await.unwrap();
        let ev_id = g_res["gathering"]["eventId"].as_str().unwrap().to_string();
        wait_until(8_000, || async {
            let bs = bob.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            bs["gatherings"].as_array().unwrap().iter().any(|g| g["eventId"] == ev_id)
        }).await;
        bob.dispatch_ipc(WindowLabel::MainShell, "gathering_rsvp", json!({
            "eventId": ev_id,
            "status": "going",
        })).await.unwrap();

        wait_until(8_000, || async {
            let bs = bob.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            let a_s = alice.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            let has_msgs = bs["chatMessages"].as_array().is_some_and(|a| a.iter().filter(|m| m["channel"] == dm_ch).count() >= 2);
            let has_intro = bs["introductions"].as_array().is_some_and(|a| !a.is_empty());
            let has_mention = bs["posts"].as_array().is_some_and(|a| a.iter().any(|p| p["body"].as_str().is_some_and(|b| b.contains("Ping"))));
            let has_comment = bs["posts"].as_array().is_some_and(|a| a.iter().any(|p| p["id"] == bob_post_id && !p["comments"].as_array().unwrap().is_empty()));
            let has_rsvp = a_s["gatherings"].as_array().is_some_and(|a| a.iter().any(|g| g["eventId"] == ev_id && g["goingCount"] == 2));
            has_msgs && has_intro && has_mention && has_comment && has_rsvp
        }).await;
        let _ = bob.trigger_consensus_pulse().await;
        let _ = alice.trigger_consensus_pulse().await;
        tokio::time::sleep(Duration::from_millis(200)).await;

        let mut bob_notifs = Vec::new();
        while let Ok(raw) = bob_events.try_recv() {
            let v: Value = serde_json::from_str(&raw).unwrap();
            if v["type"] == "notification_dispatch" {
                assert!(v.get("data").is_none(), "notification_dispatch must be flat without data wrapper");
                assert!(v["dedupeKey"].as_str().is_some_and(|s| !s.is_empty()));
                assert!(v["category"].as_str().is_some_and(|s| matches!(
                    s,
                    "direct_message"
                        | "group_message"
                        | "event_message"
                        | "chat_reaction"
                        | "event_invite"
                        | "event_update"
                        | "event_rsvp"
                        | "event_address_unlocked"
                        | "post_reply"
                        | "mention"
                        | "wall_note"
                        | "post_reaction"
                        | "post_repost"
                        | "friend_introduction"
                        | "new_friend"
                )), "unexpected notification category: {v}");
                assert!(v["title"].as_str().is_some_and(|s| !s.is_empty()));
                assert!(v["body"].as_str().is_some_and(|s| !s.trim().is_empty()), "notification body must never be empty: {v}");
                assert!(v["conversationId"].is_string());
                assert!(v["senderDisplayName"].is_string());
                assert!(v["timestampMs"].as_u64().is_some_and(|ts| ts > 0));
                bob_notifs.push(v);
            }
        }

        // Verify text DM, media-only DM, reply, mention, introduction, and event_invite notifications
        let dm_notifs: Vec<&Value> = bob_notifs.iter()
            .filter(|n| n["category"] == "direct_message" && n["conversationId"] == dm_ch)
            .collect();
        assert_eq!(dm_notifs.len(), 2, "expected both text DM and media-only DM notifications: {dm_notifs:?}");
        assert!(dm_notifs.iter().any(|n| n["body"] == "Hey Bob!" && n["targetPeerId"] == alice_rid));
        assert!(dm_notifs.iter().any(|n| n["body"].as_str().is_some_and(|b| b != "Hey Bob!" && !b.trim().is_empty())));

        assert!(bob_notifs.iter().any(|n| n["category"] == "post_reply" && n["dedupeKey"].as_str().is_some_and(|k| k.starts_with("comment:")) && n["postId"] == bob_post_id));
        assert!(bob_notifs.iter().any(|n| n["category"] == "mention" && n["dedupeKey"].as_str().is_some_and(|k| k.starts_with("mention:")) && n["postId"].as_str().is_some_and(|p| !p.is_empty())));
        assert!(bob_notifs.iter().any(|n| n["category"] == "friend_introduction" && n["dedupeKey"].as_str().is_some_and(|k| k.starts_with("intro:")) && n["targetPeerId"] == carol_rid));
        assert!(bob_notifs.iter().any(|n| n["category"] == "event_invite" && n["eventId"] == ev_id));

        // Verify host Alice receives `event_rsvp` notification for Bob's Going RSVP
        let mut alice_rsvp_notifs = 0usize;
        while let Ok(raw) = alice_events.try_recv() {
            let v: Value = serde_json::from_str(&raw).unwrap();
            if v["type"] == "notification_dispatch"
                && v["category"] == "event_rsvp"
                && v["dedupeKey"].as_str().is_some_and(|k| k.starts_with("evt-rsvp:"))
                && v["eventId"] == ev_id
            {
                alice_rsvp_notifs += 1;
            }
        }
        assert!(alice_rsvp_notifs >= 1, "host Alice must receive event_rsvp notification");
        let _ = std::fs::remove_dir_all(&alice_dir);
        let _ = std::fs::remove_dir_all(&bob_dir);
        let _ = std::fs::remove_dir_all(&carol_dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn unified_avatar_color_and_canonical_dm_channel_id_match_across_surfaces() {
        let alice = SovereignUiRuntime::new_temp("color-alice").await.unwrap();
        let bob = SovereignUiRuntime::new_temp("color-bob").await.unwrap();
        pair_nodes(&alice, &bob).await;

        let alice_pid = hex::encode(alice.live_mesh().local_peer_id());
        let alice_rid = hex::encode(alice.local_root_id().await);
        let bob_rid = hex::encode(bob.local_root_id().await);
        let alice_handle = alice.local_handle().await;

        alice.dispatch_ipc(WindowLabel::MainShell, "feed_publish", json!({
            "body": "Unified color post",
            "ring": "RING_FRIENDS",
        })).await.unwrap();
        alice.dispatch_ipc(WindowLabel::MainShell, "chat_send", json!({
            "recipientPeerId": bob_rid,
            "body": "Unified color DM",
        })).await.unwrap();

        wait_until(8_000, || async {
            let bs = bob.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            !bs["posts"].as_array().unwrap().is_empty()
                && !bs["conversations"].as_array().unwrap().is_empty()
                && !bs["chatMessages"].as_array().unwrap().is_empty()
        }).await;

        let alice_init = alice.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
        let bob_init = bob.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
        let peer_inspect = bob.dispatch_ipc(WindowLabel::MainShell, "peer_inspect", json!({ "peerId": alice_pid })).await.unwrap();
        let search = bob.dispatch_ipc(WindowLabel::MainShell, "feed_search", json!({ "query": alice_handle })).await.unwrap();

        let expected_color = avatar_color_hex_for_seed(&alice_rid);
        let conv = &bob_init["conversations"][0];
        let peer_entry = &bob_init["peers"][&alice_pid];
        let conn_peer = bob_init["connectedPeers"].as_array().unwrap()
            .iter()
            .find(|p| p["rootId"] == alice_rid)
            .expect("Alice in connectedPeers");
        let search_peer = search["friends"].as_array().unwrap()
            .iter()
            .find(|p| p["rootId"] == alice_rid)
            .expect("Alice in search results");

        // Canonical dmChannelId on every peer projection matches conversations[0]["id"]
        assert_eq!(peer_entry["dmChannelId"], conv["id"]);
        assert_eq!(conn_peer["dmChannelId"], conv["id"]);
        assert_eq!(peer_inspect["dmChannelId"], conv["id"]);
        assert_eq!(search_peer["dmChannelId"], conv["id"]);
        assert_eq!(conv["partnerRootId"], json!(alice_rid));

        // Deterministic avatarColorHex keyed strictly on canonical root_id matches across every surface
        assert_eq!(alice_init["localProfile"]["avatarColorHex"], json!(expected_color));
        assert_eq!(peer_entry["avatarColorHex"], json!(expected_color));
        assert_eq!(conn_peer["avatarColorHex"], json!(expected_color));
        assert_eq!(conv["avatarColorHex"], json!(expected_color));
        assert_eq!(bob_init["chatMessages"][0]["avatarColorHex"], json!(expected_color));
        assert_eq!(bob_init["posts"][0]["avatarColorHex"], json!(expected_color));
        assert_eq!(peer_inspect["avatarColorHex"], json!(expected_color));
        assert_eq!(search_peer["avatarColorHex"], json!(expected_color));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn client_server_hub_transport_runs_full_capsule_app_without_udp() {
        use crate::fabric::client_server::{ClientServerSpacetimeBackend, SpacetimeHubServer};
        use crate::transport_port::{
            BgpOverlayRouter, FramedTunnelCodec, HubOverlayRouter, OverlayRouter,
            SecureLinkCodec, StealthLinkCodec,
        };

        // 1. Verify orthogonal wire framing (SecureLinkCodec) swaps cleanly
        let key = [0x42u8; 32];
        let payload = b"orthogonal-capsule-wire-payload-0123456789";
        for codec in [
            &StealthLinkCodec::default() as &dyn SecureLinkCodec,
            &FramedTunnelCodec as &dyn SecureLinkCodec,
        ] {
            let sealed = codec.seal_frame(&key, 7, payload).expect("seal frame");
            let opened = codec.open_frame(&key, 7, &sealed).expect("open frame");
            assert_eq!(opened, payload, "roundtrip failed for {}", codec.codec_name());
            assert!(codec.open_frame(&key, 8, &sealed).is_err());
        }

        // 2. Verify orthogonal overlay routing (OverlayRouter) swaps cleanly
        let hub_id = [0x99u8; 32];
        let dest_a = [0xAAu8; 32];
        let hop_a = [0xBBu8; 32];
        let mut bgp_router = BgpOverlayRouter::new();
        bgp_router.record_peer_route(dest_a, hop_a, 25);
        assert_eq!(bgp_router.resolve_next_hop(dest_a), Some(hop_a));
        assert_eq!(bgp_router.route_count(), 1);
        bgp_router.withdraw_peer_route(dest_a);
        assert_eq!(bgp_router.resolve_next_hop(dest_a), None);

        let mut hub_router = HubOverlayRouter::new(hub_id);
        hub_router.record_peer_route(dest_a, hop_a, 25);
        assert_eq!(hub_router.resolve_next_hop(dest_a), Some(hub_id));
        assert_eq!(hub_router.route_count(), 1);

        // 3. Spin up Alice & Bob via ClientServerSpacetimeBackend over SpacetimeHubServer (0 UDP!)
        let hub = SpacetimeHubServer::new();
        let alice_backend = ClientServerSpacetimeBackend::connect(
            Arc::clone(&hub),
            &FabricHandle::normalize("@alice.myc").unwrap(),
        )
        .expect("alice hub backend");
        let bob_backend = ClientServerSpacetimeBackend::connect(
            Arc::clone(&hub),
            &FabricHandle::normalize("@bob.myc").unwrap(),
        )
        .expect("bob hub backend");
        let alice = SovereignUiRuntime::with_backend(alice_backend)
            .await
            .expect("alice hub runtime");
        let bob = SovereignUiRuntime::with_backend(bob_backend)
            .await
            .expect("bob hub runtime");

        let minted = alice
            .dispatch_ipc(WindowLabel::MainShell, "pair_ticket_mint", json!({}))
            .await
            .unwrap();
        let uri = minted["uri"].as_str().unwrap().to_string();
        let conn = bob
            .dispatch_ipc(WindowLabel::MainShell, "pair_ticket_connect", json!({ "uri": uri }))
            .await
            .unwrap();
        let alice_pid_raw = alice.backend().local_peer_id().into_bytes();
        let bob_pid_raw = bob.backend().local_peer_id().into_bytes();
        let alice_rid_raw = alice.local_root_id().await;
        let bob_rid_raw = bob.local_root_id().await;
        if conn["status"] == json!("invite_sent") {
            wait_until(8_000, || async {
                alice.sync_backend_caches().await;
                let guard = alice.social.lock().await;
                get_self_peer_edge(&guard.rel, &bob_rid_raw).is_pending_inbound_invite()
            })
            .await;
            alice
                .dispatch_ipc(
                    WindowLabel::MainShell,
                    "friend_invite_accept",
                    json!({ "rootId": hex::encode(bob_rid_raw), "peerId": hex::encode(bob_rid_raw) }),
                )
                .await
                .unwrap();
        }
        wait_until(8_000, || async {
            alice.sync_backend_caches().await;
            bob.sync_backend_caches().await;
            alice.has_peer_root_in_live_peers(&bob_pid_raw, &bob_rid_raw).await
                && bob.has_peer_root_in_live_peers(&alice_pid_raw, &alice_rid_raw).await
                && is_known_friend_root(&*alice.social.lock().await, &bob_rid_raw)
                && is_known_friend_root(&*bob.social.lock().await, &alice_rid_raw)
        })
        .await;

        let alice_pid = hex::encode(alice_pid_raw);
        let alice_rid = hex::encode(alice_rid_raw);
        let bob_rid = hex::encode(bob_rid_raw);
        let mut bob_events = bob.subscribe_events();

        // Alice sends a DM to Bob over the in-memory hub
        let dm_res = alice
            .dispatch_ipc(
                WindowLabel::MainShell,
                "chat_send",
                json!({
                    "recipientPeerId": bob_rid,
                    "body": "Hello Bob via ClientServerHub!",
                }),
            )
            .await
            .expect("alice chat_send");
        let expected_dm_ch = dm_res["conversationId"].as_str().unwrap().to_string();

        // Wait until Bob receives the DM and emits flat notification_dispatch
        wait_until(8_000, || async {
            let bs = bob.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            bs["chatMessages"]
                .as_array()
                .is_some_and(|msgs| msgs.iter().any(|m| m["body"] == "Hello Bob via ClientServerHub!"))
        })
        .await;

        let mut saw_notif = false;
        while let Ok(raw) = bob_events.try_recv() {
            let ev: Value = serde_json::from_str(&raw).unwrap();
            if ev["type"] == "notification_dispatch"
                && ev["category"] == "direct_message"
                && ev["conversationId"] == expected_dm_ch
                && ev["body"] == "Hello Bob via ClientServerHub!"
            {
                saw_notif = true;
            }
        }
        assert!(saw_notif, "Bob must emit flat notification_dispatch for hub DM");

        let bob_init = bob.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
        assert_eq!(bob_init["peers"][&alice_pid]["dmChannelId"], json!(expected_dm_ch));
        assert_eq!(bob_init["conversations"][0]["id"], json!(expected_dm_ch));
        assert_eq!(
            bob_init["peers"][&alice_pid]["avatarColorHex"],
            json!(avatar_color_hex_for_seed(&alice_rid))
        );
        assert_eq!(
            bob_init["conversations"][0]["avatarColorHex"],
            bob_init["peers"][&alice_pid]["avatarColorHex"]
        );

        // Alice publishes a Feed post and Bob sees it in feed_list & feed_search
        alice
            .dispatch_ipc(
                WindowLabel::MainShell,
                "feed_publish",
                json!({
                    "body": "Hub transport feed post",
                    "ring": "RING_FRIENDS",
                }),
            )
            .await
            .expect("alice feed_publish");

        wait_until(8_000, || async {
            let fl = bob.dispatch_ipc(WindowLabel::MainShell, "feed_list", json!({ "tab": "all" })).await.unwrap();
            fl["posts"]
                .as_array()
                .is_some_and(|posts| posts.iter().any(|p| p["body"] == "Hub transport feed post"))
        })
        .await;

        let search = bob
            .dispatch_ipc(WindowLabel::MainShell, "feed_search", json!({ "query": "Hub transport" }))
            .await
            .expect("bob feed_search");
        assert!(
            search["posts"]
                .as_array()
                .is_some_and(|posts| posts.iter().any(|p| p["body"] == "Hub transport feed post"))
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn gathering_rsvp_exposes_my_rsvp_revealed_venue_and_attendees() {
        let host = SovereignUiRuntime::new_temp("ev-host").await.unwrap();
        let guest_a = SovereignUiRuntime::new_temp("ev-a").await.unwrap();
        let guest_b = SovereignUiRuntime::new_temp("ev-b").await.unwrap();
        let guest_c = SovereignUiRuntime::new_temp("ev-c").await.unwrap();
        pair_nodes(&host, &guest_a).await;
        pair_nodes(&host, &guest_b).await;
        pair_nodes(&host, &guest_c).await;

        let host_rid = hex::encode(host.local_root_id().await);
        let a_rid = hex::encode(guest_a.local_root_id().await);
        let b_rid = hex::encode(guest_b.local_root_id().await);
        let c_rid = hex::encode(guest_c.local_root_id().await);

        let starts = now_unix_secs() + 7_200;
        let created = host.dispatch_ipc(WindowLabel::MainShell, "gathering_create", json!({
            "title": "Rooftop Hangout",
            "publicAreaHint": "Midtown",
            "secretVenue": "777 Sky Terrace",
            "startsUnixS": starts,
            "rsvpDeadlineMode": "relative",
            "rsvpDeadlineOffsetS": 1_800,
            "invitedRoots": [&a_rid, &b_rid, &c_rid],
        })).await.unwrap();
        let ev_id = created["gathering"]["eventId"].as_str().unwrap().to_string();
        assert_eq!(created["gathering"]["myRsvp"], json!("going"));
        assert_eq!(created["gathering"]["revealedVenue"], json!("777 Sky Terrace"));
        assert_eq!(created["gathering"]["exactVenueAddress"], json!("777 Sky Terrace"));
        assert_eq!(created["gathering"]["isEventChatMember"], json!(true));
        assert_eq!(created["gathering"]["canInvite"], json!(true));
        assert_eq!(created["gathering"]["canRsvpMaybe"], json!(true));
        assert_eq!(created["gathering"]["deadlinePassed"], json!(false));
        assert_eq!(created["gathering"]["rsvpDeadlineMode"], json!("relative"));
        assert_eq!(created["gathering"]["rsvpDeadlineModeCode"], json!(1));
        assert_eq!(created["gathering"]["rsvpDeadlineValue"], json!(1_800));
        assert_eq!(created["gathering"]["rsvpDeadlineOffsetS"], json!(1_800));
        assert_eq!(created["gathering"]["rsvpDeadlineUnixS"], json!(starts - 1_800));
        assert_eq!(created["gathering"]["rsvpDeadlineMs"], json!((starts - 1_800) * 1_000));
        assert_eq!(created["gathering"]["hostShortTag"], json!(short_tag_for_root_hex(&host_rid)));
        assert_eq!(created["gathering"]["goingCount"], json!(1));
        assert_eq!(created["gathering"]["invitedCount"], json!(3));

        wait_until(25_000, || async {
            let _ = host.trigger_consensus_pulse().await;
            let _ = guest_a.trigger_consensus_pulse().await;
            let _ = guest_b.trigger_consensus_pulse().await;
            let _ = guest_c.trigger_consensus_pulse().await;
            let sa = guest_a.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            let sb = guest_b.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            let sc = guest_c.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            sa["gatherings"].as_array().is_some_and(|arr| arr.iter().any(|g| g["eventId"] == ev_id))
                && sb["gatherings"].as_array().is_some_and(|arr| arr.iter().any(|g| g["eventId"] == ev_id))
                && sc["gatherings"].as_array().is_some_and(|arr| arr.iter().any(|g| g["eventId"] == ev_id))
        }).await;

        let rsvp_a = guest_a.dispatch_ipc(WindowLabel::MainShell, "gathering_rsvp", json!({
            "eventId": ev_id, "status": "going",
        })).await.unwrap();
        assert_eq!(rsvp_a["gathering"]["myRsvp"], json!("going"));
        assert_eq!(rsvp_a["gathering"]["isEventChatMember"], json!(true));
        wait_until(25_000, || async {
            let _ = guest_a.trigger_consensus_pulse().await;
            let _ = host.trigger_consensus_pulse().await;
            let sa = guest_a.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            sa["gatherings"].as_array().unwrap().iter().any(|g| {
                g["eventId"] == ev_id
                    && g["myRsvp"] == "going"
                    && g["revealedVenue"] == "777 Sky Terrace"
                    && g["isEventChatMember"] == true
            })
        }).await;

        let rsvp_b = guest_b.dispatch_ipc(WindowLabel::MainShell, "gathering_rsvp", json!({
            "eventId": ev_id, "status": "maybe",
        })).await.unwrap();
        assert_eq!(rsvp_b["gathering"]["myRsvp"], json!("maybe"));
        assert_eq!(rsvp_b["gathering"]["revealedVenue"], Value::Null);
        assert_eq!(rsvp_b["gathering"]["isEventChatMember"], json!(true));

        let rsvp_c = guest_c.dispatch_ipc(WindowLabel::MainShell, "gathering_rsvp", json!({
            "eventId": ev_id, "status": "not_going",
        })).await.unwrap();
        assert_eq!(rsvp_c["gathering"]["myRsvp"], json!("not_going"));
        assert_eq!(rsvp_c["gathering"]["revealedVenue"], Value::Null);
        assert_eq!(rsvp_c["gathering"]["isEventChatMember"], json!(false));

        // Wait for host to observe all three RSVPs and verify partitioned attendees & handles
        wait_until(25_000, || async {
            let _ = guest_a.trigger_consensus_pulse().await;
            let _ = guest_b.trigger_consensus_pulse().await;
            let _ = guest_c.trigger_consensus_pulse().await;
            let _ = host.trigger_consensus_pulse().await;
            let sh = host.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            sh["gatherings"].as_array().unwrap().iter().any(|g| {
                g["eventId"] == ev_id
                    && g["goingCount"] == 2
                    && g["maybeCount"] == 1
                    && g["notGoingCount"] == 1
                    && g["invitedCount"] == 0
            })
        }).await;

        let sh = host.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
        let ev = sh["gatherings"].as_array().unwrap().iter().find(|g| g["eventId"] == ev_id).unwrap();
        assert_eq!(ev["goingAttendees"].as_array().unwrap().len(), 2);
        assert_eq!(ev["maybeAttendees"].as_array().unwrap().len(), 1);
        assert_eq!(ev["notGoingAttendees"].as_array().unwrap().len(), 1);
        assert_eq!(ev["invitedAttendees"].as_array().unwrap().len(), 0);
        assert_eq!(ev["attendees"].as_array().unwrap().len(), 4);
        assert_eq!(ev["goingHandles"].as_array().unwrap().len(), 2);
        assert_eq!(ev["maybeHandles"].as_array().unwrap().len(), 1);
        assert!(ev["goingAttendees"].as_array().unwrap().iter().any(|a| a["rootId"] == host_rid && a["isHost"] == true));
        assert!(ev["goingAttendees"].as_array().unwrap().iter().any(|a| a["rootId"] == a_rid && a["shortTag"] == short_tag_for_root_hex(&a_rid)));
        assert!(ev["maybeAttendees"].as_array().unwrap().iter().any(|a| a["rootId"] == b_rid));
        assert!(ev["notGoingAttendees"].as_array().unwrap().iter().any(|a| a["rootId"] == c_rid));
        for att in ev["attendees"].as_array().unwrap() {
            assert!(att.get("rootId").is_some());
            assert!(att.get("peerId").is_some());
            assert!(att.get("handle").is_some());
            assert!(att.get("shortTag").is_some());
            assert!(att.get("displayName").is_some());
            assert!(att.get("avatarDataUrl").is_some());
            assert!(att.get("avatarColorHex").is_some());
            assert!(att.get("status").is_some());
            assert!(att.get("statusLabel").is_some());
            assert!(att.get("isHost").is_some());
            assert!(att.get("isMe").is_some());
            assert!(att.get("isOnline").is_some());
            assert!(att.get("canInvite").is_some());
        }

        // Editing address via client `"location"` field updates host and already-Going guest_a
        let edited = host.dispatch_ipc(WindowLabel::MainShell, "gathering_edit", json!({
            "eventId": ev_id,
            "title": "Rooftop Hangout",
            "location": "888 Sky Penthouse",
        })).await.unwrap();
        assert_eq!(edited["gathering"]["revealedVenue"], json!("888 Sky Penthouse"));
        wait_until(25_000, || async {
            let _ = host.trigger_consensus_pulse().await;
            let _ = guest_a.trigger_consensus_pulse().await;
            let sa = guest_a.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            sa["gatherings"].as_array().unwrap().iter().any(|g| {
                g["eventId"] == ev_id && g["revealedVenue"] == "888 Sky Penthouse"
            })
        }).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn duplicate_handles_isolated_by_root_id_mute_dm_and_short_tag() {
        let observer = SovereignUiRuntime::new_in_dir_with_options(
            &temp_test_dir("dup-observer"), "127.0.0.1:0", "@observer.myc",
        ).await.unwrap();
        let alex1 = SovereignUiRuntime::new_in_dir_with_options(
            &temp_test_dir("dup-a1"), "127.0.0.1:0", "@alexrivera",
        ).await.unwrap();
        // Ensure distinct 2-byte shortTag prefix even in the 1-in-65536 random case
        let a1_root_raw = alex1.local_root_id().await;
        let mut alex2 = SovereignUiRuntime::new_in_dir_with_options(
            &temp_test_dir("dup-a2"), "127.0.0.1:0", "@alexrivera",
        ).await.unwrap();
        let mut attempt = 0u32;
        while alex2.local_root_id().await[..2] == a1_root_raw[..2] {
            attempt += 1;
            alex2 = SovereignUiRuntime::new_in_dir_with_options(
                &temp_test_dir(&format!("dup-a2-{attempt}")), "127.0.0.1:0", "@alexrivera",
            ).await.unwrap();
        }
        alex1.dispatch_ipc(WindowLabel::MainShell, "profile_update", json!({
            "handle": "@alexrivera",
            "displayName": "Alex Rivera",
        })).await.unwrap();
        alex2.dispatch_ipc(WindowLabel::MainShell, "profile_update", json!({
            "handle": "@alexrivera",
            "displayName": "Alex Rivera",
        })).await.unwrap();

        pair_nodes(&observer, &alex1).await;
        pair_nodes(&observer, &alex2).await;

        let a1_pid = hex::encode(alex1.live_mesh().local_peer_id());
        let a2_pid = hex::encode(alex2.live_mesh().local_peer_id());
        let a1_rid = hex::encode(alex1.local_root_id().await);
        let a2_rid = hex::encode(alex2.local_root_id().await);

        let init = observer.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
        let p1 = &init["peers"][&a1_pid];
        let p2 = &init["peers"][&a2_pid];
        assert_eq!(p1["handle"], json!("@alexrivera"));
        assert_eq!(p2["handle"], json!("@alexrivera"));
        assert_eq!(p1["displayName"], json!("Alex Rivera"));
        assert_eq!(p2["displayName"], json!("Alex Rivera"));
        assert_ne!(p1["shortTag"], p2["shortTag"]);
        assert_ne!(p1["avatarColorHex"], p2["avatarColorHex"]);

        // Both Alexes publish a feed post
        let post1 = alex1.dispatch_ipc(WindowLabel::MainShell, "feed_publish", json!({
            "body": "Post from Alex 1",
            "ring": "RING_FRIENDS",
        })).await.unwrap();
        let post2 = alex2.dispatch_ipc(WindowLabel::MainShell, "feed_publish", json!({
            "body": "Post from Alex 2",
            "ring": "RING_FRIENDS",
        })).await.unwrap();
        let post1_id = post1["post"]["id"].as_str().unwrap().to_string();
        let post2_id = post2["post"]["id"].as_str().unwrap().to_string();

        wait_until(8_000, || async {
            let st = observer.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            let posts = st["posts"].as_array().unwrap();
            posts.iter().any(|p| p["id"] == post1_id) && posts.iter().any(|p| p["id"] == post2_id)
        }).await;

        // Mute Alex 1 by rootId -> ONLY Alex 1 is muted; Alex 2 remains unmuted and visible!
        let mute_res = observer.dispatch_ipc(WindowLabel::MainShell, "account_mute", json!({
            "rootId": a1_rid,
        })).await.unwrap();
        assert_eq!(mute_res["muted"], json!(true));
        assert_eq!(mute_res["rootId"], json!(a1_rid));

        let after_mute = observer.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
        assert!(after_mute["mutedHandles"].as_array().unwrap().is_empty());
        assert_eq!(after_mute["mutedRootIds"], json!([a1_rid]));
        assert_eq!(after_mute["peers"][&a1_pid]["isMuted"], json!(true));
        assert_eq!(after_mute["peers"][&a2_pid]["isMuted"], json!(false));
        let posts_after = after_mute["posts"].as_array().unwrap();
        assert!(!posts_after.iter().any(|p| p["id"] == post1_id), "muted Alex 1 post must be hidden");
        assert!(posts_after.iter().any(|p| p["id"] == post2_id), "unmuted Alex 2 post must stay visible");

        // Explicit rootId mention pinning selects Alex 2 even though handle matches Alex 1
        let mention_post = observer.dispatch_ipc(WindowLabel::MainShell, "feed_publish", json!({
            "body": "Shoutout to @alexrivera!",
            "ring": "RING_FRIENDS",
            "mentions": [{ "rootId": a2_rid, "handle": "@alexrivera" }],
        })).await.unwrap();
        let mentions_arr = mention_post["post"]["mentions"].as_array().unwrap();
        assert_eq!(mentions_arr.len(), 1);
        assert_eq!(mentions_arr[0]["rootId"], json!(a2_rid));

        // DMs to Alex 1 and Alex 2 stay strictly isolated by canonical rootId
        let dm1 = observer.dispatch_ipc(WindowLabel::MainShell, "chat_send", json!({
            "recipientPeerId": a1_rid,
            "body": "Secret for Alex 1",
        })).await.unwrap();
        let dm2 = observer.dispatch_ipc(WindowLabel::MainShell, "chat_send", json!({
            "recipientPeerId": a2_rid,
            "body": "Secret for Alex 2",
        })).await.unwrap();
        assert_ne!(dm1["conversationId"], dm2["conversationId"]);

        wait_until(8_000, || async {
            let s1 = alex1.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            let s2 = alex2.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            s1["chatMessages"].as_array().is_some_and(|m| m.iter().any(|x| x["body"] == "Secret for Alex 1"))
                && s2["chatMessages"].as_array().is_some_and(|m| m.iter().any(|x| x["body"] == "Secret for Alex 2"))
        }).await;

        let s1 = alex1.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
        let s2 = alex2.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
        assert!(!s1["chatMessages"].as_array().unwrap().iter().any(|x| x["body"] == "Secret for Alex 2"));
        assert!(!s2["chatMessages"].as_array().unwrap().iter().any(|x| x["body"] == "Secret for Alex 1"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn ontology_cross_platform_ipc_contracts_all_verified() {
        let alice = SovereignUiRuntime::new_temp("ont-alice").await.unwrap();
        let bob = SovereignUiRuntime::new_temp("ont-bob").await.unwrap();
        let carol = SovereignUiRuntime::new_temp("ont-carol").await.unwrap();
        pair_nodes(&alice, &bob).await;
        pair_nodes(&alice, &carol).await;
        let mut alice_events = alice.subscribe_events();

        let bob_pid = hex::encode(bob.transport().local_peer_id());
        let carol_pid = hex::encode(carol.transport().local_peer_id());
        let carol_rid = hex::encode(carol.local_root_id().await);

        // 1. friend_introduce accepts client `friendAId` / `friendBId`
        let intro = alice.dispatch_ipc(WindowLabel::MainShell, "friend_introduce", json!({
            "friendAId": bob_pid,
            "friendBId": carol_pid,
            "note": "You two should meet!",
        })).await.unwrap();
        assert_eq!(intro["ok"], json!(true));
        assert!(intro["introId"].as_str().is_some_and(|s| !s.is_empty()));

        // 2. gathering_create with `secretVenue` + `invitees` object array, then gathering_invite with `invitees`
        let ev = alice.dispatch_ipc(WindowLabel::MainShell, "gathering_create", json!({
            "title": "Ontology Summit",
            "secretVenue": "100 Unified Ave",
            "startsUnixS": now_unix_secs() + 7_200,
            "rsvpDeadlineMode": "relative",
            "rsvpDeadlineOffsetS": 3_600,
            "invitees": [{ "peerId": bob_pid }],
        })).await.unwrap();
        let ev_id = ev["gathering"]["eventId"].as_str().unwrap().to_string();
        assert_eq!(ev["gathering"]["revealedVenue"], json!("100 Unified Ave"));
        assert_eq!(ev["gathering"]["invitedCount"], json!(1));
        let inv = alice.dispatch_ipc(WindowLabel::MainShell, "gathering_invite", json!({
            "eventId": ev_id,
            "invitees": [{ "rootId": carol_rid, "peerId": carol_pid }],
        })).await.unwrap();
        assert_eq!(inv["ok"], json!(true));
        let st_after_inv = alice.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
        let ev_after = st_after_inv["gatherings"].as_array().unwrap().iter().find(|g| g["eventId"] == ev_id).unwrap();
        assert_eq!(ev_after["invitedCount"], json!(2));

        // 3. wall_post_publish accepts Apple/Web `peerId` + `text`
        let wp = alice.dispatch_ipc(WindowLabel::MainShell, "wall_post_publish", json!({
            "peerId": bob_pid,
            "text": "Hello Bob's wall via peerId+text!",
        })).await.unwrap();
        assert_eq!(wp["ok"], json!(true));
        let wp_id = wp["wallPost"]["id"].as_str().unwrap().to_string();
        let _ = alice.dispatch_ipc(WindowLabel::MainShell, "wall_post_edit", json!({
            "wallPostId": wp_id, "body": "Edited wall note",
        })).await.unwrap();
        let _ = alice.dispatch_ipc(WindowLabel::MainShell, "wall_post_delete", json!({
            "wallPostId": wp_id,
        })).await.unwrap();

        // 4. feed_comment resolves Android/Apple nested `rootPostId` + `parentPostId`, and feed_react honors explicit `added`
        let post = alice.dispatch_ipc(WindowLabel::MainShell, "feed_publish", json!({
            "body": "Root post for nested reply",
            "ring": "RING_FRIENDS",
        })).await.unwrap();
        let post_id = post["post"]["id"].as_str().unwrap().to_string();
        let c1 = alice.dispatch_ipc(WindowLabel::MainShell, "feed_comment", json!({
            "postId": post_id, "parentPostId": post_id, "rootPostId": post_id, "body": "Top reply",
        })).await.unwrap();
        let c1_id = c1["comment"]["id"].as_str().unwrap().to_string();
        assert!(c1["comment"]["parentCommentId"].is_null());
        let c2 = alice.dispatch_ipc(WindowLabel::MainShell, "feed_comment", json!({
            "postId": c1_id, "parentPostId": c1_id, "rootPostId": post_id, "body": "Nested child reply",
        })).await.unwrap();
        assert_eq!(c2["comment"]["parentCommentId"], json!(c1_id));

        // Explicit `added: true` is idempotent (does not toggle off on repeat)
        let r1 = alice.dispatch_ipc(WindowLabel::MainShell, "feed_react", json!({
            "postId": post_id, "emoji": "🔥", "added": true,
        })).await.unwrap();
        assert_eq!(r1["reactions"]["🔥"], json!(1));
        let r2 = alice.dispatch_ipc(WindowLabel::MainShell, "feed_react", json!({
            "postId": post_id, "emoji": "🔥", "added": true,
        })).await.unwrap();
        assert_eq!(r2["reactions"]["🔥"], json!(1));
        let r3 = alice.dispatch_ipc(WindowLabel::MainShell, "feed_react", json!({
            "postId": post_id, "emoji": "🔥", "added": false,
        })).await.unwrap();
        assert!(r3["reactions"].as_object().unwrap().is_empty());

        // 5. feed_search accepts Web `q` alias and searches `revealedVenue`
        let sr = alice.dispatch_ipc(WindowLabel::MainShell, "feed_search", json!({ "q": "100 Unified Ave" })).await.unwrap();
        assert!(sr["events"].as_array().is_some_and(|a| a.iter().any(|e| e["eventId"] == ev_id)));

        // 6. profile_recovery_code_get honors `rotateCode: true`
        let rc1 = alice.dispatch_ipc(WindowLabel::VaultAdmin, "profile_recovery_code_get", json!({})).await.unwrap();
        let rc2 = alice.dispatch_ipc(WindowLabel::VaultAdmin, "profile_recovery_code_get", json!({ "rotateCode": true })).await.unwrap();
        assert_ne!(rc1["recoveryCode"], rc2["recoveryCode"]);

        // 7. profile_update accepts raw `avatarBase64` (Apple/Android)
        // Minimal valid 1x1 RGB PNG (69 bytes)
        let tiny_png: &[u8] = &[
            0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A,
            0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
            0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
            0x08, 0x02, 0x00, 0x00, 0x00, 0x90, 0x77, 0x53,
            0xDE, 0x00, 0x00, 0x00, 0x0C, 0x49, 0x44, 0x41,
            0x54, 0x08, 0xD7, 0x63, 0xF8, 0xCF, 0xC0, 0x00,
            0x00, 0x03, 0x01, 0x01, 0x00, 0x18, 0xDD, 0x8D,
            0xB0, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E,
            0x44, 0xAE, 0x42, 0x60, 0x82,
        ];
        let pu = alice.dispatch_ipc(WindowLabel::MainShell, "profile_update", json!({
            "avatarBase64": BASE64_STANDARD.encode(tiny_png),
        })).await.unwrap();
        assert!(pu["profile"]["avatarDataUrl"].as_str().is_some_and(|s| s.starts_with("data:image/")));

        // 8. Canonical edit/delete events emitted cleanly
        let _ = alice.dispatch_ipc(WindowLabel::MainShell, "feed_edit", json!({ "id": post_id, "body": "Edited root" })).await.unwrap();
        let _ = alice.dispatch_ipc(WindowLabel::MainShell, "feed_delete", json!({ "id": post_id })).await.unwrap();
        let _ = alice.dispatch_ipc(WindowLabel::MainShell, "gathering_delete", json!({ "eventId": ev_id })).await.unwrap();
        let mut seen_events = HashSet::new();
        while let Ok(raw) = alice_events.try_recv() {
            if let Ok(v) = serde_json::from_str::<Value>(&raw) {
                if let Some(t) = v["type"].as_str() { seen_events.insert(t.to_string()); }
            }
        }
        for req in ["feed_edited", "feed_deleted", "wall_post_edited", "wall_post_deleted", "gathering_deleted"] {
            assert!(seen_events.contains(req), "missing canonical event `{req}`; saw {:?}", seen_events);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn gathering_delegated_invite_and_not_going_bottom_sort() {
        let alice = SovereignUiRuntime::new_temp("del-alice").await.unwrap();
        let bob = SovereignUiRuntime::new_temp("del-bob").await.unwrap();
        let carol = SovereignUiRuntime::new_temp("del-carol").await.unwrap();

        pair_nodes(&alice, &bob).await;
        pair_nodes(&bob, &carol).await;

        let alice_rid = hex::encode(alice.local_root_id().await);
        let bob_rid = hex::encode(bob.local_root_id().await);
        let carol_rid = hex::encode(carol.local_root_id().await);

        let now = now_unix_secs();
        let ev_a = alice.dispatch_ipc(WindowLabel::MainShell, "gathering_create", json!({
            "title": "Delegated Gathering A",
            "startsUnixS": now + 3_600,
            "invitees": [{ "rootId": bob_rid, "canInvite": true }],
        })).await.unwrap();
        let ev_a_id = ev_a["gathering"]["eventId"].as_str().unwrap().to_string();

        let ev_b = alice.dispatch_ipc(WindowLabel::MainShell, "gathering_create", json!({
            "title": "Locked Gathering B",
            "startsUnixS": now + 7_200,
            "invitees": [{ "rootId": bob_rid, "canInvite": false }],
        })).await.unwrap();
        let ev_b_id = ev_b["gathering"]["eventId"].as_str().unwrap().to_string();

        wait_until(8_000, || async {
            let sb = bob.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            let gs = sb["gatherings"].as_array().unwrap();
            gs.iter().any(|g| g["eventId"] == ev_a_id) && gs.iter().any(|g| g["eventId"] == ev_b_id)
        }).await;

        let sb = bob.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
        let b_gs = sb["gatherings"].as_array().unwrap();
        assert_eq!(b_gs.len(), 2);
        assert_eq!(b_gs[0]["eventId"], json!(ev_a_id));
        assert_eq!(b_gs[1]["eventId"], json!(ev_b_id));

        let b_ev_a = &b_gs[0];
        assert_eq!(b_ev_a["canInvite"], json!(true));
        assert_eq!(b_ev_a["isHost"], json!(false));
        assert_eq!(b_ev_a["hostRootId"], json!(alice_rid));
        assert!(b_ev_a["attendees"].as_array().unwrap().iter().any(|a| a["rootId"] == bob_rid && a["canInvite"] == true));

        let b_ev_b = &b_gs[1];
        assert_eq!(b_ev_b["canInvite"], json!(false));
        assert_eq!(b_ev_b["isHost"], json!(false));

        // Bob cannot invite on Event B (canInvite == false)
        assert!(bob.dispatch_ipc(WindowLabel::MainShell, "gathering_invite", json!({
            "eventId": ev_b_id,
            "invitees": [{ "rootId": carol_rid }],
        })).await.is_err());

        // Bob can invite Carol on Event A (delegated canInvite == true)
        let inv_res = bob.dispatch_ipc(WindowLabel::MainShell, "gathering_invite", json!({
            "eventId": ev_a_id,
            "invitees": [{ "rootId": carol_rid }],
        })).await.unwrap();
        assert_eq!(inv_res["ok"], json!(true));
        assert_eq!(inv_res["invitedCount"], json!(1));
        assert_eq!(inv_res["gathering"]["eventId"], json!(ev_a_id));

        // Carol (not friends with Alice) receives Event A via MemberAdd commit + GatheringCapsule
        wait_until(8_000, || async {
            let sc = carol.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            sc["gatherings"].as_array().is_some_and(|arr| arr.iter().any(|g| g["eventId"] == ev_a_id))
        }).await;
        let sc = carol.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
        let c_ev_a = sc["gatherings"].as_array().unwrap().iter().find(|g| g["eventId"] == ev_a_id).unwrap();
        assert_eq!(c_ev_a["hostRootId"], json!(alice_rid));
        assert_eq!(c_ev_a["isHost"], json!(false));
        assert_eq!(c_ev_a["canInvite"], json!(false));

        // Carol cannot invite others to Event A
        assert!(carol.dispatch_ipc(WindowLabel::MainShell, "gathering_invite", json!({
            "eventId": ev_a_id,
            "invitees": [{ "rootId": bob_rid }],
        })).await.is_err());

        // Alice receives Bob's updated Event A, retains host sovereignty, sees Carol, and can still edit
        wait_until(8_000, || async {
            let sa = alice.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            sa["gatherings"].as_array().is_some_and(|arr| {
                arr.iter().any(|g| g["eventId"] == ev_a_id && g["invitedRoots"].as_array().is_some_and(|r| r.iter().any(|x| x == &json!(carol_rid))))
            })
        }).await;
        let sa = alice.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
        let a_ev_a = sa["gatherings"].as_array().unwrap().iter().find(|g| g["eventId"] == ev_a_id).unwrap();
        assert_eq!(a_ev_a["isHost"], json!(true));
        assert_eq!(a_ev_a["canEdit"], json!(true));
        assert_eq!(a_ev_a["canDelete"], json!(true));

        let alice_edit = alice.dispatch_ipc(WindowLabel::MainShell, "gathering_edit", json!({
            "eventId": ev_a_id,
            "title": "Delegated Gathering A (Host Edited)",
        })).await.unwrap();
        assert_eq!(alice_edit["ok"], json!(true));
        assert_eq!(alice_edit["gathering"]["title"], json!("Delegated Gathering A (Host Edited)"));

        // Bob RSVPs "not_going" on earlier Event A -> moves to bottom behind Event B
        bob.dispatch_ipc(WindowLabel::MainShell, "gathering_rsvp", json!({
            "eventId": ev_a_id,
            "status": "not_going",
        })).await.unwrap();
        let sb_declined = bob.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
        let b_gs_declined = sb_declined["gatherings"].as_array().unwrap();
        assert_eq!(b_gs_declined[0]["eventId"], json!(ev_b_id));
        assert_eq!(b_gs_declined[1]["eventId"], json!(ev_a_id));

        // Bob switches RSVP on Event A back to "going" -> returns to top ahead of Event B
        bob.dispatch_ipc(WindowLabel::MainShell, "gathering_rsvp", json!({
            "eventId": ev_a_id,
            "status": "going",
        })).await.unwrap();
        let sb_going = bob.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
        let b_gs_going = sb_going["gatherings"].as_array().unwrap();
        assert_eq!(b_gs_going[0]["eventId"], json!(ev_a_id));
        assert_eq!(b_gs_going[1]["eventId"], json!(ev_b_id));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn osc_multihop_blackout_sneakernet_dm_invite_and_reverse_delivery_feedback() {
        let seq = TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let base_dir = std::env::temp_dir().join(format!("mycelium-osc-hop-{}-{seq}", std::process::id()));
        let alice_dir = base_dir.join("alice");
        let bob_dir = base_dir.join("bob");
        let carol_dir = base_dir.join("carol");
        let _ = std::fs::remove_dir_all(&base_dir);
        for d in [&alice_dir, &bob_dir, &carol_dir] { std::fs::create_dir_all(d).unwrap(); }

        let alice = SovereignUiRuntime::new_in_dir_with_options(&alice_dir, "127.0.0.1:0", "@alice.myc").await.unwrap();
        let bob = SovereignUiRuntime::new_in_dir_with_options(&bob_dir, "127.0.0.1:0", "@bob.myc").await.unwrap();
        let carol = SovereignUiRuntime::new_in_dir_with_options(&carol_dir, "127.0.0.1:0", "@carol.myc").await.unwrap();

        let alice_rid = alice.local_root_id().await;
        let carol_rid = carol.local_root_id().await;
        let carol_rid_hex = hex::encode(carol_rid);

        // Pair Alice <-> Bob and Bob <-> Carol ONLY; Alice and Carol NEVER share a direct link!
        pair_nodes(&alice, &bob).await;
        pair_nodes(&bob, &carol).await;
        wait_until(25_000, || async {
            alice.has_known_root_kem_or_manifest(&carol_rid).await
        }).await;

        // 2. Carol goes completely OFFLINE before Alice sends her DM and Event Invite!
        drop(carol);
        tokio::time::sleep(Duration::from_millis(80)).await;

        let sent_dm = alice.dispatch_ipc(WindowLabel::MainShell, "chat_send", json!({
            "recipientPeerId": carol_rid_hex,
            "body": "Johnny Mnemonic blind courier DM",
        })).await.unwrap();
        let dm_id = sent_dm["message"]["id"].as_str().unwrap().to_string();
        assert_eq!(sent_dm["message"]["receiptStatus"], json!("sent"));

        let created_ev = alice.dispatch_ipc(WindowLabel::MainShell, "gathering_create", json!({
            "title": "Secret Midnight Convergence",
            "publicAreaHint": "Sector 7 Depot",
            "startsUnixS": now_unix_secs() + 10_800,
            "invitedRoots": [carol_rid_hex],
        })).await.unwrap();
        let ev_id = created_ev["gathering"]["eventId"].as_str().unwrap().to_string();

        // 3. Hop 1 (Alice <-> Bob only): Bob stores encrypted cloaked custody capsules with ZERO leakage!
        wait_until(25_000, || async {
            bob.custodian_capsules_snapshot().await.iter().filter(|c| {
                c.header.is_cloaked_custody() && !c.has_valid_custody_nullifier() && !c.encrypted_payload.is_empty()
            }).count() >= 2
        }).await;
        let alice_to_carol_keys: Vec<([u8; 32], [u8; 32])> = {
            let b_init = bob.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            assert!(!b_init["chatMessages"].as_array().unwrap().iter().any(|m| m["body"] == "Johnny Mnemonic blind courier DM"));
            assert!(!b_init["gatherings"].as_array().unwrap().iter().any(|g| g["title"] == "Secret Midnight Convergence"));
            let caps = bob.custodian_capsules_snapshot().await;
            for c in caps.iter().filter(|c| c.header.is_cloaked_custody() && !c.has_valid_custody_nullifier()) {
                assert_eq!(c.author_root_id, [0u8; 32], "carrier must not learn sender root");
                assert_eq!(c.sender_device_id, [0u8; 32], "carrier must not learn sender device");
                assert!(!c.encrypted_payload.is_empty());
            }
            caps.iter()
                .filter(|c| c.header.is_cloaked_custody() && !c.has_valid_custody_nullifier())
                .map(|c| (c.header.scope_id, c.header.entity_id))
                .collect()
        };
        assert!(alice_to_carol_keys.len() >= 2);

        // 4. Alice goes completely OFFLINE -> Hop 2 (Bob <-> Carol only): Carol decrypts DM & Event Invite,
        //    and Bob vaccinates every delivered Alice->Carol cloaked capsule to 0 B payload + measures custody_srtt_deliv_s > 0!
        drop(alice);
        tokio::time::sleep(Duration::from_millis(1_050)).await;
        let carol2 = SovereignUiRuntime::new_in_dir_with_options(&carol_dir, "127.0.0.1:0", "@carol.myc").await.unwrap();
        assert_eq!(carol2.local_root_id().await, carol_rid);
        let bob_ticket_c = bob.dispatch_ipc(WindowLabel::MainShell, "pair_ticket_mint", json!({})).await.unwrap()["uri"].as_str().unwrap().to_string();
        carol2.dispatch_ipc(WindowLabel::MainShell, "pair_ticket_connect", json!({ "uri": bob_ticket_c })).await.unwrap();

        wait_until(25_000, || async {
            let cs = carol2.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            let got_dm = cs["chatMessages"].as_array().is_some_and(|a| a.iter().any(|m| m["id"] == dm_id && m["body"] == "Johnny Mnemonic blind courier DM"));
            let got_ev = cs["gatherings"].as_array().is_some_and(|a| a.iter().any(|g| g["eventId"] == ev_id && g["title"] == "Secret Midnight Convergence"));
            got_dm && got_ev
        }).await;

        wait_until(25_000, || async {
            let caps = bob.custodian_capsules_snapshot().await;
            let all_delivered_shed = alice_to_carol_keys.iter().all(|k| {
                caps.iter().find(|c| (c.header.scope_id, c.header.entity_id) == *k)
                    .is_some_and(|c| c.has_valid_custody_nullifier() && c.encrypted_payload.is_empty())
            });
            all_delivered_shed && bob.custody_srtt_deliv_s().await > 0
        }).await;

        // 5. Carol goes completely OFFLINE -> Reverse Hop (Bob <-> Alice only): Alice sees receiptStatus == "received"!
        drop(carol2);
        tokio::time::sleep(Duration::from_millis(80)).await;
        let alice2 = SovereignUiRuntime::new_in_dir_with_options(&alice_dir, "127.0.0.1:0", "@alice.myc").await.unwrap();
        assert_eq!(alice2.local_root_id().await, alice_rid);
        let bob_ticket_a = bob.dispatch_ipc(WindowLabel::MainShell, "pair_ticket_mint", json!({})).await.unwrap()["uri"].as_str().unwrap().to_string();
        alice2.dispatch_ipc(WindowLabel::MainShell, "pair_ticket_connect", json!({ "uri": bob_ticket_a })).await.unwrap();

        wait_until(25_000, || async {
            let al = alice2.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            al["chatMessages"].as_array().is_some_and(|a| {
                a.iter().any(|m| m["id"] == dm_id && m["receiptStatus"] == "received")
            })
        }).await;

        let init_a = alice2.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
        assert_eq!(init_a["l2CustodyBeaconHex"].as_str().unwrap().len(), 128);
        assert!(init_a["l2MulticastPermitted"].is_boolean());
        let _ = std::fs::remove_dir_all(&base_dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn qa_bugs_2_4_5_6_end_to_end_contracts() {
        let alice = SovereignUiRuntime::new_temp("qa-alice").await.unwrap();
        let bob = SovereignUiRuntime::new_temp("qa-bob").await.unwrap();
        let carol = SovereignUiRuntime::new_temp("qa-carol").await.unwrap();
        let dave = SovereignUiRuntime::new_temp("qa-dave").await.unwrap();
        pair_nodes(&alice, &bob).await;
        pair_nodes(&bob, &carol).await;
        pair_nodes(&bob, &dave).await;
        let carol_rid_hex = hex::encode(carol.local_root_id().await);
        let bob_rid_hex = hex::encode(bob.local_root_id().await);

        // QA Bug 2: Unified recursive thread tree (Post + Comment + Nested Comment Reply), Comment Edit & Comment Search
        let p = alice.dispatch_ipc(WindowLabel::MainShell, "feed_publish", json!({ "body": "Root discussion post", "ring": "RING_FRIENDS" })).await.unwrap();
        let root_post_id = p["post"]["id"].as_str().unwrap().to_string();
        wait_until(8_000, || async {
            let bs = bob.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            bs["posts"].as_array().is_some_and(|a| a.iter().any(|x| x["id"] == root_post_id))
        }).await;
        let c1 = bob.dispatch_ipc(WindowLabel::MainShell, "feed_comment", json!({ "postId": root_post_id, "body": "First level comment token-xyz" })).await.unwrap();
        let c1_id = c1["comment"]["id"].as_str().unwrap().to_string();
        assert_eq!(c1["comment"]["canEdit"], json!(true));
        let c2 = bob.dispatch_ipc(WindowLabel::MainShell, "feed_comment", json!({
            "postId": root_post_id, "parentCommentId": c1_id, "body": "Nested child reply token-nest"
        })).await.unwrap();
        let c2_id = c2["comment"]["id"].as_str().unwrap().to_string();
        bob.dispatch_ipc(WindowLabel::MainShell, "feed_edit", json!({
            "postId": c1_id, "body": "Edited comment searchable-mushroom-phrase"
        })).await.unwrap();

        let thread = bob.dispatch_ipc(WindowLabel::MainShell, "feed_thread", json!({ "postId": root_post_id })).await.unwrap();
        let nested_replies = thread["focal"]["replies"].as_array().unwrap();
        let first_reply = nested_replies.iter().find(|r| r["id"] == c1_id).expect("first comment in unified recursive thread tree");
        assert_eq!(first_reply["body"], json!("Edited comment searchable-mushroom-phrase"));
        assert!(first_reply["replies"].as_array().unwrap().iter().any(|nr| nr["id"] == c2_id));
        let flat_replies = thread["replies"].as_array().unwrap();
        assert!(flat_replies.iter().any(|r| r["post"]["id"] == c1_id && r["depth"] == 1));
        assert!(flat_replies.iter().any(|r| r["post"]["id"] == c2_id && r["depth"] == 2));
        let search = bob.dispatch_ipc(WindowLabel::MainShell, "feed_search", json!({ "query": "searchable-mushroom-phrase" })).await.unwrap();
        assert!(search["posts"].as_array().unwrap().iter().any(|sp| sp["id"] == root_post_id));

        // QA Bug 4: 3-peer Group Chat preserves Members (3) across chat_send
        let g1 = bob.dispatch_ipc(WindowLabel::MainShell, "chat_send", json!({
            "participantPeerIds": [hex::encode(alice.local_root_id().await), carol_rid_hex],
            "title": "Mycelium Trio",
            "body": "Hello group 1"
        })).await.unwrap();
        let grp_id = g1["conversationId"].as_str().unwrap().to_string();
        let g2 = bob.dispatch_ipc(WindowLabel::MainShell, "chat_send", json!({
            "conversationId": grp_id,
            "body": "Hello group 2"
        })).await.unwrap();
        assert_eq!(g2["conversationId"], json!(grp_id));
        let bs_grp = bob.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
        let conv = bs_grp["conversations"].as_array().unwrap().iter().find(|c| c["id"] == grp_id).unwrap();
        assert_eq!(conv["participantRoots"].as_array().unwrap().len(), 3);
        assert_eq!(conv["participants"].as_array().unwrap().len(), 3);

        // QA Bug 6: 2-hop Group & RING_FRIENDS posts never transitively forward to Carol/Dave; showInFollowing reflects follow toggle
        let ab_grp = alice
            .dispatch_ipc(
                WindowLabel::MainShell,
                "group_create",
                json!({ "title": "Alice & Bob Private", "memberRoots": [bob_rid_hex] }),
            )
            .await
            .unwrap()["group"]["id"]
            .as_str()
            .unwrap()
            .to_string();
        induct_and_accept_group_member(&alice, &bob, &ab_grp).await;
        alice.dispatch_ipc(WindowLabel::MainShell, "feed_publish", json!({ "body": "Strict circle secret", "groupId": ab_grp })).await.unwrap();
        let f_post = alice.dispatch_ipc(WindowLabel::MainShell, "feed_publish", json!({ "body": "Friends only post", "ring": "RING_FRIENDS" })).await.unwrap()["post"]["id"].as_str().unwrap().to_string();
        wait_until(8_000, || async {
            let bs = bob.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            bs["posts"].as_array().is_some_and(|a| a.iter().any(|x| x["id"] == f_post) && a.iter().any(|x| x["body"] == "Strict circle secret"))
        }).await;
        let _ = bob.trigger_consensus_pulse().await;
        tokio::time::sleep(Duration::from_millis(250)).await;
        let cs_post = carol.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
        assert!(!cs_post["posts"].as_array().unwrap().iter().any(|x| x["body"] == "Strict circle secret"));
        assert!(!cs_post["posts"].as_array().unwrap().iter().any(|x| x["id"] == f_post), "Carol is not attested friend of Alice");
        let ds_post = dave.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
        assert!(!ds_post["posts"].as_array().unwrap().iter().any(|x| x["body"] == "Strict circle secret"));

        carol.dispatch_ipc(WindowLabel::MainShell, "author_unfollow", json!({ "peerId": bob_rid_hex })).await.unwrap();
        let bob_wall_post = bob.dispatch_ipc(WindowLabel::MainShell, "feed_publish", json!({ "body": "Bob unfollow check", "ring": "RING_FRIENDS" })).await.unwrap()["post"]["id"].as_str().unwrap().to_string();
        wait_until(8_000, || async {
            let cs = carol.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            cs["posts"].as_array().is_some_and(|a| a.iter().any(|x| x["id"] == bob_wall_post))
        }).await;
        let cs_unfollow = carol.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
        let bp = cs_unfollow["posts"].as_array().unwrap().iter().find(|x| x["id"] == bob_wall_post).unwrap();
        assert_eq!(bp["showInFollowing"], json!(false));

        // QA Bug 5: Automatic self-recovery custodian sync + linkedDevices flags + Alice2 constellation manifest sync!
        let rec_res = alice.dispatch_ipc(WindowLabel::VaultAdmin, "profile_recovery_code_get", json!({})).await.unwrap();
        let rec_code = rec_res["recoveryCode"].as_str().unwrap().to_string();
        let rec_slot_id = parse_bao_root_hex(rec_res["slotIdHex"].as_str().unwrap()).unwrap();
        let alice_rid = alice.local_root_id().await;
        wait_until(8_000, || async {
            let _ = alice.trigger_consensus_pulse().await;
            bob.custodian_capsules_snapshot().await.iter().any(|c| c.header.scope_id == rec_slot_id)
        }).await;
        let alice2 = SovereignUiRuntime::new_temp("qa-alice2").await.unwrap();
        pair_nodes(&alice2, &bob).await;
        let rest = alice2.dispatch_ipc(WindowLabel::VaultAdmin, "profile_backup_restore", json!({ "recoveryCode": rec_code })).await.unwrap();
        assert_eq!(rest["rootId"], json!(hex::encode(alice_rid)));
        let _ = bob.trigger_consensus_pulse().await;
        wait_until(8_000, || async {
            let al1 = alice.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            al1["linkedDevices"].as_array().is_some_and(|d| d.len() == 2 && d.iter().any(|x| x["canRevoke"] == true))
        }).await;
        pair_nodes(&alice, &alice2).await;
        wait_until(8_000, || async {
            let al1 = alice.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            al1["linkedDevices"].as_array().is_some_and(|d| d.len() == 2 && d.iter().any(|x| x["canRevoke"] == true && x["online"] == true && x["isOnline"] == true))
        }).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn osc_four_hop_blind_mesh_quota_one_and_reverse_receipt_zero_pulse() {
        let alice = SovereignUiRuntime::new_temp("4hop-alice").await.unwrap();
        let h1 = SovereignUiRuntime::new_temp("4hop-h1").await.unwrap();
        let h2 = SovereignUiRuntime::new_temp("4hop-h2").await.unwrap();
        let carol = SovereignUiRuntime::new_temp("4hop-carol").await.unwrap();
        let x1 = SovereignUiRuntime::new_temp("4hop-x1").await.unwrap();
        let x2 = SovereignUiRuntime::new_temp("4hop-x2").await.unwrap();
        let x3 = SovereignUiRuntime::new_temp("4hop-x3").await.unwrap();

        // Reverse chain pairing order + soft-bridge middle hop + 3 extra peers on H1 so spray quota decays 8->4->2->1 before reaching H2!
        pair_nodes(&h2, &carol).await;
        let h2_ticket_uri = h2.dispatch_ipc(WindowLabel::MainShell, "pair_ticket_mint", json!({})).await.unwrap()["uri"].as_str().unwrap().to_string();
        let h2_ticket = LivePairTicket::decode_uri(&h2_ticket_uri).unwrap();
        h1.transport().connect_soft_bridge(&h2_ticket).await.unwrap();
        let h2_pid = h2.transport().local_peer_id();
        let h1_pid = h1.transport().local_peer_id();
        let h2_rid = h2.local_root_id().await;
        wait_until(8_000, || async {
            h1.transport().connected_peers().await.iter().any(|p| p.peer_id == h2_pid)
                && h2.transport().connected_peers().await.iter().any(|p| p.peer_id == h1_pid)
                && h1.has_peer_root_in_live_peers(&h2_pid, &h2_rid).await
        }).await;
        pair_nodes(&h1, &x1).await;
        pair_nodes(&h1, &x2).await;
        pair_nodes(&h1, &x3).await;
        pair_nodes(&alice, &h1).await;

        let carol_rid = carol.local_root_id().await;
        let alice_rid = alice.local_root_id().await;
        wait_until(15_000, || async {
            alice.has_known_root_kem_or_manifest(&carol_rid).await
                && carol.has_known_root_kem_or_manifest(&alice_rid).await
        }).await;

        // Forward DM Alice -> H1 -> (soft-bridge, quota=1) -> H2 -> Carol + Reverse receipt Carol -> H2 -> H1 -> Alice with ZERO consensus pulses!
        let sent = alice.dispatch_ipc(WindowLabel::MainShell, "chat_send", json!({
            "recipientPeerId": hex::encode(carol_rid),
            "body": "4-hop quota-1 blind DM",
        })).await.unwrap();
        let dm_id = sent["message"]["id"].as_str().unwrap().to_string();

        wait_until(15_000, || async {
            let cs = carol.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            cs["chatMessages"].as_array().is_some_and(|a| a.iter().any(|m| m["id"] == dm_id && m["body"] == "4-hop quota-1 blind DM"))
        }).await;

        wait_until(15_000, || async {
            let al = alice.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            al["chatMessages"].as_array().is_some_and(|a| a.iter().any(|m| m["id"] == dm_id && m["receiptStatus"] == "received"))
        }).await;

        assert!(h1.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap()["chatMessages"].as_array().unwrap().is_empty());
        assert!(h2.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap()["chatMessages"].as_array().unwrap().is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn gathering_dto_emits_string_rsvp_deadline_mode_and_unix_offset_fields() {
        let host = SovereignUiRuntime::new_temp("qa-fix-gathering-dl").await.unwrap();
        let starts = 1_900_000_000u64;

        let rel = host.dispatch_ipc(WindowLabel::MainShell, "gathering_create", json!({
            "title": "Relative Deadline Event",
            "startsUnixS": starts,
            "rsvpDeadlineMode": "relative",
            "rsvpDeadlineOffsetS": 3_600,
        })).await.unwrap();
        let rel_id = rel["gathering"]["eventId"].as_str().unwrap().to_string();

        let abs_dl = starts - 1_800;
        let abs = host.dispatch_ipc(WindowLabel::MainShell, "gathering_create", json!({
            "title": "Absolute Deadline Event",
            "startsUnixS": starts,
            "rsvpDeadlineMode": "absolute",
            "rsvpDeadlineUnixS": abs_dl,
        })).await.unwrap();
        let abs_id = abs["gathering"]["eventId"].as_str().unwrap().to_string();

        let none = host.dispatch_ipc(WindowLabel::MainShell, "gathering_create", json!({
            "title": "No Deadline Event",
            "startsUnixS": starts,
            "rsvpDeadlineMode": "none",
        })).await.unwrap();
        let none_id = none["gathering"]["eventId"].as_str().unwrap().to_string();

        let st = host.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
        let evs = st["gatherings"].as_array().unwrap();

        let g_rel = evs.iter().find(|e| e["eventId"] == rel_id).unwrap();
        assert_eq!(g_rel["rsvpDeadlineMode"], json!("relative"));
        assert_eq!(g_rel["rsvpDeadlineModeCode"], json!(1));
        assert_eq!(g_rel["rsvpDeadlineValue"], json!(3_600));
        assert_eq!(g_rel["rsvpDeadlineOffsetS"], json!(3_600));
        assert_eq!(g_rel["rsvpDeadlineUnixS"], json!(starts - 3_600));
        assert_eq!(g_rel["rsvpDeadlineMs"], json!((starts - 3_600) * 1_000));

        let g_abs = evs.iter().find(|e| e["eventId"] == abs_id).unwrap();
        assert_eq!(g_abs["rsvpDeadlineMode"], json!("absolute"));
        assert_eq!(g_abs["rsvpDeadlineModeCode"], json!(2));
        assert_eq!(g_abs["rsvpDeadlineValue"], json!(abs_dl));
        assert!(g_abs["rsvpDeadlineOffsetS"].is_null());
        assert_eq!(g_abs["rsvpDeadlineUnixS"], json!(abs_dl));
        assert_eq!(g_abs["rsvpDeadlineMs"], json!(abs_dl * 1_000));

        let g_none = evs.iter().find(|e| e["eventId"] == none_id).unwrap();
        assert_eq!(g_none["rsvpDeadlineMode"], json!("none"));
        assert_eq!(g_none["rsvpDeadlineModeCode"], json!(0));
        assert!(g_none["rsvpDeadlineOffsetS"].is_null());
        assert!(g_none["rsvpDeadlineUnixS"].is_null());
        assert!(g_none["rsvpDeadlineMs"].is_null());
    }


    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pure_repost_hydration_toggle_muted_count_and_unrepost() {
        let node = SovereignUiRuntime::new_temp("qa-fix-repost-local").await.unwrap();
        use crate::fabric::{HlcInstant, HlcLogical, HlcPhysicalMs};
        let other_root = [0x42u8; 32];
        let muted_root = [0x77u8; 32];
        let orig_id = "orig-post-qa-1".to_string();
        let orig_eid = derive_entity_id(&orig_id);
        let muted_rep_id = "muted-rep-qa-1".to_string();
        let muted_rep_eid = derive_entity_id(&muted_rep_id);
        let mute_wf = build_self_peer_edge_fact(
            muted_root,
            &SelfPeerEdge {
                muted: true,
                ..SelfPeerEdge::default()
            },
        )
        .unwrap();
        node.put_self_fact(derive_self_peer_edge_record_id(&muted_root), mute_wf, false)
            .await
            .unwrap();
        {
            let mut g = node.social.lock().await;
            let now_ms = spacetime_now_ms(&g);
            let prof_wf = build_profile_meta_fact(
                other_root,
                &ProfileMetaFacet {
                    handle: "@alice.myc".into(),
                    display_name: "Alice".into(),
                    bio: String::new(),
                    profile_revision: 1,
                },
            )
            .unwrap();
            let prof_rec = FabricRecord {
                scope_id: ScopeId::from_raw_bytes(SpacetimeScope::feed(&other_root, SCOPE_SUBKEY_PROFILE)),
                entity_id: EntityId::from_raw_bytes(derive_profile_meta_record_id(&other_root)),
                parent_fold: ParentFold::zero(),
                hlc: HlcInstant::new(HlcPhysicalMs::new(now_ms), HlcLogical::new(1)),
                is_tombstone: false,
                is_edited: false,
                author_root_id: RootId::from_raw_bytes(other_root),
                sender_device_id: DeviceId::from_raw_bytes(other_root),
                policy: ScopePolicy::ContactsOrSoftBridge,
                payload: OpaqueRecordPayload::from_vec(encode_rel_wire_fact(&prof_wf).unwrap()),
            };
            let _ = apply_fabric_record_locked(&mut g, prof_rec, node.backend.blob_streamer(), false);

            let orig_wf = build_content_anchor_fact(
                orig_eid,
                other_root,
                &ContentAnchor {
                    surface: ContentSurface::FeedPost {
                        ring: SCOPE_RING_PUBLIC,
                        reply_to: None,
                        group_id: None,
                        is_local_island: false,
                    },
                    body: "Hello hydrated repost".into(),
                    repost_of: None,
                    quote_of: None,
                    media: None,
                    mentions: Vec::new(),
                    external_id: Some(orig_id.clone()),
                    pseudonym_seal_cbor: None,
                    pseudonym_label: None,
                },
            )
            .unwrap();
            let orig_rec = FabricRecord {
                scope_id: ScopeId::from_raw_bytes(SpacetimeScope::feed(&other_root, SCOPE_RING_PUBLIC)),
                entity_id: EntityId::from_raw_bytes(orig_eid),
                parent_fold: ParentFold::zero(),
                hlc: HlcInstant::new(HlcPhysicalMs::new(now_ms), HlcLogical::new(1)),
                is_tombstone: false,
                is_edited: false,
                author_root_id: RootId::from_raw_bytes(other_root),
                sender_device_id: DeviceId::from_raw_bytes(other_root),
                policy: ring_to_scope_policy(SCOPE_RING_PUBLIC),
                payload: OpaqueRecordPayload::from_vec(encode_rel_wire_fact(&orig_wf).unwrap()),
            };
            let _ = apply_fabric_record_locked(&mut g, orig_rec, node.backend.blob_streamer(), false);

            let muted_wf = build_content_anchor_fact(
                muted_rep_eid,
                muted_root,
                &ContentAnchor {
                    surface: ContentSurface::FeedPost {
                        ring: SCOPE_RING_PUBLIC,
                        reply_to: None,
                        group_id: None,
                        is_local_island: false,
                    },
                    body: String::new(),
                    repost_of: Some(orig_eid),
                    quote_of: None,
                    media: None,
                    mentions: Vec::new(),
                    external_id: Some(muted_rep_id.clone()),
                    pseudonym_seal_cbor: None,
                    pseudonym_label: None,
                },
            )
            .unwrap();
            let muted_rec = FabricRecord {
                scope_id: ScopeId::from_raw_bytes(SpacetimeScope::feed(&muted_root, SCOPE_RING_PUBLIC)),
                entity_id: EntityId::from_raw_bytes(muted_rep_eid),
                parent_fold: ParentFold::zero(),
                hlc: HlcInstant::new(HlcPhysicalMs::new(now_ms + 1), HlcLogical::new(1)),
                is_tombstone: false,
                is_edited: false,
                author_root_id: RootId::from_raw_bytes(muted_root),
                sender_device_id: DeviceId::from_raw_bytes(muted_root),
                policy: ring_to_scope_policy(SCOPE_RING_PUBLIC),
                payload: OpaqueRecordPayload::from_vec(encode_rel_wire_fact(&muted_wf).unwrap()),
            };
            let _ = apply_fabric_record_locked(&mut g, muted_rec, node.backend.blob_streamer(), false);
        }

        let rep = node
            .dispatch_ipc(
                WindowLabel::MainShell,
                "feed_repost",
                json!({
                    "postId": orig_id,
                    "ring": "RING_PUBLIC",
                }),
            )
            .await
            .unwrap();
        let rep_id = rep["post"]["id"].as_str().unwrap().to_string();
        assert_eq!(rep["post"]["isPureRepost"], json!(true));
        assert_eq!(rep["post"]["body"], json!("Hello hydrated repost"));
        assert_eq!(rep["post"]["displayName"], json!("Alice"));
        assert_eq!(rep["post"]["handle"], json!("@alice.myc"));
        assert_eq!(rep["post"]["quotedPost"]["id"], json!(orig_id));
        assert_eq!(rep["post"]["isRepostedByMe"], json!(true));
        assert_eq!(rep["post"]["repostCount"], json!(1));
        assert_eq!(rep["post"]["canEdit"], json!(false));

        let st = node
            .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
            .await
            .unwrap();
        let orig_card = st["posts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["id"] == orig_id)
            .unwrap();
        assert_eq!(orig_card["repostCount"], json!(1));
        assert_eq!(orig_card["isRepostedByMe"], json!(true));
        assert!(orig_card["myReactions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r == "🔁"));

        node.dispatch_ipc(
            WindowLabel::MainShell,
            "feed_unrepost",
            json!({
                "postId": rep_id,
            }),
        )
        .await
        .unwrap();
        let st_after = node
            .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
            .await
            .unwrap();
        let orig_after = st_after["posts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["id"] == orig_id)
            .unwrap();
        assert_eq!(orig_after["repostCount"], json!(0));
        assert_eq!(orig_after["isRepostedByMe"], json!(false));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn comment_react_channel_scoped_reply_lookup_equal_hlc_and_intro_guards() {
        let node = SovereignUiRuntime::new_temp("qa-fix-misc-invariants")
            .await
            .unwrap();
        use crate::fabric::{
            DeviceCount, HlcInstant, HlcLogical, HlcPhysicalMs, MbmlRatioQ16, MlDsaVerifyingKey,
            OnlineStatus, PairModeKind, RevocationStatus,
        };
        let lrid = node.local_root_id().await;
        let peer_a = [0x11u8; 32];
        let peer_b = [0x22u8; 32];
        let peer_c = [0x33u8; 32];

        // 1. Equal-HLC different-payload deterministic tie-break (higher payload hash wins, idempotent replay returns false).
        let eid = derive_entity_id("hlc-tie-post");
        let scope = SpacetimeScope::feed(&peer_a, SCOPE_RING_PUBLIC);
        let mk_post = |body: &str| {
            let wf = build_content_anchor_fact(
                eid,
                peer_a,
                &ContentAnchor {
                    surface: ContentSurface::FeedPost {
                        ring: SCOPE_RING_PUBLIC,
                        reply_to: None,
                        group_id: None,
                        is_local_island: false,
                    },
                    body: body.into(),
                    repost_of: None,
                    quote_of: None,
                    media: None,
                    mentions: Vec::new(),
                    external_id: Some("hlc-tie-post".into()),
                    pseudonym_seal_cbor: None,
                    pseudonym_label: None,
                },
            )
            .unwrap();
            FabricRecord {
                scope_id: ScopeId::from_raw_bytes(scope),
                entity_id: EntityId::from_raw_bytes(eid),
                parent_fold: ParentFold::zero(),
                hlc: HlcInstant::new(HlcPhysicalMs::new(1_750_000_000_000), HlcLogical::new(5)),
                is_tombstone: false,
                is_edited: false,
                author_root_id: RootId::from_raw_bytes(peer_a),
                sender_device_id: DeviceId::from_raw_bytes(peer_a),
                policy: ring_to_scope_policy(SCOPE_RING_PUBLIC),
                payload: OpaqueRecordPayload::from_vec(encode_rel_wire_fact(&wf).unwrap()),
            }
        };
        {
            let mut g = node.social.lock().await;
            let rec_a = mk_post("first");
            let rec_b = mk_post("second");
            let (lo, hi) = if payload_tiebreak_u64(rec_a.payload.as_bytes())
                <= payload_tiebreak_u64(rec_b.payload.as_bytes())
            {
                (rec_a, rec_b)
            } else {
                (rec_b, rec_a)
            };
            let fx1 = apply_fabric_record_locked(&mut g, lo, node.backend.blob_streamer(), false);
            assert!(fx1.record_changed);
            let fx2 =
                apply_fabric_record_locked(&mut g, hi.clone(), node.backend.blob_streamer(), false);
            assert!(fx2.record_changed);
            let fx3 = apply_fabric_record_locked(&mut g, hi, node.backend.blob_streamer(), false);
            assert!(!fx3.record_changed);
        }

        // 2. feed_react on a Comment inherits parent post ring (SCOPE_RING_PUBLIC).
        let comment_id = "qa-comment-1".to_string();
        let comment_eid = derive_entity_id(&comment_id);
        {
            let mut g = node.social.lock().await;
            let now_ms = spacetime_now_ms(&g);
            let c_wf = build_content_anchor_fact(
                comment_eid,
                peer_b,
                &ContentAnchor {
                    surface: ContentSurface::Comment {
                        root_post_id: eid,
                        parent_id: eid,
                    },
                    body: "Nice post".into(),
                    repost_of: None,
                    quote_of: None,
                    media: None,
                    mentions: Vec::new(),
                    external_id: Some(comment_id.clone()),
                    pseudonym_seal_cbor: None,
                    pseudonym_label: None,
                },
            )
            .unwrap();
            let rec = FabricRecord {
                scope_id: ScopeId::from_raw_bytes(SpacetimeScope::feed(&peer_b, SCOPE_RING_PUBLIC)),
                entity_id: EntityId::from_raw_bytes(comment_eid),
                parent_fold: ParentFold::zero(),
                hlc: HlcInstant::new(HlcPhysicalMs::new(now_ms), HlcLogical::new(1)),
                is_tombstone: false,
                is_edited: false,
                author_root_id: RootId::from_raw_bytes(peer_b),
                sender_device_id: DeviceId::from_raw_bytes(peer_b),
                policy: ring_to_scope_policy(SCOPE_RING_PUBLIC),
                payload: OpaqueRecordPayload::from_vec(encode_rel_wire_fact(&c_wf).unwrap()),
            };
            let _ = apply_fabric_record_locked(&mut g, rec, node.backend.blob_streamer(), false);
        }
        let react_res = node
            .dispatch_ipc(
                WindowLabel::MainShell,
                "feed_react",
                json!({
                    "postId": comment_id,
                    "emoji": "❤️",
                    "added": true,
                }),
            )
            .await
            .unwrap();
        assert_eq!(react_res["ok"], json!(true));
        {
            let g = node.social.lock().await;
            let expected_scope = SpacetimeScope::feed(&lrid, SCOPE_RING_PUBLIC);
            let expected_eid = derive_reaction_record_id(&comment_eid, &lrid, "❤️");
            assert!(g.rel.get_record(&expected_scope, &expected_eid).is_some());
        }

        // 3. reply_lookup is channel-scoped (same msg id in two channels must not cross-leak).
        {
            let mut g = node.social.lock().await;
            let now_ms = spacetime_now_ms(&g);
            let (min_a, max_a) = sorted_root_pair(peer_a, lrid);
            for (idx, (ch, ch_scope, id, body, reply_to)) in [
                (
                    "dm:alpha",
                    SpacetimeScope::pair(&peer_a, &lrid),
                    "shared-id",
                    "SECRET ALPHA",
                    None,
                ),
                (
                    "dm:beta",
                    SpacetimeScope::pair(&peer_b, &lrid),
                    "reply-id",
                    "beta reply",
                    Some("shared-id"),
                ),
            ]
            .into_iter()
            .enumerate()
            {
                let rec_eid = blake3::derive_key("qa-chat-scope", format!("{ch}:{id}").as_bytes());
                let wf = build_content_anchor_fact(
                    rec_eid,
                    peer_a,
                    &ContentAnchor {
                        surface: ContentSurface::ChatMsg {
                            channel_scope: ch_scope,
                            channel_id: ch.into(),
                            channel_kind: ChannelKind::DmPair(min_a, max_a),
                            reply_to: reply_to.map(derive_entity_id),
                        },
                        body: body.into(),
                        repost_of: None,
                        quote_of: None,
                        media: None,
                        mentions: Vec::new(),
                        external_id: Some(id.into()),
                        pseudonym_seal_cbor: None,
                        pseudonym_label: None,
                    },
                )
                .unwrap();
                let rec = FabricRecord {
                    scope_id: ScopeId::from_raw_bytes(ch_scope),
                    entity_id: EntityId::from_raw_bytes(rec_eid),
                    parent_fold: ParentFold::zero(),
                    hlc: HlcInstant::new(
                        HlcPhysicalMs::new(now_ms + idx as u64),
                        HlcLogical::new(1),
                    ),
                    is_tombstone: false,
                    is_edited: false,
                    author_root_id: RootId::from_raw_bytes(peer_a),
                    sender_device_id: DeviceId::from_raw_bytes(peer_a),
                    policy: ring_to_scope_policy(SCOPE_RING_FRIENDS),
                    payload: OpaqueRecordPayload::from_vec(encode_rel_wire_fact(&wf).unwrap()),
                };
                let _ = apply_fabric_record_locked(&mut g, rec, node.backend.blob_streamer(), false);
            }
            let msgs = build_all_chat_messages_json(&g, node.backend.blob_streamer(), now_ms / 1_000);
            let beta_reply = msgs.iter().find(|m| m["id"] == "reply-id").unwrap();
            assert!(beta_reply["replyToPreview"].is_null());
        }

        // 4. Intro IPC guards: self/duplicate parties rejected, non-party accept/reject rejected.
        {
            let mut g = node.social.lock().await;
            let now_ms = spacetime_now_ms(&g);
            g.presence.insert(
                RootId::from_raw_bytes(lrid),
                PrincipalPresence {
                    root_id: RootId::from_raw_bytes(lrid),
                    primary_device_id: DeviceId::from_raw_bytes(lrid),
                    device_ids: vec![DeviceId::from_raw_bytes(lrid)],
                    sig_vk: MlDsaVerifyingKey::try_from_vec(vec![1u8; 32]).unwrap(),
                    udp_addr: EndpointSpec::default(),
                    online: OnlineStatus::Online,
                    mode: PairModeKind::StandingContact,
                    revocation: RevocationStatus::Active,
                    active_device_count: DeviceCount::new(1),
                    active_contact_roots: Vec::new(),
                    mbml_ratio_q16: MbmlRatioQ16::new(0),
                    display_name_hint: None,
                },
            );
            g.presence.insert(
                RootId::from_raw_bytes(peer_a),
                PrincipalPresence {
                    root_id: RootId::from_raw_bytes(peer_a),
                    primary_device_id: DeviceId::from_raw_bytes(peer_a),
                    device_ids: vec![DeviceId::from_raw_bytes(peer_a)],
                    sig_vk: MlDsaVerifyingKey::try_from_vec(vec![2u8; 32]).unwrap(),
                    udp_addr: EndpointSpec::default(),
                    online: OnlineStatus::Online,
                    mode: PairModeKind::StandingContact,
                    revocation: RevocationStatus::Active,
                    active_device_count: DeviceCount::new(1),
                    active_contact_roots: Vec::new(),
                    mbml_ratio_q16: MbmlRatioQ16::new(0),
                    display_name_hint: None,
                },
            );
            let intro_id = "qa-intro-guard-1".to_string();
            let intro_eid = derive_entity_id(&intro_id);
            let (_, intro_scope) = derive_intro_scope(&intro_id);
            let intro_wf = build_introduction_fact(
                intro_eid,
                &IntroductionFacet {
                    introducer_root: peer_c,
                    party_a_root: peer_a,
                    party_a_peer: peer_a,
                    party_a_ticket_uri: String::new(),
                    party_a_handle_hint: "@a.myc".into(),
                    party_a_display_hint: "A".into(),
                    party_a_bio_hint: String::new(),
                    party_b_root: peer_b,
                    party_b_peer: peer_b,
                    party_b_ticket_uri: String::new(),
                    party_b_handle_hint: "@b.myc".into(),
                    party_b_display_hint: "B".into(),
                    party_b_bio_hint: String::new(),
                    note: String::new(),
                    status_code: INTRO_STATUS_PENDING,
                    external_id: Some(intro_id.clone()),
                },
            )
            .unwrap();
            let rec = FabricRecord {
                scope_id: ScopeId::from_raw_bytes(intro_scope),
                entity_id: EntityId::from_raw_bytes(intro_eid),
                parent_fold: ParentFold::zero(),
                hlc: HlcInstant::new(HlcPhysicalMs::new(now_ms), HlcLogical::new(1)),
                is_tombstone: false,
                is_edited: false,
                author_root_id: RootId::from_raw_bytes(peer_c),
                sender_device_id: DeviceId::from_raw_bytes(peer_c),
                policy: ScopePolicy::ExplicitRoots(vec![peer_c, peer_a, peer_b]),
                payload: OpaqueRecordPayload::from_vec(encode_rel_wire_fact(&intro_wf).unwrap()),
            };
            let _ = apply_fabric_record_locked(&mut g, rec, node.backend.blob_streamer(), false);
        }
        assert!(node
            .dispatch_ipc(
                WindowLabel::MainShell,
                "friend_introduce",
                json!({
                    "peerAId": hex::encode(peer_a),
                    "peerBId": hex::encode(peer_a),
                })
            )
            .await
            .is_err());
        assert!(node
            .dispatch_ipc(
                WindowLabel::MainShell,
                "friend_introduce",
                json!({
                    "peerAId": hex::encode(lrid),
                    "peerBId": hex::encode(peer_a),
                })
            )
            .await
            .is_err());
        assert!(node
            .dispatch_ipc(
                WindowLabel::MainShell,
                "introduction_accept",
                json!({
                    "introId": "qa-intro-guard-1",
                })
            )
            .await
            .is_err());
        assert!(node
            .dispatch_ipc(
                WindowLabel::MainShell,
                "introduction_reject",
                json!({
                    "introId": "qa-intro-guard-1",
                })
            )
            .await
            .is_err());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn delegated_three_peer_tier1_venue_unlock_excludes_non_going_guest() {
        let carol = SovereignUiRuntime::new_temp("venue-carol").await.unwrap();
        let bob = SovereignUiRuntime::new_temp("venue-bob").await.unwrap();
        let alice = SovereignUiRuntime::new_temp("venue-alice").await.unwrap();
        let dave = SovereignUiRuntime::new_temp("venue-dave").await.unwrap();
        pair_nodes(&carol, &bob).await;
        pair_nodes(&carol, &dave).await;
        pair_nodes(&bob, &alice).await;
        pair_nodes(&carol, &alice).await;

        let carol_rid = carol.local_root_id().await;
        let bob_rid = bob.local_root_id().await;
        let alice_rid = alice.local_root_id().await;
        let dave_rid = dave.local_root_id().await;
        let starts = now_unix_secs() + 7_200;

        let created = carol
            .dispatch_ipc(
                WindowLabel::MainShell,
                "gathering_create",
                json!({
                    "title": "Evergreen Meetup",
                    "publicAreaHint": "Springfield Park",
                    "exactVenueAddress": "742 Evergreen Terrace",
                    "startsUnixS": starts,
                    "rsvpDeadlineMode": 1,
                    "rsvpDeadlineValue": 1_800,
                    "invitees": [
                        { "rootId": hex::encode(bob_rid), "canInvite": true },
                        { "rootId": hex::encode(dave_rid), "canInvite": false },
                    ],
                }),
            )
            .await
            .unwrap();
        let ev_id = created["gathering"]["eventId"].as_str().unwrap().to_string();

        wait_until(8_000, || async {
            let bs = bob
                .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
                .await
                .unwrap();
            bs["gatherings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|g| g["eventId"] == ev_id && g["exactVenueAddress"].is_null())
        })
        .await;

        bob.dispatch_ipc(
            WindowLabel::MainShell,
            "gathering_invite",
            json!({
                "eventId": ev_id,
                "invitees": [{ "rootId": hex::encode(alice_rid), "canInvite": false }],
            }),
        )
        .await
        .unwrap();

        wait_until(8_000, || async {
            let as_ = alice
                .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
                .await
                .unwrap();
            as_["gatherings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|g| g["eventId"] == ev_id && g["exactVenueAddress"].is_null())
        })
        .await;

        bob.dispatch_ipc(
            WindowLabel::MainShell,
            "gathering_rsvp",
            json!({ "eventId": ev_id, "status": "going" }),
        )
        .await
        .unwrap();
        alice
            .dispatch_ipc(
                WindowLabel::MainShell,
                "gathering_rsvp",
                json!({ "eventId": ev_id, "status": "going" }),
            )
            .await
            .unwrap();
        dave.dispatch_ipc(
            WindowLabel::MainShell,
            "gathering_rsvp",
            json!({ "eventId": ev_id, "status": "maybe" }),
        )
        .await
        .unwrap();

        wait_until(10_000, || async {
            let _ = carol
                .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
                .await
                .unwrap();
            let bs = bob
                .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
                .await
                .unwrap();
            let as_ = alice
                .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
                .await
                .unwrap();
            bs["gatherings"].as_array().unwrap().iter().any(|g| {
                g["eventId"] == ev_id
                    && g["venueUnlocked"] == true
                    && g["exactVenueAddress"] == "742 Evergreen Terrace"
            }) && as_["gatherings"].as_array().unwrap().iter().any(|g| {
                g["eventId"] == ev_id
                    && g["venueUnlocked"] == true
                    && g["exactVenueAddress"] == "742 Evergreen Terrace"
            })
        })
        .await;

        let ev_bytes = parse_bao_root_hex(&ev_id).unwrap();
        {
            let g = carol.social.lock().await;
            let bob_scope = derive_venue_grant_scope(&ev_bytes, &bob_rid);
            let alice_scope = derive_venue_grant_scope(&ev_bytes, &alice_rid);
            let veid = derive_event_venue_record_id(&ev_bytes);
            assert_eq!(
                g.record_envelopes.get(&(bob_scope, veid)).unwrap().policy,
                ScopePolicy::Pair(
                    sorted_root_pair(carol_rid, bob_rid).0,
                    sorted_root_pair(carol_rid, bob_rid).1
                )
            );
            assert_eq!(
                g.record_envelopes.get(&(alice_scope, veid)).unwrap().policy,
                ScopePolicy::Pair(
                    sorted_root_pair(carol_rid, alice_rid).0,
                    sorted_root_pair(carol_rid, alice_rid).1
                )
            );
        }
        assert!(
            !reconcile_missing_tier1_venue_grants_with(
                carol.backend(),
                &carol.social,
                false,
            )
            .await,
            "second reconcile must be a no-op"
        );

        let ds = dave
            .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
            .await
            .unwrap();
        assert!(ds["gatherings"].as_array().unwrap().iter().any(|g| {
            g["eventId"] == ev_id
                && g["venueUnlocked"] == false
                && g["exactVenueAddress"].is_null()
        }));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn group_chat_read_receipt_decrypts_on_sender_without_rotating_group_ratchet() {
        let alice = SovereignUiRuntime::new_temp("grp-rr-alice").await.unwrap();
        let bob_dir = std::env::temp_dir().join(format!(
            "mycelium-runtime-grp-rr-bob-{}-{}",
            std::process::id(),
            TEMP_DIR_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let bob_backend = MeshSpacetimeBackend::new_in_dir_with_options(
            &VaultDirPath::new(bob_dir),
            &EndpointSpec::try_from_str("127.0.0.1:0").unwrap(),
            &FabricHandle::try_from_social_str("grp-rr-bob").unwrap(),
        )
        .await
        .unwrap();
        let bob = SovereignUiRuntime::with_backend(bob_backend.clone()).await.unwrap();
        let carol = SovereignUiRuntime::new_temp("grp-rr-carol").await.unwrap();
        pair_nodes(&alice, &bob).await;
        pair_nodes(&alice, &carol).await;
        pair_nodes(&bob, &carol).await;

        let grp = alice
            .dispatch_ipc(
                WindowLabel::MainShell,
                "chat_send",
                json!({
                    "participantRootIds": [hex::encode(bob.local_root_id().await), hex::encode(carol.local_root_id().await)],
                    "title": "Mesh Lab",
                    "body": "Testing pairwise group read receipts",
                }),
            )
            .await
            .unwrap();
        let grp_ch = grp["conversationId"].as_str().unwrap().to_string();
        let msg_id = grp["message"]["id"].as_str().unwrap().to_string();
        let msg_ts = grp["message"]["timestampMs"].as_u64().unwrap_or(0);
        let (_, gscope) = derive_group_scope(&grp_ch);
        let gscope_id = ScopeId::from_raw_bytes(gscope);

        wait_until(8_000, || async {
            bob.backend()
                .list_records()
                .await
                .iter()
                .any(|r| r.scope_id == gscope_id)
        })
        .await;
        let bob_epoch_before = bob_backend.scope_ratchet_epoch(gscope_id).await;
        assert!(
            bob_epoch_before.is_some(),
            "Bob must have received group scope epoch before focusing chat"
        );
        bob.dispatch_ipc(
            WindowLabel::MainShell,
            "ui_focus_state",
            json!({
                "activeConversationId": grp_ch,
                "appInForeground": true,
                "visibleUpToTimestampMs": msg_ts,
            }),
        )
        .await
        .unwrap();

        let bob_epoch_after = bob_backend.scope_ratchet_epoch(gscope_id).await;
        assert_eq!(
            bob_epoch_before, bob_epoch_after,
            "read receipt must never rotate group ratchet epoch"
        );

        let bob_rid_hex = hex::encode(bob.local_root_id().await);
        wait_until(8_000, || async {
            let as_ = alice
                .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
                .await
                .unwrap();
            as_["chatMessages"].as_array().unwrap().iter().any(|m| {
                m["id"] == msg_id
                    && m["recipientReceipts"].as_array().is_some_and(|rr| {
                        rr.iter()
                            .any(|r| r["rootId"] == bob_rid_hex && r["status"] == "read")
                    })
            })
        })
        .await;

        tokio::time::sleep(Duration::from_millis(250)).await;
        let _ = carol
            .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
            .await
            .unwrap();
        let carol_has_bob_receipt_for_alice = {
            let g = carol.social.lock().await;
            let bob_rid = bob.local_root_id().await;
            g.rel
                .reverse_fk_facts(&gscope, EDGE_CHANNEL, Some(ATTR_RECEIPT_WATERMARK))
                .into_iter()
                .any(|f| f.author_root == bob_rid)
        };
        assert!(
            !carol_has_bob_receipt_for_alice,
            "third party Carol must not decrypt Bob's receipt to Alice"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn gathering_schedule_validation_rejects_past_and_invalid_bounds() {
        let host = SovereignUiRuntime::new_in_dir_with_options(
            &temp_test_dir("sched-val-host"),
            "127.0.0.1:0",
            "@host.myc",
        )
        .await
        .unwrap();
        let now_s = now_unix_secs();

        let err_past_start = host
            .dispatch_ipc(
                WindowLabel::MainShell,
                "gathering_create",
                json!({
                    "title": "Yesterday",
                    "startsUnixS": now_s.saturating_sub(60),
                }),
            )
            .await
            .unwrap_err();
        assert!(
            err_past_start.to_string().to_ascii_lowercase().contains("past"),
            "{err_past_start}"
        );

        let err_end = host
            .dispatch_ipc(
                WindowLabel::MainShell,
                "gathering_create",
                json!({
                    "title": "Backwards",
                    "startsUnixS": now_s + 7_200,
                    "endsUnixS": now_s + 3_600,
                }),
            )
            .await
            .unwrap_err();
        assert!(
            err_end.to_string().to_ascii_lowercase().contains("before"),
            "{err_end}"
        );

        let err_mode = host
            .dispatch_ipc(
                WindowLabel::MainShell,
                "gathering_create",
                json!({
                    "title": "Bad Mode",
                    "startsUnixS": now_s + 7_200,
                    "rsvpDeadlineMode": "bogus_mode",
                }),
            )
            .await
            .unwrap_err();
        assert!(
            err_mode
                .to_string()
                .to_ascii_lowercase()
                .contains("deadline mode"),
            "{err_mode}"
        );

        let err_rel_past = host
            .dispatch_ipc(
                WindowLabel::MainShell,
                "gathering_create",
                json!({
                    "title": "Rel Past",
                    "startsUnixS": now_s + 3_600,
                    "rsvpDeadlineMode": "relative",
                    "rsvpDeadlineOffsetS": 7_200,
                }),
            )
            .await
            .unwrap_err();
        assert!(
            err_rel_past.to_string().to_ascii_lowercase().contains("past"),
            "{err_rel_past}"
        );

        let err_abs_past = host
            .dispatch_ipc(
                WindowLabel::MainShell,
                "gathering_create",
                json!({
                    "title": "Abs Past",
                    "startsUnixS": now_s + 7_200,
                    "rsvpDeadlineMode": "absolute",
                    "rsvpDeadlineUnixS": now_s.saturating_sub(60),
                }),
            )
            .await
            .unwrap_err();
        assert!(
            err_abs_past.to_string().to_ascii_lowercase().contains("past"),
            "{err_abs_past}"
        );

        let err_abs_after = host
            .dispatch_ipc(
                WindowLabel::MainShell,
                "gathering_create",
                json!({
                    "title": "Abs After",
                    "startsUnixS": now_s + 3_600,
                    "rsvpDeadlineMode": "absolute",
                    "rsvpDeadlineUnixS": now_s + 7_200,
                }),
            )
            .await
            .unwrap_err();
        assert!(
            err_abs_after
                .to_string()
                .to_ascii_lowercase()
                .contains("before"),
            "{err_abs_after}"
        );

        let created = host
            .dispatch_ipc(
                WindowLabel::MainShell,
                "gathering_create",
                json!({
                    "title": "Valid Dinner",
                    "startsUnixS": now_s + 7_200,
                    "endsUnixS": now_s + 10_800,
                    "timezoneName": "America/New_York",
                    "rsvpDeadlineMode": "relative",
                    "rsvpDeadlineOffsetS": 1_800,
                }),
            )
            .await
            .unwrap();
        let ev_id = created["gathering"]["eventId"].as_str().unwrap().to_string();

        let edit_title = host
            .dispatch_ipc(
                WindowLabel::MainShell,
                "gathering_edit",
                json!({
                    "eventId": ev_id,
                    "title": "Valid Dinner Updated",
                }),
            )
            .await
            .unwrap();
        assert_eq!(edit_title["gathering"]["title"], json!("Valid Dinner Updated"));

        let edit_end_tz = host
            .dispatch_ipc(
                WindowLabel::MainShell,
                "gathering_edit",
                json!({
                    "eventId": ev_id,
                    "endsUnixS": now_s + 14_400,
                    "timezoneName": "Europe/London",
                }),
            )
            .await
            .unwrap();
        assert_eq!(edit_end_tz["gathering"]["endsUnixS"], json!(now_s + 14_400));
        assert_eq!(
            edit_end_tz["gathering"]["timezoneName"],
            json!("Europe/London")
        );

        assert!(host
            .dispatch_ipc(
                WindowLabel::MainShell,
                "gathering_edit",
                json!({
                    "eventId": ev_id,
                    "startsUnixS": now_s.saturating_sub(30),
                })
            )
            .await
            .is_err());

        assert!(host
            .dispatch_ipc(
                WindowLabel::MainShell,
                "gathering_edit",
                json!({
                    "eventId": ev_id,
                    "endsUnixS": now_s + 3_600,
                })
            )
            .await
            .is_err());

        assert!(host
            .dispatch_ipc(
                WindowLabel::MainShell,
                "gathering_edit",
                json!({
                    "eventId": ev_id,
                    "startsUnixS": now_s + 600,
                })
            )
            .await
            .is_err());

        assert!(host
            .dispatch_ipc(
                WindowLabel::MainShell,
                "gathering_edit",
                json!({
                    "eventId": ev_id,
                    "rsvpDeadlineMode": "absolute",
                    "rsvpDeadlineUnixS": now_s + 20_000,
                })
            )
            .await
            .is_err());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn all_15_notification_categories_and_broadcast_suppression() {
        use crate::fabric::{HlcInstant, HlcLogical, HlcPhysicalMs};
        let alice = SovereignUiRuntime::new_in_dir_with_options(
            &temp_test_dir("all15-alice"),
            "127.0.0.1:0",
            "@alice.myc",
        )
        .await
        .unwrap();
        let bob = SovereignUiRuntime::new_in_dir_with_options(
            &temp_test_dir("all15-bob"),
            "127.0.0.1:0",
            "@bob.myc",
        )
        .await
        .unwrap();
        let carol = SovereignUiRuntime::new_in_dir_with_options(
            &temp_test_dir("all15-carol"),
            "127.0.0.1:0",
            "@carol.myc",
        )
        .await
        .unwrap();

        let mut alice_ev = alice.subscribe_events();
        let mut bob_ev = bob.subscribe_events();
        let mut carol_ev = carol.subscribe_events();

        // 14. new_friend
        pair_nodes(&alice, &bob).await;
        pair_nodes(&alice, &carol).await;

        let alice_rid = alice.local_root_id().await;
        let bob_rid = bob.local_root_id().await;
        let carol_rid = carol.local_root_id().await;
        let alice_rid_hex = hex::encode(alice_rid);
        let bob_rid_hex = hex::encode(bob_rid);
        let carol_rid_hex = hex::encode(carol_rid);

        let drain_all = |rx: &mut tokio::sync::broadcast::Receiver<String>, acc: &mut Vec<Value>| {
            while let Ok(raw) = rx.try_recv() {
                if let Ok(v) = serde_json::from_str::<Value>(&raw) {
                    if v["type"] == "notification_dispatch" {
                        acc.push(v);
                    }
                }
            }
        };

        let mut alice_notifs = Vec::new();
        let mut bob_notifs = Vec::new();
        let mut carol_notifs = Vec::new();

        tokio::time::sleep(Duration::from_millis(100)).await;
        drain_all(&mut alice_ev, &mut alice_notifs);
        drain_all(&mut bob_ev, &mut bob_notifs);
        drain_all(&mut carol_ev, &mut carol_notifs);

        if !bob_notifs.iter().any(|n| n["category"] == "new_friend") {
            let new_presence = bob.backend().presence_snapshot().await;
            {
                let mut g = bob.social.lock().await;
                g.known_bilateral_friend_roots.remove(&alice_rid);
                let _ = g
                    .notif_zset
                    .apply_weight_delta(format!("new-friend:{alice_rid_hex}"), -1);
                g.presence = new_presence;
            }
            handle_fabric_event(
                &bob.backend,
                &bob.social,
                &bob.events_tx,
                &bob.persist_mutex,
                FabricEvent::ContactsChanged,
            )
            .await;
            drain_all(&mut bob_ev, &mut bob_notifs);
        }

        let make_rec = |scope: [u8; 32],
                        entity: [u8; 32],
                        author: [u8; 32],
                        hlc_ms: u64,
                        is_tombstone: bool,
                        wf_opt: Option<RelWireFact>|
         -> FabricRecord {
            let payload = if is_tombstone {
                Vec::new()
            } else {
                encode_rel_wire_fact(&wf_opt.unwrap()).unwrap()
            };
            FabricRecord {
                scope_id: ScopeId::from_raw_bytes(scope),
                entity_id: EntityId::from_raw_bytes(entity),
                author_root_id: RootId::from_raw_bytes(author),
                sender_device_id: DeviceId::from_raw_bytes(author),
                hlc: HlcInstant::new(HlcPhysicalMs::new(hlc_ms), HlcLogical::new(1)),
                parent_fold: ParentFold::zero(),
                is_edited: false,
                is_tombstone,
                policy: ScopePolicy::SelfOnly,
                payload: OpaqueRecordPayload::from_vec(payload),
            }
        };

        let ingest_on = |rt: &SovereignUiRuntime, rec: FabricRecord| {
            let rt_backend = Arc::clone(&rt.backend);
            let rt_social = Arc::clone(&rt.social);
            let rt_tx = rt.events_tx.clone();
            let rt_persist = Arc::clone(&rt.persist_mutex);
            async move {
                handle_fabric_event(
                    &rt_backend,
                    &rt_social,
                    &rt_tx,
                    &rt_persist,
                    FabricEvent::RecordIngested { record: rec },
                )
                .await;
            }
        };

        let now_ms = now_unix_ms();
        let now_s = now_ms / 1_000;
        let (min_ab, max_ab) = sorted_root_pair(alice_rid, bob_rid);
        let dm_scope = SpacetimeScope::pair(&alice_rid, &bob_rid);

        // 0. direct_message (Alice -> Bob)
        let dm_ch = format!("dm:{}", &alice_rid_hex[..16]);
        let dm1_eid = derive_entity_id("dm-1");
        ingest_on(
            &bob,
            make_rec(
                dm_scope,
                dm1_eid,
                alice_rid,
                now_ms + 1,
                false,
                Some(
                    build_content_anchor_fact(
                        dm1_eid,
                        alice_rid,
                        &ContentAnchor {
                            surface: ContentSurface::ChatMsg {
                                channel_scope: dm_scope,
                                channel_id: dm_ch.clone(),
                                channel_kind: ChannelKind::DmPair(min_ab, max_ab),
                                reply_to: None,
                            },
                            body: "Hello DM".into(),
                            repost_of: None,
                            quote_of: None,
                            media: None,
                            mentions: Vec::new(),
                            external_id: Some("dm-1".into()),
                            pseudonym_seal_cbor: None,
                            pseudonym_label: None,
                        },
                    )
                    .unwrap(),
                ),
            ),
        )
        .await;

        // 1. group_message & 9. mention in group chat (Alice -> Bob)
        let (grp_gid, grp_scope) = derive_group_scope("grp:test-1");
        let grp_m1 = derive_entity_id("grp-msg-1");
        ingest_on(
            &bob,
            make_rec(
                grp_scope,
                grp_m1,
                alice_rid,
                now_ms + 2,
                false,
                Some(
                    build_content_anchor_fact(
                        grp_m1,
                        alice_rid,
                        &ContentAnchor {
                            surface: ContentSurface::ChatMsg {
                                channel_scope: grp_scope,
                                channel_id: "grp:test-1".into(),
                                channel_kind: ChannelKind::Group(grp_gid),
                                reply_to: None,
                            },
                            body: "Group ping".into(),
                            repost_of: None,
                            quote_of: None,
                            media: None,
                            mentions: Vec::new(),
                            external_id: Some("grp-msg-1".into()),
                            pseudonym_seal_cbor: None,
                            pseudonym_label: None,
                        },
                    )
                    .unwrap(),
                ),
            ),
        )
        .await;
        let grp_m2 = derive_entity_id("grp-msg-mention");
        ingest_on(
            &bob,
            make_rec(
                grp_scope,
                grp_m2,
                alice_rid,
                now_ms + 3,
                false,
                Some(
                    build_content_anchor_fact(
                        grp_m2,
                        alice_rid,
                        &ContentAnchor {
                            surface: ContentSurface::ChatMsg {
                                channel_scope: grp_scope,
                                channel_id: "grp:test-1".into(),
                                channel_kind: ChannelKind::Group(grp_gid),
                                reply_to: None,
                            },
                            body: "Hey @bob.myc".into(),
                            repost_of: None,
                            quote_of: None,
                            media: None,
                            mentions: vec![MentionRef {
                                start_char: 4,
                                end_char: 12,
                                target_root: bob_rid,
                            }],
                            external_id: Some("grp-msg-mention".into()),
                            pseudonym_seal_cbor: None,
                            pseudonym_label: None,
                        },
                    )
                    .unwrap(),
                ),
            ),
        )
        .await;

        // 4. event_invite, 5. event_update (edit + cancel), 6. event_rsvp, 7. event_address_unlocked, 2. event_message
        let ev_id = [0x42u8; 32];
        let ev_hex = hex::encode(ev_id);
        let ev_scope = SpacetimeScope::group(&ev_id, 0);
        let ev_ch = format!("evt:{ev_hex}");
        let base_ev = EventAnchor {
            host_root: alice_rid,
            title: "Garden Party".into(),
            description: "Bring tea".into(),
            starts_unix_s: now_s + 7_200,
            ends_unix_s: Some(now_s + 10_800),
            timezone_name: Some("UTC".into()),
            public_area_hint: "Parkside".into(),
            ring: SCOPE_RING_FRIENDS,
            rsvp_deadline_mode: RSVP_DEADLINE_MODE_NONE,
            rsvp_deadline_value: 0,
            invited_roots: vec![alice_rid, bob_rid],
            can_invite_roots: Vec::new(),
            cap_grants_cbor: Vec::new(),
            signer_certs: Vec::new(),
            mentions: Vec::new(),
            parent_group: None,
            is_local_island: false,
            checkin_enabled: false,
            checkin_vk: None,
        };
        let base_ev_wf = build_event_anchor_fact(ev_id, &base_ev).unwrap();
        ingest_on(
            &alice,
            make_rec(ev_scope, ev_id, alice_rid, now_ms + 4, false, Some(base_ev_wf.clone())),
        )
        .await;
        ingest_on(
            &bob,
            make_rec(ev_scope, ev_id, alice_rid, now_ms + 4, false, Some(base_ev_wf)),
        )
        .await;
        let mut updated_ev = base_ev.clone();
        updated_ev.title = "Garden Party Evening".into();
        let upd_ev_wf = build_event_anchor_fact(ev_id, &updated_ev).unwrap();
        ingest_on(
            &bob,
            make_rec(ev_scope, ev_id, alice_rid, now_ms + 5, false, Some(upd_ev_wf)),
        )
        .await;
        let rsvp_eid = derive_rsvp_record_id(&ev_id, &bob_rid);
        let rsvp_wf = build_event_rsvp_fact(
            ev_id,
            bob_rid,
            &EventRsvpFacet {
                status_code: RSVP_STATUS_GOING,
                cap_proof_cbor: None,
                signer_certs: Vec::new(),
            },
        )
        .unwrap();
        let rsvp_rec = make_rec(ev_scope, rsvp_eid, bob_rid, now_ms + 6, false, Some(rsvp_wf));
        ingest_on(&alice, rsvp_rec.clone()).await;
        ingest_on(&bob, rsvp_rec).await;
        let venue_eid = derive_event_venue_record_id(&ev_id);
        let venue_wf = build_event_venue_fact(
            ev_id,
            &EventVenueFacet {
                exact_venue_address: "123 Secret Garden Ln".into(),
            },
        )
        .unwrap();
        ingest_on(
            &bob,
            make_rec(
                derive_venue_grant_scope(&ev_id, &bob_rid),
                venue_eid,
                alice_rid,
                now_ms + 7,
                false,
                Some(venue_wf),
            ),
        )
        .await;
        let evt_m1 = derive_entity_id("evt-msg-1");
        ingest_on(
            &bob,
            make_rec(
                ev_scope,
                evt_m1,
                alice_rid,
                now_ms + 8,
                false,
                Some(
                    build_content_anchor_fact(
                        evt_m1,
                        alice_rid,
                        &ContentAnchor {
                            surface: ContentSurface::ChatMsg {
                                channel_scope: ev_scope,
                                channel_id: ev_ch.clone(),
                                channel_kind: ChannelKind::Event(ev_id),
                                reply_to: None,
                            },
                            body: "See you soon!".into(),
                            repost_of: None,
                            quote_of: None,
                            media: None,
                            mentions: Vec::new(),
                            external_id: Some("evt-msg-1".into()),
                            pseudonym_seal_cbor: None,
                            pseudonym_label: None,
                        },
                    )
                    .unwrap(),
                ),
            ),
        )
        .await;
        ingest_on(&bob, make_rec(ev_scope, ev_id, alice_rid, now_ms + 9, true, None)).await;

        // 3. chat_reaction with populated conversationId
        let bob_dm_eid = derive_entity_id("bob-own-dm");
        ingest_on(
            &bob,
            make_rec(
                dm_scope,
                bob_dm_eid,
                bob_rid,
                now_ms + 10,
                false,
                Some(
                    build_content_anchor_fact(
                        bob_dm_eid,
                        bob_rid,
                        &ContentAnchor {
                            surface: ContentSurface::ChatMsg {
                                channel_scope: dm_scope,
                                channel_id: dm_ch.clone(),
                                channel_kind: ChannelKind::DmPair(min_ab, max_ab),
                                reply_to: None,
                            },
                            body: "Bob msg".into(),
                            repost_of: None,
                            quote_of: None,
                            media: None,
                            mentions: Vec::new(),
                            external_id: Some("bob-own-dm".into()),
                            pseudonym_seal_cbor: None,
                            pseudonym_label: None,
                        },
                    )
                    .unwrap(),
                ),
            ),
        )
        .await;
        let react_dm_eid = derive_reaction_record_id(&bob_dm_eid, &alice_rid, "❤️");
        ingest_on(
            &bob,
            make_rec(
                dm_scope,
                react_dm_eid,
                alice_rid,
                now_ms + 11,
                false,
                Some(
                    build_reaction_fact(
                        bob_dm_eid,
                        alice_rid,
                        &ReactionFacet {
                            emoji: "❤️".into(),
                            is_chat: true,
                            channel_scope: Some(dm_scope),
                            active: true,
                        },
                    )
                    .unwrap(),
                ),
            ),
        )
        .await;

        // 8. post_reply, 11. post_reaction, 12. post_repost, broadcast suppression
        let carol_post_id = "carol-root-post";
        let carol_post_eid = derive_entity_id(carol_post_id);
        let bob_comment_id = "bob-parent-comment";
        let bob_comment_eid = derive_entity_id(bob_comment_id);
        let bob_post_id = "bob-own-post";
        let bob_post_eid = derive_entity_id(bob_post_id);
        let pub_scope = SpacetimeScope::feed(&carol_rid, SCOPE_RING_PUBLIC);
        ingest_on(
            &bob,
            make_rec(
                pub_scope,
                carol_post_eid,
                carol_rid,
                now_ms + 12,
                false,
                Some(
                    build_content_anchor_fact(
                        carol_post_eid,
                        carol_rid,
                        &ContentAnchor {
                            surface: ContentSurface::FeedPost {
                                ring: SCOPE_RING_PUBLIC,
                                reply_to: None,
                                group_id: None,
                                is_local_island: false,
                            },
                            body: "Carol broadcast post".into(),
                            repost_of: None,
                            quote_of: None,
                            media: None,
                            mentions: Vec::new(),
                            external_id: Some(carol_post_id.into()),
                            pseudonym_seal_cbor: None,
                            pseudonym_label: None,
                        },
                    )
                    .unwrap(),
                ),
            ),
        )
        .await;
        ingest_on(
            &bob,
            make_rec(
                pub_scope,
                bob_comment_eid,
                bob_rid,
                now_ms + 13,
                false,
                Some(
                    build_content_anchor_fact(
                        bob_comment_eid,
                        bob_rid,
                        &ContentAnchor {
                            surface: ContentSurface::Comment {
                                root_post_id: carol_post_eid,
                                parent_id: carol_post_eid,
                            },
                            body: "Bob parent comment".into(),
                            repost_of: None,
                            quote_of: None,
                            media: None,
                            mentions: Vec::new(),
                            external_id: Some(bob_comment_id.into()),
                            pseudonym_seal_cbor: None,
                            pseudonym_label: None,
                        },
                    )
                    .unwrap(),
                ),
            ),
        )
        .await;
        let nested_c_eid = derive_entity_id("alice-nested-comment");
        ingest_on(
            &bob,
            make_rec(
                pub_scope,
                nested_c_eid,
                alice_rid,
                now_ms + 14,
                false,
                Some(
                    build_content_anchor_fact(
                        nested_c_eid,
                        alice_rid,
                        &ContentAnchor {
                            surface: ContentSurface::Comment {
                                root_post_id: carol_post_eid,
                                parent_id: bob_comment_eid,
                            },
                            body: "Replying to your comment!".into(),
                            repost_of: None,
                            quote_of: None,
                            media: None,
                            mentions: Vec::new(),
                            external_id: Some("alice-nested-comment".into()),
                            pseudonym_seal_cbor: None,
                            pseudonym_label: None,
                        },
                    )
                    .unwrap(),
                ),
            ),
        )
        .await;
        let bob_pub_scope = SpacetimeScope::feed(&bob_rid, SCOPE_RING_PUBLIC);
        ingest_on(
            &bob,
            make_rec(
                bob_pub_scope,
                bob_post_eid,
                bob_rid,
                now_ms + 15,
                false,
                Some(
                    build_content_anchor_fact(
                        bob_post_eid,
                        bob_rid,
                        &ContentAnchor {
                            surface: ContentSurface::FeedPost {
                                ring: SCOPE_RING_PUBLIC,
                                reply_to: None,
                                group_id: None,
                                is_local_island: false,
                            },
                            body: "Bob original post".into(),
                            repost_of: None,
                            quote_of: None,
                            media: None,
                            mentions: Vec::new(),
                            external_id: Some(bob_post_id.into()),
                            pseudonym_seal_cbor: None,
                            pseudonym_label: None,
                        },
                    )
                    .unwrap(),
                ),
            ),
        )
        .await;
        let react_post_eid = derive_reaction_record_id(&bob_post_eid, &alice_rid, "🔥");
        ingest_on(
            &bob,
            make_rec(
                bob_pub_scope,
                react_post_eid,
                alice_rid,
                now_ms + 16,
                false,
                Some(
                    build_reaction_fact(
                        bob_post_eid,
                        alice_rid,
                        &ReactionFacet {
                            emoji: "🔥".into(),
                            is_chat: false,
                            channel_scope: None,
                            active: true,
                        },
                    )
                    .unwrap(),
                ),
            ),
        )
        .await;
        let alice_repost_eid = derive_entity_id("alice-repost-1");
        ingest_on(
            &bob,
            make_rec(
                SpacetimeScope::feed(&alice_rid, SCOPE_RING_PUBLIC),
                alice_repost_eid,
                alice_rid,
                now_ms + 17,
                false,
                Some(
                    build_content_anchor_fact(
                        alice_repost_eid,
                        alice_rid,
                        &ContentAnchor {
                            surface: ContentSurface::FeedPost {
                                ring: SCOPE_RING_PUBLIC,
                                reply_to: None,
                                group_id: None,
                                is_local_island: false,
                            },
                            body: "Sharing this!".into(),
                            repost_of: Some(bob_post_eid),
                            quote_of: None,
                            media: None,
                            mentions: Vec::new(),
                            external_id: Some("alice-repost-1".into()),
                            pseudonym_seal_cbor: None,
                            pseudonym_label: None,
                        },
                    )
                    .unwrap(),
                ),
            ),
        )
        .await;
        let comment_mention_eid = derive_entity_id("alice-comment-mention");
        ingest_on(
            &bob,
            make_rec(
                pub_scope,
                comment_mention_eid,
                alice_rid,
                now_ms + 18,
                false,
                Some(
                    build_content_anchor_fact(
                        comment_mention_eid,
                        alice_rid,
                        &ContentAnchor {
                            surface: ContentSurface::Comment {
                                root_post_id: carol_post_eid,
                                parent_id: carol_post_eid,
                            },
                            body: "Check @bob.myc".into(),
                            repost_of: None,
                            quote_of: None,
                            media: None,
                            mentions: vec![MentionRef {
                                start_char: 6,
                                end_char: 14,
                                target_root: bob_rid,
                            }],
                            external_id: Some("alice-comment-mention".into()),
                            pseudonym_seal_cbor: None,
                            pseudonym_label: None,
                        },
                    )
                    .unwrap(),
                ),
            ),
        )
        .await;

        // 10. wall_note with targetPeerId == "local" + mention on Carol's wall
        let wall1_eid = derive_entity_id("wall-1");
        ingest_on(
            &bob,
            make_rec(
                derive_wall_pair_scope(&alice_rid, &bob_rid),
                wall1_eid,
                alice_rid,
                now_ms + 19,
                false,
                Some(
                    build_content_anchor_fact(
                        wall1_eid,
                        alice_rid,
                        &ContentAnchor {
                            surface: ContentSurface::WallNote { wall_owner: bob_rid },
                            body: "Nice wall Bob!".into(),
                            repost_of: None,
                            quote_of: None,
                            media: None,
                            mentions: Vec::new(),
                            external_id: Some("wall-1".into()),
                            pseudonym_seal_cbor: None,
                            pseudonym_label: None,
                        },
                    )
                    .unwrap(),
                ),
            ),
        )
        .await;
        let wall_m1_eid = derive_entity_id("wall-mention-1");
        ingest_on(
            &bob,
            make_rec(
                derive_wall_pair_scope(&alice_rid, &carol_rid),
                wall_m1_eid,
                alice_rid,
                now_ms + 20,
                false,
                Some(
                    build_content_anchor_fact(
                        wall_m1_eid,
                        alice_rid,
                        &ContentAnchor {
                            surface: ContentSurface::WallNote {
                                wall_owner: carol_rid,
                            },
                            body: "Hi @bob.myc on Carol's wall".into(),
                            repost_of: None,
                            quote_of: None,
                            media: None,
                            mentions: vec![MentionRef {
                                start_char: 3,
                                end_char: 11,
                                target_root: bob_rid,
                            }],
                            external_id: Some("wall-mention-1".into()),
                            pseudonym_seal_cbor: None,
                            pseudonym_label: None,
                        },
                    )
                    .unwrap(),
                ),
            ),
        )
        .await;

        // 13. friend_introduction (pending on Bob, accepted on Alice)
        let intro_eid = derive_entity_id("intro-1");
        let intro_pending = IntroductionFacet {
            introducer_root: alice_rid,
            party_a_root: bob_rid,
            party_a_peer: bob_rid,
            party_a_ticket_uri: String::new(),
            party_a_handle_hint: "@bob.myc".into(),
            party_a_display_hint: "Bob".into(),
            party_a_bio_hint: String::new(),
            party_b_root: carol_rid,
            party_b_peer: carol_rid,
            party_b_ticket_uri: String::new(),
            party_b_handle_hint: "@carol.myc".into(),
            party_b_display_hint: "Carol".into(),
            party_b_bio_hint: String::new(),
            note: "Meet each other".into(),
            status_code: INTRO_STATUS_PENDING,
            external_id: Some("intro-1".into()),
        };
        ingest_on(
            &bob,
            make_rec(
                dm_scope,
                intro_eid,
                alice_rid,
                now_ms + 21,
                false,
                Some(build_introduction_fact(intro_eid, &intro_pending).unwrap()),
            ),
        )
        .await;
        let mut intro_accepted = intro_pending;
        intro_accepted.status_code = INTRO_STATUS_ACCEPTED;
        ingest_on(
            &alice,
            make_rec(
                dm_scope,
                intro_eid,
                bob_rid,
                now_ms + 22,
                false,
                Some(build_introduction_fact(intro_eid, &intro_accepted).unwrap()),
            ),
        )
        .await;

        drain_all(&mut alice_ev, &mut alice_notifs);
        drain_all(&mut bob_ev, &mut bob_notifs);
        drain_all(&mut carol_ev, &mut carol_notifs);

        let all_notifs: Vec<&Value> = bob_notifs.iter().chain(alice_notifs.iter()).collect();
        for cat in [
            "direct_message",
            "group_message",
            "event_message",
            "chat_reaction",
            "event_invite",
            "event_update",
            "event_rsvp",
            "event_address_unlocked",
            "post_reply",
            "mention",
            "wall_note",
            "post_reaction",
            "post_repost",
            "friend_introduction",
            "new_friend",
        ] {
            assert!(
                all_notifs.iter().any(|n| n["category"] == cat),
                "missing notification category `{cat}` in {all_notifs:?}"
            );
        }

        assert!(bob_notifs
            .iter()
            .any(|n| n["category"] == "chat_reaction" && n["conversationId"] == dm_ch));
        assert!(bob_notifs.iter().any(|n| n["category"] == "event_message"
            && n["eventId"] == ev_hex
            && n["conversationId"] == ev_ch));
        assert!(bob_notifs.iter().any(|n| n["category"] == "event_update"
            && n["dedupeKey"]
                .as_str()
                .is_some_and(|k| k.starts_with("evt-update:"))
            && n["eventId"] == ev_hex));
        assert!(bob_notifs.iter().any(|n| n["category"] == "event_update"
            && n["dedupeKey"] == format!("evt-cancel:{ev_hex}")
            && n["title"].as_str().is_some_and(|t| t.contains("cancelled"))));
        assert!(bob_notifs.iter().any(|n| n["category"] == "event_address_unlocked"
            && n["eventId"] == ev_hex
            && n["body"] == "123 Secret Garden Ln"));
        assert!(bob_notifs.iter().any(|n| n["category"] == "post_reply"
            && n["postId"] == carol_post_id
            && n["title"].as_str().is_some_and(|t| t.contains("comment"))));
        assert!(bob_notifs.iter().any(|n| n["category"] == "mention"
            && n["dedupeKey"] == format!("mention:comment:alice-comment-mention:{alice_rid_hex}")));
        assert!(bob_notifs.iter().any(|n| n["category"] == "mention"
            && n["dedupeKey"] == format!("mention:wall:wall-mention-1:{alice_rid_hex}")
            && n["targetPeerId"] == carol_rid_hex));
        assert!(bob_notifs
            .iter()
            .any(|n| n["category"] == "mention" && n["conversationId"] == "grp:test-1"));
        assert!(bob_notifs
            .iter()
            .any(|n| n["category"] == "wall_note" && n["targetPeerId"] == "local"));
        assert!(alice_notifs.iter().any(|n| n["category"] == "friend_introduction"
            && n["dedupeKey"] == format!("intro-accepted:intro-1:{bob_rid_hex}")));
        assert!(alice_notifs
            .iter()
            .any(|n| n["category"] == "event_rsvp" && n["eventId"] == ev_hex));

        assert!(
            !bob_notifs.iter().any(|n| n["postId"] == carol_post_id
                && n["category"] != "post_reply"
                && n["category"] != "mention"),
            "broadcast post must be suppressed: {bob_notifs:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn factorized_6nf_normalization_eliminates_update_anomalies_and_deduplicates_cas() {
        let alice_dir = temp_test_dir("norm-alice");
        let bob_dir = temp_test_dir("norm-bob");
        let alice = SovereignUiRuntime::new_in_dir_with_options(
            &alice_dir,
            "127.0.0.1:0",
            "@alice.myc",
        )
        .await
        .unwrap();
        let bob = SovereignUiRuntime::new_in_dir_with_options(
            &bob_dir,
            "127.0.0.1:0",
            "@bob.myc",
        )
        .await
        .unwrap();

        alice
            .dispatch_ipc(
                WindowLabel::MainShell,
                "profile_update",
                json!({ "handle": "alice", "displayName": "Alice" }),
            )
            .await
            .unwrap();
        bob.dispatch_ipc(
            WindowLabel::MainShell,
            "profile_update",
            json!({ "handle": "bob", "displayName": "Bob" }),
        )
        .await
        .unwrap();
        pair_nodes(&alice, &bob).await;

        let alice_rid = alice.local_root_id().await;
        let bob_rid = bob.local_root_id().await;
        let alice_rid_hex = hex::encode(alice_rid);
        let bob_rid_hex = hex::encode(bob_rid);

        // Valid minimal 1x1 red PNG and 1x1 blue PNG for CAS deduplication & avatar update tests.
        const RED_PNG_B64: &str = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR4nGP4z8DwHwAFAAH/iZk9HQAAAABJRU5ErkJggg==";
        const BLUE_PNG_B64: &str = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR4nGNgYPj/HwADAgH/l5bJ/gAAAABJRU5ErkJggg==";
        let red_data_url = format!("data:image/png;base64,{RED_PNG_B64}");
        let blue_data_url = format!("data:image/png;base64,{BLUE_PNG_B64}");

        // 1. Alice publishes an image post (`post1`), quotes it into `post2` and a DM (`dm1`) to Bob.
        let p1 = alice
            .dispatch_ipc(
                WindowLabel::MainShell,
                "feed_publish",
                json!({
                    "body": "Original image post",
                    "ring": "RING_FRIENDS",
                    "mediaDataUrl": red_data_url,
                    "mediaFilename": "red.png",
                }),
            )
            .await
            .unwrap();
        let post1_id = p1["post"]["id"].as_str().unwrap().to_string();
        let post1_eid = derive_entity_id(&post1_id);
        let post1_cid = {
            let g = alice.social.lock().await;
            let (_, anchor) = get_content_anchor(&g.rel, &post1_eid).unwrap();
            anchor.media.unwrap().cid
        };

        let p2 = alice
            .dispatch_ipc(
                WindowLabel::MainShell,
                "feed_publish",
                json!({
                    "body": "Quoting my image post",
                    "ring": "RING_FRIENDS",
                    "sharedPostId": post1_id,
                }),
            )
            .await
            .unwrap();
        let post2_id = p2["post"]["id"].as_str().unwrap().to_string();

        let dm1 = alice
            .dispatch_ipc(
                WindowLabel::MainShell,
                "chat_send",
                json!({
                    "recipientPeerId": bob_rid_hex,
                    "body": "Look at this post in DM",
                    "sharedPostId": post1_id,
                }),
            )
            .await
            .unwrap();
        let dm1_id = dm1["message"]["id"].as_str().unwrap().to_string();

        // Bob publishes a post & DM; Alice comments on Bob's post and reacts to Bob's DM.
        let bob_post = bob
            .dispatch_ipc(
                WindowLabel::MainShell,
                "feed_publish",
                json!({ "body": "Bob's post", "ring": "RING_FRIENDS" }),
            )
            .await
            .unwrap();
        let bob_post_id = bob_post["post"]["id"].as_str().unwrap().to_string();
        let bob_dm = bob
            .dispatch_ipc(
                WindowLabel::MainShell,
                "chat_send",
                json!({ "recipientPeerId": alice_rid_hex, "body": "Hey Alice!" }),
            )
            .await
            .unwrap();
        let bob_dm_id = bob_dm["message"]["id"].as_str().unwrap().to_string();

        wait_until(8_000, || async {
            let as_ = alice
                .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
                .await
                .unwrap();
            as_["posts"].as_array().unwrap().iter().any(|p| p["id"] == bob_post_id)
                && as_["chatMessages"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|m| m["id"] == bob_dm_id)
        })
        .await;

        let comment_res = alice
            .dispatch_ipc(
                WindowLabel::MainShell,
                "feed_comment",
                json!({ "postId": bob_post_id, "body": "Great post Bob!" }),
            )
            .await
            .unwrap();
        let comment_id = comment_res["comment"]["id"].as_str().unwrap().to_string();

        alice
            .dispatch_ipc(
                WindowLabel::MainShell,
                "chat_react",
                json!({ "messageId": bob_dm_id, "emoji": "❤️", "added": true }),
            )
            .await
            .unwrap();

        // Alice hosts an Event with Tier-1 secret venue; Bob RSVPs Going.
        let ev_res = alice
            .dispatch_ipc(
                WindowLabel::MainShell,
                "gathering_create",
                json!({
                    "title": "6NF Launch Party",
                    "publicAreaHint": "Downtown",
                    "exactVenueAddress": "100 Relational Way",
                    "startsUnixS": now_unix_secs() + 7_200,
                    "invitees": [{ "rootId": bob_rid_hex, "canInvite": false }],
                }),
            )
            .await
            .unwrap();
        let ev_id = ev_res["gathering"]["eventId"].as_str().unwrap().to_string();

        wait_until(10_000, || async {
            let bs = bob
                .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
                .await
                .unwrap();
            let has_p1 = bs["posts"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p["id"] == post1_id && p["mediaDataUrl"].is_string());
            let has_p2 = bs["posts"].as_array().unwrap().iter().any(|p| {
                p["id"] == post2_id && p["quotedPost"]["mediaDataUrl"].is_string()
            });
            let has_dm1 = bs["chatMessages"].as_array().unwrap().iter().any(|m| {
                m["id"] == dm1_id && m["sharedPost"]["mediaDataUrl"].is_string()
            });
            let has_comment = bs["posts"].as_array().unwrap().iter().any(|p| {
                p["id"] == bob_post_id
                    && p["comments"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|c| c["id"] == comment_id)
            });
            let has_react = bs["chatMessages"].as_array().unwrap().iter().any(|m| {
                m["id"] == bob_dm_id
                    && m["reactions"]
                        .get("❤️")
                        .and_then(Value::as_u64)
                        .unwrap_or(0)
                        >= 1
            });
            let has_ev = bs["gatherings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|g| g["eventId"] == ev_id);
            has_p1 && has_p2 && has_dm1 && has_comment && has_react && has_ev
        })
        .await;

        bob.dispatch_ipc(
            WindowLabel::MainShell,
            "gathering_rsvp",
            json!({ "eventId": ev_id, "status": "going" }),
        )
        .await
        .unwrap();
        wait_until(8_000, || async {
            let _ = alice
                .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
                .await
                .unwrap();
            let bs = bob
                .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
                .await
                .unwrap();
            bs["gatherings"].as_array().unwrap().iter().any(|g| {
                g["eventId"] == ev_id
                    && g["venueUnlocked"] == true
                    && g["exactVenueAddress"] == "100 Relational Way"
            })
        })
        .await;

        // 2. Assert Bob's `<bob_dir>/cas_store/` stores Alice's image EXACTLY ONCE despite 3 references!
        let list_cas_files = |dir: &std::path::Path| -> Vec<std::path::PathBuf> {
            std::fs::read_dir(dir)
                .map(|rd| {
                    rd.filter_map(|e| e.ok())
                        .map(|e| e.path())
                        .filter(|p| p.is_file())
                        .collect()
                })
                .unwrap_or_default()
        };
        let alice_cas_dir = alice_dir.join("cas_store");
        let bob_cas_dir = bob_dir.join("cas_store");
        let alice_cas_before = list_cas_files(&alice_cas_dir);
        let bob_cas_before = list_cas_files(&bob_cas_dir);
        assert_eq!(
            bob_cas_before.len(),
            1,
            "Alice's image must be deduplicated to EXACTLY 1 encrypted CAS file on Bob's disk, found {bob_cas_before:?}"
        );
        assert_eq!(
            alice_cas_before.len(),
            1,
            "Alice's image must be deduplicated to EXACTLY 1 encrypted CAS file on Alice's disk, found {alice_cas_before:?}"
        );
        let alice_post1_cas_file = alice_cas_before[0].clone();
        let bob_post1_cas_file = bob_cas_before[0].clone();
        assert!(bob
            .backend()
            .get_cas_blob(CasCid::from_raw_bytes(post1_cid.0))
            .unwrap()
            .is_some());

        // Cold restart Bob and verify CAS blob survives disk reload!
        drop(bob);
        tokio::time::sleep(Duration::from_millis(120)).await;
        let bob = SovereignUiRuntime::new_in_dir_with_options(
            &bob_dir,
            "127.0.0.1:0",
            "@bob.myc",
        )
        .await
        .unwrap();
        let bs_cold = bob
            .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
            .await
            .unwrap();
        assert!(bs_cold["posts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["id"] == post1_id && p["mediaDataUrl"].is_string()));
        assert!(bs_cold["posts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["id"] == post2_id && p["quotedPost"]["mediaDataUrl"].is_string()));
        assert!(bs_cold["chatMessages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["id"] == dm1_id && m["sharedPost"]["mediaDataUrl"].is_string()));

        // Re-pair after cold restart on ephemeral port so Alice & Bob resume live sync.
        pair_nodes(&alice, &bob).await;

        // 3. Alice updates her displayName, handle, and avatar via `profile_update`.
        alice
            .dispatch_ipc(
                WindowLabel::MainShell,
                "profile_update",
                json!({
                    "handle": "alicenorm",
                    "displayName": "Alice Normalized",
                    "avatarDataUrl": blue_data_url,
                }),
            )
            .await
            .unwrap();

        // 4. Assert EVERY historical entity on BOTH Alice and Bob reflects "Alice Normalized" + "@alicenorm.myc" (0 stale "Alice"!).
        let assert_zero_stale_alice = |st: &Value, who: &str| -> bool {
            let p1 = st["posts"].as_array().unwrap().iter().find(|p| p["id"] == post1_id);
            let p2 = st["posts"].as_array().unwrap().iter().find(|p| p["id"] == post2_id);
            let bp = st["posts"].as_array().unwrap().iter().find(|p| p["id"] == bob_post_id);
            let dm = st["chatMessages"].as_array().unwrap().iter().find(|m| m["id"] == dm1_id);
            let ev = st["gatherings"].as_array().unwrap().iter().find(|g| g["eventId"] == ev_id);
            let (Some(p1), Some(p2), Some(bp), Some(dm), Some(ev)) = (p1, p2, bp, dm, ev) else {
                return false;
            };
            let comment = bp["comments"]
                .as_array()
                .unwrap()
                .iter()
                .find(|c| c["id"] == comment_id);
            let Some(comment) = comment else {
                return false;
            };
            let ok = p1["displayName"] == "Alice Normalized"
                && p1["handle"].as_str().is_some_and(|h| h.contains("alicenorm"))
                && p1["avatarDataUrl"].is_string()
                && p2["displayName"] == "Alice Normalized"
                && p2["quotedPost"]["displayName"] == "Alice Normalized"
                && p2["quotedPost"]["handle"]
                    .as_str()
                    .is_some_and(|h| h.contains("alicenorm"))
                && dm["senderDisplayName"] == "Alice Normalized"
                && dm["senderHandle"]
                    .as_str()
                    .is_some_and(|h| h.contains("alicenorm"))
                && dm["sharedPost"]["displayName"] == "Alice Normalized"
                && dm["sharedPost"]["handle"]
                    .as_str()
                    .is_some_and(|h| h.contains("alicenorm"))
                && comment["authorDisplayName"] == "Alice Normalized"
                && comment["authorHandle"]
                    .as_str()
                    .is_some_and(|h| h.contains("alicenorm"))
                && ev["hostDisplayName"] == "Alice Normalized"
                && ev["hostHandle"]
                    .as_str()
                    .is_some_and(|h| h.contains("alicenorm"));
            let _ = who;
            ok
        };

        wait_until(10_000, || async {
            let as_ = alice
                .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
                .await
                .unwrap();
            let bs = bob
                .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
                .await
                .unwrap();
            assert_zero_stale_alice(&as_, "alice") && assert_zero_stale_alice(&bs, "bob")
        })
        .await;

        // 5. Alice deletes `post1` -> `post2["quotedPost"]` reflects tombstone/unavailability;
        //    then Alice deletes `post2` and `dm1` -> `cas_store` garbage-collects the orphaned `Cid`!
        alice
            .dispatch_ipc(WindowLabel::MainShell, "feed_delete", json!({ "postId": post1_id }))
            .await
            .unwrap();

        wait_until(8_000, || async {
            let as_ = alice
                .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
                .await
                .unwrap();
            let bs = bob
                .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
                .await
                .unwrap();
            let check_tomb = |st: &Value| {
                st["posts"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|p| p["id"] == post2_id)
                    .is_some_and(|p| {
                        p["quotedPost"]["isDeleted"] == true
                            && p["quotedPost"]["body"] == "Post unavailable"
                    })
            };
            check_tomb(&as_) && check_tomb(&bs)
        })
        .await;

        // Still referenced by post2 and dm1 -> CAS file must still exist on Bob!
        assert!(
            bob_post1_cas_file.is_file(),
            "CAS blob must stay live while referenced by quotes"
        );

        alice
            .dispatch_ipc(WindowLabel::MainShell, "feed_delete", json!({ "postId": post2_id }))
            .await
            .unwrap();
        alice
            .dispatch_ipc(WindowLabel::MainShell, "chat_delete", json!({ "messageId": dm1_id }))
            .await
            .unwrap();

        // Once all references (`post1`, `post2`, `dm1`) are deleted, orphaned `post1_cid` is GC'd from disk!
        wait_until(8_000, || async {
            let _ = alice
                .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
                .await
                .unwrap();
            let _ = bob
                .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
                .await
                .unwrap();
            !alice_post1_cas_file.exists()
                && !bob_post1_cas_file.exists()
                && alice
                    .backend()
                    .get_cas_blob(CasCid::from_raw_bytes(post1_cid.0))
                    .unwrap()
                    .is_none()
                && bob
                    .backend()
                    .get_cas_blob(CasCid::from_raw_bytes(post1_cid.0))
                    .unwrap()
                    .is_none()
        })
        .await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn new_friend_dedupe_profile_refresh_and_thread_root_ids() {
        let dir = temp_test_dir("friend-dedupe-profile");
        let node = SovereignUiRuntime::new_in_dir_with_options(&dir, "127.0.0.1:0", "@alice.myc")
            .await
            .unwrap();
        let lrid = node.local_root_id().await;
        let lrid_hex = hex::encode(lrid);
        let ltag = short_tag_for_root(&lrid);

        // `profile_update` emits both `profile_updated` and `feed_updated`.
        let mut rx = node.subscribe_events();
        node.dispatch_ipc(
            WindowLabel::MainShell,
            "profile_update",
            json!({ "handle": "alice", "displayName": "Alice Prime" }),
        )
        .await
        .unwrap();
        let mut saw_profile_updated = false;
        let mut saw_feed_updated = false;
        while let Ok(raw) = rx.try_recv() {
            if let Ok(v) = serde_json::from_str::<Value>(&raw) {
                if v["type"] == "profile_updated" {
                    saw_profile_updated = true;
                }
                if v["type"] == "feed_updated" {
                    saw_feed_updated = true;
                }
            }
        }
        assert!(saw_profile_updated, "profile_update must emit profile_updated");
        assert!(saw_feed_updated, "profile_update must emit feed_updated");

        // `feed_thread` & `project_post_card_json` always emit `rootId` and `shortTag`
        // on focal, ancestors, replies, comments, and quoted posts.
        let p1 = node
            .dispatch_ipc(
                WindowLabel::MainShell,
                "feed_publish",
                json!({ "body": "Root post", "ring": "RING_FRIENDS" }),
            )
            .await
            .unwrap();
        let p1_id = p1["post"]["id"].as_str().unwrap().to_string();
        assert_eq!(p1["post"]["rootId"], lrid_hex);
        assert_eq!(p1["post"]["shortTag"], ltag);

        let p2 = node
            .dispatch_ipc(
                WindowLabel::MainShell,
                "feed_publish",
                json!({ "body": "Quote post", "ring": "RING_FRIENDS", "repostOfId": p1_id }),
            )
            .await
            .unwrap();
        let p2_id = p2["post"]["id"].as_str().unwrap().to_string();
        assert_eq!(p2["post"]["rootId"], lrid_hex);
        assert_eq!(p2["post"]["quotedPost"]["rootId"], lrid_hex);
        assert_eq!(p2["post"]["quotedPost"]["shortTag"], ltag);

        let _ = node
            .dispatch_ipc(
                WindowLabel::MainShell,
                "feed_comment",
                json!({ "postId": p2_id, "body": "Threaded reply" }),
            )
            .await
            .unwrap();
        let thread = node
            .dispatch_ipc(
                WindowLabel::MainShell,
                "feed_thread",
                json!({ "postId": p2_id }),
            )
            .await
            .unwrap();
        assert_eq!(thread["focal"]["rootId"], lrid_hex);
        assert_eq!(thread["focal"]["shortTag"], ltag);
        assert_eq!(thread["focal"]["quotedPost"]["rootId"], lrid_hex);
        assert_eq!(thread["focal"]["quotedPost"]["shortTag"], ltag);
        let first_reply = &thread["replies"].as_array().unwrap()[0]["post"];
        assert_eq!(first_reply["rootId"], lrid_hex);
        assert_eq!(first_reply["shortTag"], ltag);
        let first_comment = &thread["comments"].as_array().unwrap()[0];
        assert_eq!(first_comment["rootId"], lrid_hex);
        assert_eq!(first_comment["shortTag"], ltag);

        // `collect_active_bilateral_friend_roots` ignores `[0u8; 32]` and provisional
        // pre-PrincipalHello contacts where `root_id == peer_id`, accepting only canonical RootIds.
        use crate::fabric::{
            DeviceCount, MbmlRatioQ16, OnlineStatus, RevocationStatus,
        };
        let bob_dev = [0x42u8; 32];
        let bob_root = [0x99u8; 32];
        let make_presence = |pid: [u8; 32], rid: [u8; 32]| PrincipalPresence {
            root_id: RootId::from_raw_bytes(rid),
            primary_device_id: DeviceId::from_raw_bytes(pid),
            device_ids: vec![DeviceId::from_raw_bytes(pid)],
            sig_vk: MlDsaVerifyingKey::try_from_vec(vec![7u8; 32]).unwrap(),
            udp_addr: EndpointSpec::default(),
            online: OnlineStatus::Online,
            mode: PairModeKind::StandingContact,
            revocation: RevocationStatus::Active,
            active_device_count: DeviceCount::new(1),
            active_contact_roots: Vec::new(),
            mbml_ratio_q16: MbmlRatioQ16::new(65_536),
            display_name_hint: None,
        };
        {
            let mut g = node.social.lock().await;
            g.presence = BTreeMap::from([
                (RootId::from_raw_bytes([0u8; 32]), make_presence(bob_dev, [0u8; 32])),
                (RootId::from_raw_bytes(bob_dev), make_presence(bob_dev, bob_dev)),
            ]);
            let active = collect_active_bilateral_friend_roots(&g);
            assert!(
                active.is_empty(),
                "zero and provisional peer_id==root_id contacts must never trigger new_friend: {active:?}"
            );
            g.presence = BTreeMap::from([
                (RootId::from_raw_bytes(bob_root), make_presence(bob_dev, bob_root)),
            ]);
            let active2 = collect_active_bilateral_friend_roots(&g);
            assert_eq!(active2.len(), 1);
            assert!(active2.contains(&bob_root));
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn test_wall_note_first_class_interactions_and_thread_projection() {
        let alice = SovereignUiRuntime::new_temp("wall-fc-alice").await.unwrap();
        let bob = SovereignUiRuntime::new_temp("wall-fc-bob").await.unwrap();
        pair_nodes(&alice, &bob).await;

        let png = minimal_valid_png();
        let png_b64 = BASE64_STANDARD.encode(&png);
        bob.dispatch_ipc(
            WindowLabel::MainShell,
            "profile_update",
            json!({
                "displayName": "Bob Builder",
                "avatarBase64": png_b64,
            }),
        )
        .await
        .unwrap();

        let alice_root_hex = hex::encode(alice.local_root_id().await);
        let bob_root_hex = hex::encode(bob.local_root_id().await);
        let bob_short_tag = short_tag_for_root(&bob.local_root_id().await);

        let wall_pub = bob
            .dispatch_ipc(
                WindowLabel::MainShell,
                "wall_post_publish",
                json!({
                    "targetRootId": alice_root_hex,
                    "body": "Happy launch day on your wall!",
                    "mediaBase64": png_b64,
                    "mediaMime": "image/png",
                    "mediaFilename": "wallpic.png",
                }),
            )
            .await
            .unwrap();
        let wall_id = wall_pub["wallPost"]["id"].as_str().unwrap().to_string();

        // Wait until Alice receives Bob's wall note, media, and avatar.
        wait_until(10_000, || async {
            let _ = bob.trigger_consensus_pulse().await;
            let _ = alice.trigger_consensus_pulse().await;
            let s = alice
                .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
                .await
                .unwrap();
            s["localProfile"]["wallPosts"]
                .as_array()
                .is_some_and(|arr| {
                    arr.iter().any(|w| {
                        w["id"] == wall_id
                            && w["avatarDataUrl"].as_str().is_some_and(|u| u.starts_with("data:image/"))
                            && w["mediaDataUrl"].as_str().is_some_and(|u| u.starts_with("data:image/"))
                    })
                })
        })
        .await;

        // Verify enriched WallPostJson media & avatar fields on Alice's wall.
        let s0 = alice
            .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
            .await
            .unwrap();
        let w0 = s0["localProfile"]["wallPosts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|w| w["id"] == wall_id)
            .unwrap();
        assert!(w0["avatarDataUrl"].as_str().unwrap().starts_with("data:image/"));
        assert!(
            matches!(w0["mediaMime"].as_str(), Some("image/webp" | "image/png")),
            "unexpected mediaMime: {:?}",
            w0["mediaMime"]
        );
        assert_eq!(w0["mediaKind"], "image");
        assert!(w0["mediaUri"].as_str().unwrap().starts_with("/mycblob/"));
        assert!(
            w0["mediaFilename"]
                .as_str()
                .is_some_and(|f| f.starts_with("wallpic.")),
            "unexpected mediaFilename: {:?}",
            w0["mediaFilename"]
        );
        assert!(w0["mediaSizeBytes"].as_u64().unwrap_or(0) > 0);
        assert_eq!(w0["canReact"], true);
        assert_eq!(w0["createdAtUnixS"], w0["timestampUnixS"]);

        // 1. React on wall note via feed_react.
        alice
            .dispatch_ipc(
                WindowLabel::MainShell,
                "feed_react",
                json!({ "postId": wall_id, "emoji": "❤️" }),
            )
            .await
            .unwrap();
        alice
            .dispatch_ipc(
                WindowLabel::MainShell,
                "feed_react",
                json!({ "postId": wall_id, "emoji": "🔥" }),
            )
            .await
            .unwrap();

        // 2. Comment + nested comment via feed_comment.
        let c1_res = alice
            .dispatch_ipc(
                WindowLabel::MainShell,
                "feed_comment",
                json!({ "postId": wall_id, "body": "Top-level wall comment" }),
            )
            .await
            .unwrap();
        let c1_id = c1_res["comment"]["id"].as_str().unwrap().to_string();
        let c2_res = alice
            .dispatch_ipc(
                WindowLabel::MainShell,
                "feed_comment",
                json!({ "postId": c1_id, "body": "Nested wall comment" }),
            )
            .await
            .unwrap();
        let c2_id = c2_res["comment"]["id"].as_str().unwrap().to_string();

        // 3. FeedPost reply + nested FeedPost reply via feed_publish(replyToId).
        let r1_res = alice
            .dispatch_ipc(
                WindowLabel::MainShell,
                "feed_publish",
                json!({
                    "body": "FeedPost reply to wall note",
                    "ring": "RING_FRIENDS",
                    "replyToId": wall_id,
                }),
            )
            .await
            .unwrap();
        let r1_id = r1_res["post"]["id"].as_str().unwrap().to_string();
        assert_eq!(r1_res["post"]["targetWallPeerId"], alice_root_hex);
        let r2_res = alice
            .dispatch_ipc(
                WindowLabel::MainShell,
                "feed_publish",
                json!({
                    "body": "Nested FeedPost reply",
                    "ring": "RING_FRIENDS",
                    "replyToId": r1_id,
                }),
            )
            .await
            .unwrap();
        let r2_id = r2_res["post"]["id"].as_str().unwrap().to_string();

        // 4. Pure repost + quote repost via feed_repost.
        let pure_repost = alice
            .dispatch_ipc(
                WindowLabel::MainShell,
                "feed_repost",
                json!({ "postId": wall_id, "ring": "RING_FRIENDS" }),
            )
            .await
            .unwrap();
        assert_eq!(pure_repost["post"]["isPureRepost"], true);
        assert_eq!(pure_repost["post"]["targetWallPeerId"], alice_root_hex);
        let quote_repost = alice
            .dispatch_ipc(
                WindowLabel::MainShell,
                "feed_repost",
                json!({
                    "postId": wall_id,
                    "body": "Quoting this wall note!",
                    "ring": "RING_FRIENDS",
                }),
            )
            .await
            .unwrap();
        assert_eq!(quote_repost["post"]["isPureRepost"], false);
        assert_eq!(quote_repost["post"]["targetWallPeerId"], alice_root_hex);

        // Verify enriched WallPostJson engagement counters.
        let s1 = alice
            .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
            .await
            .unwrap();
        let w1 = s1["localProfile"]["wallPosts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|w| w["id"] == wall_id)
            .unwrap();
        assert_eq!(w1["reactions"]["❤️"], 1);
        assert_eq!(w1["reactions"]["🔥"], 1);
        assert_eq!(w1["likeCount"], 1);
        assert_eq!(w1["isLikedByMe"], true);
        assert_eq!(w1["replyCount"], 4);
        assert_eq!(w1["repostCount"], 2);
        assert_eq!(w1["isRepostedByMe"], true);
        let my_rx: Vec<&str> = w1["myReactions"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(my_rx.contains(&"❤️"));
        assert!(my_rx.contains(&"🔥"));
        assert!(my_rx.contains(&"🔁"));

        // 5. feed_thread focused on wall note returns full projected card + both comments and FeedPost replies.
        let wall_thread = alice
            .dispatch_ipc(
                WindowLabel::MainShell,
                "feed_thread",
                json!({ "postId": wall_id }),
            )
            .await
            .unwrap();
        assert_eq!(wall_thread["focal"]["id"], wall_id);
        assert_eq!(wall_thread["focal"]["authorRootId"], bob_root_hex);
        assert_eq!(wall_thread["focal"]["shortTag"], bob_short_tag);
        assert_eq!(wall_thread["focal"]["targetWallPeerId"], alice_root_hex);
        assert_eq!(wall_thread["focal"]["likeCount"], 1);
        assert_eq!(wall_thread["focal"]["isLikedByMe"], true);
        assert_eq!(wall_thread["focal"]["replyCount"], 4);
        assert_eq!(wall_thread["focal"]["repostCount"], 2);
        assert_eq!(wall_thread["focal"]["isRepostedByMe"], true);
        assert_eq!(wall_thread["focal"]["canEdit"], false);
        assert_eq!(wall_thread["focal"]["canDelete"], true);
        assert!(
            wall_thread["focal"]["mediaFilename"]
                .as_str()
                .is_some_and(|f| f.starts_with("wallpic."))
        );
        let reply_ids: Vec<&str> = wall_thread["replies"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|r| r["post"]["id"].as_str())
            .collect();
        assert!(reply_ids.contains(&c1_id.as_str()));
        assert!(reply_ids.contains(&c2_id.as_str()));
        assert!(reply_ids.contains(&r1_id.as_str()));
        assert!(reply_ids.contains(&r2_id.as_str()));

        // 6. feed_thread focused on nested comment includes the WallNote in `ancestors`.
        let comment_thread = alice
            .dispatch_ipc(
                WindowLabel::MainShell,
                "feed_thread",
                json!({ "postId": c2_id }),
            )
            .await
            .unwrap();
        let comment_anc_ids: Vec<&str> = comment_thread["ancestors"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|a| a["id"].as_str())
            .collect();
        assert_eq!(comment_anc_ids, vec![wall_id.as_str(), c1_id.as_str()]);
        assert_eq!(comment_thread["ancestors"][0]["targetWallPeerId"], alice_root_hex);

        // 7. feed_thread focused on FeedPost reply also includes the WallNote in `ancestors`.
        let reply_thread = alice
            .dispatch_ipc(
                WindowLabel::MainShell,
                "feed_thread",
                json!({ "postId": r2_id }),
            )
            .await
            .unwrap();
        let reply_anc_ids: Vec<&str> = reply_thread["ancestors"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|a| a["id"].as_str())
            .collect();
        assert_eq!(reply_anc_ids, vec![wall_id.as_str(), r1_id.as_str()]);

        // 8. feed_unrepost removes Alice's reposts of the wall note.
        alice
            .dispatch_ipc(
                WindowLabel::MainShell,
                "feed_unrepost",
                json!({ "postId": wall_id }),
            )
            .await
            .unwrap();
        let s2 = alice
            .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
            .await
            .unwrap();
        let w2 = s2["localProfile"]["wallPosts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|w| w["id"] == wall_id)
            .unwrap();
        assert_eq!(w2["repostCount"], 0);
        assert_eq!(w2["isRepostedByMe"], false);

        // 9. post_link_mint succeeds on a WallNote.
        let minted = alice
            .dispatch_ipc(
                WindowLabel::MainShell,
                "post_link_mint",
                json!({ "postId": wall_id }),
            )
            .await
            .unwrap();
        let uri = minted["uri"].as_str().unwrap();
        assert!(uri.starts_with("myc://post/v1/"));
        let opened = alice
            .dispatch_ipc(
                WindowLabel::MainShell,
                "post_link_open",
                json!({ "uri": uri }),
            )
            .await
            .unwrap();
        assert_eq!(opened["post"]["id"], wall_id);

        // 10. feed_edit: rejected for non-author wall owner, succeeds for author Bob.
        assert!(
            alice
                .dispatch_ipc(
                    WindowLabel::MainShell,
                    "feed_edit",
                    json!({ "postId": wall_id, "body": "Unauthorized edit" }),
                )
                .await
                .is_err()
        );
        let edited = bob
            .dispatch_ipc(
                WindowLabel::MainShell,
                "feed_edit",
                json!({ "postId": wall_id, "body": "Edited wall note via feed_edit" }),
            )
            .await
            .unwrap();
        assert_eq!(edited["post"]["body"], "Edited wall note via feed_edit");
        assert_eq!(edited["post"]["isEdited"], true);
        wait_until(8_000, || async {
            let _ = bob.trigger_consensus_pulse().await;
            let _ = alice.trigger_consensus_pulse().await;
            let s = alice
                .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
                .await
                .unwrap();
            s["localProfile"]["wallPosts"]
                .as_array()
                .is_some_and(|arr| {
                    arr.iter()
                        .any(|w| w["id"] == wall_id && w["body"] == "Edited wall note via feed_edit")
                })
        })
        .await;

        // 11. Self-wall note edit via wall_post_edit succeeds without self-custody.
        let self_wall = alice
            .dispatch_ipc(
                WindowLabel::MainShell,
                "wall_post_publish",
                json!({ "targetRootId": alice_root_hex, "body": "Note on my own wall" }),
            )
            .await
            .unwrap();
        let self_wall_id = self_wall["wallPost"]["id"].as_str().unwrap().to_string();
        let self_edited = alice
            .dispatch_ipc(
                WindowLabel::MainShell,
                "wall_post_edit",
                json!({ "wallPostId": self_wall_id, "body": "Updated self wall note" }),
            )
            .await
            .unwrap();
        assert_eq!(self_edited["wallPost"]["body"], "Updated self wall note");

        // 12. feed_delete: dual-authority deletion by wall owner Alice succeeds on Bob's wall note!
        alice
            .dispatch_ipc(
                WindowLabel::MainShell,
                "feed_delete",
                json!({ "postId": wall_id }),
            )
            .await
            .unwrap();
        let s3 = alice
            .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
            .await
            .unwrap();
        assert!(
            !s3["localProfile"]["wallPosts"]
                .as_array()
                .unwrap()
                .iter()
                .any(|w| w["id"] == wall_id)
        );
        assert!(
            alice
                .dispatch_ipc(
                    WindowLabel::MainShell,
                    "feed_thread",
                    json!({ "postId": wall_id }),
                )
                .await
                .is_err()
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn test_wall_note_multi_peer_notifications_and_restart_dedupe() {
        let alice_dir = temp_test_dir("wall-notif-alice");
        let bob_dir = temp_test_dir("wall-notif-bob");
        let carol_dir = temp_test_dir("wall-notif-carol");

        let alice = SovereignUiRuntime::new_in_dir_with_options(
            &alice_dir,
            "127.0.0.1:0",
            "@alice.myc",
        )
        .await
        .unwrap();
        let bob = SovereignUiRuntime::new_in_dir_with_options(
            &bob_dir,
            "127.0.0.1:0",
            "@bob.myc",
        )
        .await
        .unwrap();
        let carol = SovereignUiRuntime::new_in_dir_with_options(
            &carol_dir,
            "127.0.0.1:0",
            "@carol.myc",
        )
        .await
        .unwrap();

        pair_nodes(&alice, &bob).await;
        pair_nodes(&alice, &carol).await;
        pair_nodes(&bob, &carol).await;

        let alice_root_hex = hex::encode(alice.local_root_id().await);
        let mut alice_rx = alice.subscribe_events();

        // Bob writes a wall note on Alice's wall.
        let wall_pub = bob
            .dispatch_ipc(
                WindowLabel::MainShell,
                "wall_post_publish",
                json!({
                    "targetRootId": alice_root_hex,
                    "body": "Hey Alice, checking in on your wall!",
                }),
            )
            .await
            .unwrap();
        let wall_id = wall_pub["wallPost"]["id"].as_str().unwrap().to_string();

        // Wait until both Alice and Carol have received Bob's wall note.
        wait_until(12_000, || async {
            let _ = bob.trigger_consensus_pulse().await;
            let _ = alice.trigger_consensus_pulse().await;
            let _ = carol.trigger_consensus_pulse().await;
            let a_has = alice
                .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
                .await
                .unwrap()["localProfile"]["wallPosts"]
                .as_array()
                .is_some_and(|arr| arr.iter().any(|w| w["id"] == wall_id));
            let c_has = carol
                .dispatch_ipc(
                    WindowLabel::MainShell,
                    "feed_thread",
                    json!({ "postId": wall_id }),
                )
                .await
                .is_ok();
            a_has && c_has
        })
        .await;

        // Carol (neither author nor wall owner) reacts, comments, replies via FeedPost, and reposts!
        carol
            .dispatch_ipc(
                WindowLabel::MainShell,
                "feed_react",
                json!({ "postId": wall_id, "emoji": "❤️" }),
            )
            .await
            .unwrap();
        let comment_res = carol
            .dispatch_ipc(
                WindowLabel::MainShell,
                "feed_comment",
                json!({ "postId": wall_id, "body": "Carol commenting on Alice's wall note" }),
            )
            .await
            .unwrap();
        let comment_id = comment_res["comment"]["id"].as_str().unwrap().to_string();
        let reply_res = carol
            .dispatch_ipc(
                WindowLabel::MainShell,
                "feed_publish",
                json!({
                    "body": "Carol FeedPost reply on Alice's wall note",
                    "ring": "RING_FRIENDS",
                    "replyToId": wall_id,
                }),
            )
            .await
            .unwrap();
        let reply_id = reply_res["post"]["id"].as_str().unwrap().to_string();
        let repost_res = carol
            .dispatch_ipc(
                WindowLabel::MainShell,
                "feed_repost",
                json!({ "postId": wall_id, "ring": "RING_FRIENDS" }),
            )
            .await
            .unwrap();
        let repost_id = repost_res["post"]["id"].as_str().unwrap().to_string();

        // Wait until Alice receives all of Carol's interactions on Bob's note on Alice's wall.
        wait_until(12_000, || async {
            let _ = carol.trigger_consensus_pulse().await;
            let _ = alice.trigger_consensus_pulse().await;
            let s = alice
                .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
                .await
                .unwrap();
            s["localProfile"]["wallPosts"]
                .as_array()
                .and_then(|arr| arr.iter().find(|w| w["id"] == wall_id))
                .is_some_and(|w| {
                    w["likeCount"].as_u64() == Some(1)
                        && w["replyCount"].as_u64() == Some(2)
                        && w["repostCount"].as_u64() == Some(1)
                })
        })
        .await;

        // Collect all notification_dispatch events emitted to Alice.
        let mut notifs: Vec<Value> = Vec::new();
        while let Ok(raw) = alice_rx.try_recv() {
            if let Ok(v) = serde_json::from_str::<Value>(&raw) {
                if v["type"] == "notification_dispatch" {
                    notifs.push(v);
                }
            }
        }
        let carol_root_hex = hex::encode(carol.local_root_id().await);
        assert!(
            notifs.iter().any(|n| {
                n["category"] == "post_reaction"
                    && n["dedupeKey"] == format!("react:{wall_id}:{carol_root_hex}:❤️")
            }),
            "expected post_reaction notif for wall owner, got: {notifs:?}"
        );
        assert!(
            notifs.iter().any(|n| {
                n["category"] == "post_reply"
                    && n["dedupeKey"] == format!("comment:{comment_id}")
                    && n["title"].as_str().is_some_and(|t| t.contains("replied on your wall"))
            }),
            "expected comment post_reply notif for wall owner, got: {notifs:?}"
        );
        assert!(
            notifs.iter().any(|n| {
                n["category"] == "post_reply"
                    && n["dedupeKey"] == format!("reply:{reply_id}")
                    && n["title"].as_str().is_some_and(|t| t.contains("replied on your wall"))
            }),
            "expected FeedPost reply post_reply notif for wall owner, got: {notifs:?}"
        );
        assert!(
            notifs.iter().any(|n| {
                n["category"] == "post_repost"
                    && n["dedupeKey"] == format!("repost:{repost_id}")
            }),
            "expected post_repost notif for wall owner, got: {notifs:?}"
        );

        // Cold-restart Alice and verify seed_hydrated_notification_dedupe_keys suppresses replay.
        drop(alice);
        let alice2 = SovereignUiRuntime::new_in_dir_with_options(
            &alice_dir,
            "127.0.0.1:0",
            "@alice.myc",
        )
        .await
        .unwrap();
        let mut alice2_rx = alice2.subscribe_events();
        {
            let mut g = alice2.social.lock().await;
            // Clear persisted ring/zset and invoke seed_hydrated_notification_dedupe_keys directly
            // to prove hydration alone seeds every wall-interaction dedupe key!
            g.notif_zset = ZSetAccumulator::new();
            g.notified_dedupe_ring.clear();
            seed_hydrated_notification_dedupe_keys(&mut g);
            assert!(g.notif_zset.is_present(&format!("wall:{wall_id}")));
            assert!(
                g.notif_zset
                    .is_present(&format!("react:{wall_id}:{carol_root_hex}:❤️"))
            );
            assert!(g.notif_zset.is_present(&format!("comment:{comment_id}")));
            assert!(g.notif_zset.is_present(&format!("reply:{reply_id}")));
            assert!(g.notif_zset.is_present(&format!("repost:{repost_id}")));
        }
        let _ = alice2.trigger_consensus_pulse().await;
        let _ = carol.trigger_consensus_pulse().await;
        tokio::time::sleep(Duration::from_millis(150)).await;
        while let Ok(raw) = alice2_rx.try_recv() {
            if let Ok(v) = serde_json::from_str::<Value>(&raw) {
                assert_ne!(
                    v["type"], "notification_dispatch",
                    "cold restart must not replay wall interaction notification: {v:?}"
                );
            }
        }

        let _ = std::fs::remove_dir_all(&alice_dir);
        let _ = std::fs::remove_dir_all(&bob_dir);
        let _ = std::fs::remove_dir_all(&carol_dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn author_only_chat_delete_sovereignty_and_out_of_order_tombstones() {
        let alice = SovereignUiRuntime::new_temp("chat-del-alice").await.unwrap();
        let bob = SovereignUiRuntime::new_temp("chat-del-bob").await.unwrap();
        let carol = SovereignUiRuntime::new_temp("chat-del-carol").await.unwrap();
        pair_nodes(&alice, &bob).await;
        pair_nodes(&alice, &carol).await;
        pair_nodes(&bob, &carol).await;

        let alice_rid = alice.local_root_id().await;
        let bob_rid = bob.local_root_id().await;
        let carol_rid = carol.local_root_id().await;
        let alice_hex = hex::encode(alice_rid);
        let bob_hex = hex::encode(bob_rid);
        let carol_hex = hex::encode(carol_rid);

        // -------------------------------------------------------------------
        // 1. DM: canDelete projection, non-author rejection, feed_delete rejection, author delete
        // -------------------------------------------------------------------
        let dm_sent = alice
            .dispatch_ipc(
                WindowLabel::MainShell,
                "chat_send",
                json!({ "recipientPeerId": bob_hex, "body": "DM from Alice" }),
            )
            .await
            .unwrap();
        let dm_msg_id = dm_sent["message"]["id"].as_str().unwrap().to_string();
        assert_eq!(dm_sent["message"]["canDelete"], json!(true));

        wait_until(8_000, || async {
            let bs = bob.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            bs["chatMessages"].as_array().is_some_and(|arr| {
                arr.iter().any(|m| m["id"] == dm_msg_id && m["canDelete"] == json!(false))
            })
        })
        .await;

        // Bob (non-author) CANNOT delete Alice's DM via chat_delete!
        let err_bob_dm = bob
            .dispatch_ipc(WindowLabel::MainShell, "chat_delete", json!({ "messageId": dm_msg_id }))
            .await
            .unwrap_err();
        assert!(
            err_bob_dm.to_string().contains("only author can delete message"),
            "unexpected error for non-author DM delete: {err_bob_dm}"
        );

        // Even Alice (author) CANNOT delete a ChatMsg via feed_delete!
        let err_feed_del = alice
            .dispatch_ipc(WindowLabel::MainShell, "feed_delete", json!({ "postId": dm_msg_id }))
            .await
            .unwrap_err();
        assert!(
            err_feed_del.to_string().contains("use chat_delete for chat messages"),
            "unexpected error for feed_delete on ChatMsg: {err_feed_del}"
        );

        // Alice (author) CAN delete her DM and it syncs to Bob!
        alice
            .dispatch_ipc(WindowLabel::MainShell, "chat_delete", json!({ "messageId": dm_msg_id }))
            .await
            .unwrap();
        wait_until(8_000, || async {
            let bs = bob.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            !bs["chatMessages"].as_array().unwrap().iter().any(|m| m["id"] == dm_msg_id)
        })
        .await;

        // -------------------------------------------------------------------
        // 2. Group Chat: canDelete projection, non-author rejection (including group creator!), author delete
        // -------------------------------------------------------------------
        let grp_init = alice
            .dispatch_ipc(
                WindowLabel::MainShell,
                "chat_send",
                json!({
                    "participantPeerIds": [alice_hex, bob_hex, carol_hex],
                    "title": "Sovereign Group",
                    "body": "Alice opens group"
                }),
            )
            .await
            .unwrap();
        let grp_ch = grp_init["message"]["channel"].as_str().unwrap().to_string();
        wait_until(8_000, || async {
            let bs = bob.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            bs["chatMessages"].as_array().is_some_and(|arr| arr.iter().any(|m| m["channel"] == grp_ch))
        })
        .await;

        let bob_grp = bob
            .dispatch_ipc(
                WindowLabel::MainShell,
                "chat_send",
                json!({ "channel": grp_ch, "body": "Bob's group note" }),
            )
            .await
            .unwrap();
        let bob_grp_id = bob_grp["message"]["id"].as_str().unwrap().to_string();
        assert_eq!(bob_grp["message"]["canDelete"], json!(true));

        wait_until(8_000, || async {
            let as_ = alice.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            let cs = carol.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            let has_non_del = |st: &Value| {
                st["chatMessages"].as_array().is_some_and(|arr| {
                    arr.iter().any(|m| m["id"] == bob_grp_id && m["canDelete"] == json!(false))
                })
            };
            has_non_del(&as_) && has_non_del(&cs)
        })
        .await;

        // Neither Alice (group creator) nor Carol can delete Bob's group message!
        let err_alice_grp = alice
            .dispatch_ipc(WindowLabel::MainShell, "chat_delete", json!({ "messageId": bob_grp_id }))
            .await
            .unwrap_err();
        assert!(err_alice_grp.to_string().contains("only author can delete message"));
        let err_carol_grp = carol
            .dispatch_ipc(WindowLabel::MainShell, "chat_delete", json!({ "messageId": bob_grp_id }))
            .await
            .unwrap_err();
        assert!(err_carol_grp.to_string().contains("only author can delete message"));

        // Bob (author) CAN delete his group message and it syncs to Alice and Carol!
        bob.dispatch_ipc(WindowLabel::MainShell, "chat_delete", json!({ "messageId": bob_grp_id }))
            .await
            .unwrap();
        wait_until(8_000, || async {
            let as_ = alice.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            let cs = carol.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            !as_["chatMessages"].as_array().unwrap().iter().any(|m| m["id"] == bob_grp_id)
                && !cs["chatMessages"].as_array().unwrap().iter().any(|m| m["id"] == bob_grp_id)
        })
        .await;

        // -------------------------------------------------------------------
        // 3. Event Chat: Event Host CANNOT delete Guest's Event Chat message!
        //    canDelete == false on Host's view of Guest's message; Guest author delete syncs to Host!
        // -------------------------------------------------------------------
        let starts = now_unix_secs() + 7_200;
        let ev_created = alice
            .dispatch_ipc(
                WindowLabel::MainShell,
                "gathering_create",
                json!({
                    "title": "Forest Gathering",
                    "publicAreaHint": "North Trail",
                    "exactVenueAddress": "77 Moss Lane",
                    "startsUnixS": starts,
                    "invitedPeerIds": [bob_hex, carol_hex],
                }),
            )
            .await
            .unwrap();
        let ev_id = ev_created["gathering"]["eventId"].as_str().unwrap().to_string();
        let evt_ch = format!("evt:{ev_id}");

        wait_until(8_000, || async {
            let bs = bob.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            bs["gatherings"].as_array().is_some_and(|arr| arr.iter().any(|e| e["eventId"] == ev_id))
        })
        .await;
        bob.dispatch_ipc(
            WindowLabel::MainShell,
            "gathering_rsvp",
            json!({ "eventId": ev_id, "status": "going" }),
        )
        .await
        .unwrap();

        let guest_ev_msg = bob
            .dispatch_ipc(
                WindowLabel::MainShell,
                "chat_send",
                json!({ "channel": evt_ch, "body": "Guest Bob bringing snacks" }),
            )
            .await
            .unwrap();
        let guest_ev_msg_id = guest_ev_msg["message"]["id"].as_str().unwrap().to_string();
        assert_eq!(guest_ev_msg["message"]["canDelete"], json!(true));

        wait_until(8_000, || async {
            let as_ = alice.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            as_["chatMessages"].as_array().is_some_and(|arr| {
                arr.iter().any(|m| m["id"] == guest_ev_msg_id && m["canDelete"] == json!(false))
            })
        })
        .await;

        // Event Host (Alice) MUST NOT be able to delete Guest Bob's Event Chat message!
        let err_host_ev = alice
            .dispatch_ipc(
                WindowLabel::MainShell,
                "chat_delete",
                json!({ "messageId": guest_ev_msg_id }),
            )
            .await
            .unwrap_err();
        assert!(err_host_ev.to_string().contains("only author can delete message"));

        // Guest Bob (author) CAN delete his own Event Chat message and it syncs to Event Host Alice!
        bob.dispatch_ipc(
            WindowLabel::MainShell,
            "chat_delete",
            json!({ "messageId": guest_ev_msg_id }),
        )
        .await
        .unwrap();
        wait_until(8_000, || async {
            let as_ = alice.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            !as_["chatMessages"]
                .as_array()
                .unwrap()
                .iter()
                .any(|m| m["id"] == guest_ev_msg_id)
        })
        .await;

        // -------------------------------------------------------------------
        // 4. Out-of-order & In-order Adversarial Forged Tombstone Tests!
        //    Bob pre-empts a future DM entity_id with a forged tombstone BEFORE Alice writes it,
        //    AND injects a forged tombstone AFTER Alice writes a second DM -> Alice's messages survive!
        // -------------------------------------------------------------------
        let dm_scope = SpacetimeScope::pair(&alice_rid, &bob_rid);
        let dm_ch = derive_canonical_pair_dm_channel(&alice_rid, &bob_rid);
        let (min_r, max_r) = sorted_root_pair(alice_rid, bob_rid);
        let dm_policy = ScopePolicy::Pair(min_r, max_r);

        // 4a. Out-of-order attack: Bob seals a forged tombstone for `ooo_eid` BEFORE Alice creates it!
        let ooo_msg_id = "ooo-adversarial-chat-1";
        let ooo_eid = derive_entity_id(ooo_msg_id);
        let forged_ooo_tomb = bob.tombstone_scoped_capsule(dm_scope, ooo_eid).await.unwrap();
        // Inject Bob's forged out-of-order tombstone into Alice BEFORE Alice's live message exists!
        let _ = alice.backend().ingest_external_capsule(forged_ooo_tomb).await;
        // Also ensure Alice's social store observed the out-of-order tombstone.
        let _ = alice
            .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
            .await
            .unwrap();

        // Now Alice legitimately publishes her live ChatMsg for `ooo_eid`!
        let ooo_anchor = ContentAnchor {
            surface: ContentSurface::ChatMsg {
                channel_scope: dm_scope,
                channel_id: dm_ch.clone(),
                channel_kind: ChannelKind::DmPair(min_r, max_r),
                reply_to: None,
            },
            body: "Alice's genuine message beats out-of-order forged tombstone".into(),
            repost_of: None,
            quote_of: None,
            media: None,
            mentions: Vec::new(),
            external_id: Some(ooo_msg_id.into()),
            pseudonym_seal_cbor: None,
            pseudonym_label: None,
        };
        let ooo_wf = build_content_anchor_fact(ooo_eid, alice_rid, &ooo_anchor).unwrap();
        let ooo_rec = alice
            .backend()
            .put_record(PutRecordRequest {
                scope_id: ScopeId::from_raw_bytes(dm_scope),
                entity_id: EntityId::from_raw_bytes(ooo_eid),
                parent_fold: ParentFold::zero(),
                edit_kind: RecordEditKind::Genesis,
                policy: dm_policy.clone(),
                payload: OpaqueRecordPayload::from_vec(encode_rel_wire_fact(&ooo_wf).unwrap()),
                custody_targets: vec![RootId::from_raw_bytes(bob_rid)],
                extra_direct_peers: vec![RootId::from_raw_bytes(bob_rid)],
                custody_ack: CustodyAckTracking::Untracked,
            })
            .await
            .expect("genuine author live ChatMsg must supersede unauthorized out-of-order tombstone");
        {
            let mut g = alice.social.lock().await;
            let _ = apply_fabric_record_locked(&mut g, ooo_rec, alice.backend().blob_streamer(), false);
        }

        // Alice's genuine message MUST survive and render on BOTH Alice AND Bob!
        wait_until(8_000, || async {
            let as_ = alice.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            let bs = bob.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            let has_ooo = |st: &Value| {
                st["chatMessages"].as_array().is_some_and(|arr| {
                    arr.iter().any(|m| {
                        m["id"] == ooo_msg_id
                            && m["body"] == "Alice's genuine message beats out-of-order forged tombstone"
                    })
                })
            };
            has_ooo(&as_) && has_ooo(&bs)
        })
        .await;

        // 4b. In-order attack: Carol (who doesn't hold Alice's DM) or a pre-sealed Bob tombstone
        //     injected AFTER Alice's live ChatMsg arrives MUST be rejected!
        let inorder_msg_id = "inorder-adversarial-chat-2";
        let inorder_eid = derive_entity_id(inorder_msg_id);
        let forged_inorder_tomb = bob.tombstone_scoped_capsule(dm_scope, inorder_eid).await.unwrap();
        // Alice writes her live message locally first (without syncing Bob's forged tomb first):
        let inorder_anchor = ContentAnchor {
            surface: ContentSurface::ChatMsg {
                channel_scope: dm_scope,
                channel_id: dm_ch.clone(),
                channel_kind: ChannelKind::DmPair(min_r, max_r),
                reply_to: None,
            },
            body: "Alice's live message rejects late forged tombstone".into(),
            repost_of: None,
            quote_of: None,
            media: None,
            mentions: Vec::new(),
            external_id: Some(inorder_msg_id.into()),
            pseudonym_seal_cbor: None,
            pseudonym_label: None,
        };
        let inorder_wf = build_content_anchor_fact(inorder_eid, alice_rid, &inorder_anchor).unwrap();
        let inorder_rec = alice
            .backend()
            .put_record(PutRecordRequest {
                scope_id: ScopeId::from_raw_bytes(dm_scope),
                entity_id: EntityId::from_raw_bytes(inorder_eid),
                parent_fold: ParentFold::zero(),
                edit_kind: RecordEditKind::Genesis,
                policy: dm_policy.clone(),
                payload: OpaqueRecordPayload::from_vec(encode_rel_wire_fact(&inorder_wf).unwrap()),
                custody_targets: Vec::new(),
                extra_direct_peers: Vec::new(),
                custody_ack: CustodyAckTracking::Untracked,
            })
            .await
            .unwrap();
        {
            let mut g = alice.social.lock().await;
            let _ = apply_fabric_record_locked(&mut g, inorder_rec, alice.backend().blob_streamer(), false);
        }
        assert!(
            !matches!(
                alice.backend().ingest_external_capsule(forged_inorder_tomb).await,
                Ok(Some(_))
            ),
            "in-order forged tombstone from non-author MUST be rejected"
        );
        let as_after = alice.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
        assert!(
            as_after["chatMessages"].as_array().unwrap().iter().any(|m| m["id"] == inorder_msg_id),
            "Alice's live ChatMsg must remain live after rejected forged tombstone"
        );

        // -------------------------------------------------------------------
        // 5. Same-author ChatMsg -> WallNote surface-mutation attempt is rejected by validate_inbound
        // -------------------------------------------------------------------
        let hook = MyceliumSocialAdmissionHook {
            purged_chats: Arc::new(StdRwLock::new(PurgedChatFilter::default())),
            local_board_opted_in: Arc::new(AtomicBool::new(true)),
        };
        let existing_chat_rec = FabricRecord {
            scope_id: ScopeId::from_raw_bytes(dm_scope),
            entity_id: EntityId::from_raw_bytes(inorder_eid),
            parent_fold: ParentFold::zero(),
            hlc: crate::fabric::types::HlcInstant::new(
                crate::fabric::types::HlcPhysicalMs::new(1_000),
                crate::fabric::types::HlcLogical::new(0),
            ),
            is_tombstone: false,
            is_edited: false,
            author_root_id: RootId::from_raw_bytes(alice_rid),
            sender_device_id: DeviceId::from_raw_bytes(alice_rid),
            policy: dm_policy.clone(),
            payload: OpaqueRecordPayload::from_vec(encode_rel_wire_fact(&inorder_wf).unwrap()),
        };
        let mutated_wall_anchor = ContentAnchor {
            surface: ContentSurface::WallNote { wall_owner: bob_rid },
            body: "mutated to wall note".into(),
            repost_of: None,
            quote_of: None,
            media: None,
            mentions: Vec::new(),
            external_id: Some(inorder_msg_id.into()),
            pseudonym_seal_cbor: None,
            pseudonym_label: None,
        };
        let mutated_wf = build_content_anchor_fact(inorder_eid, alice_rid, &mutated_wall_anchor).unwrap();
        let mutated_rec = FabricRecord {
            is_edited: true,
            hlc: crate::fabric::types::HlcInstant::new(
                crate::fabric::types::HlcPhysicalMs::new(2_000),
                crate::fabric::types::HlcLogical::new(0),
            ),
            payload: OpaqueRecordPayload::from_vec(encode_rel_wire_fact(&mutated_wf).unwrap()),
            ..existing_chat_rec.clone()
        };
        assert_eq!(
            hook.validate_inbound(
                Some(&existing_chat_rec),
                &mutated_rec,
                RootId::from_raw_bytes(bob_rid),
            ),
            RecordAdmissionDecision::Reject,
            "same-author ChatMsg -> WallNote surface mutation must be rejected"
        );
        let raw_non_myr4 = FabricRecord {
            payload: OpaqueRecordPayload::from_vec(b"raw-untagged-bytes".to_vec()),
            ..existing_chat_rec.clone()
        };
        assert_eq!(
            hook.validate_inbound(None, &raw_non_myr4, RootId::from_raw_bytes(bob_rid)),
            RecordAdmissionDecision::Reject,
            "MyceliumSocialAdmissionHook must fail closed on non-MYR5 payloads"
        );

        // -------------------------------------------------------------------
        // 6. Legitimate dual-authority WallNote deletion (by wall_owner) & EventAnchor deletion (by host_root)
        // -------------------------------------------------------------------
        let wall_post = alice
            .dispatch_ipc(
                WindowLabel::MainShell,
                "wall_post_publish",
                json!({ "targetRootId": bob_hex, "body": "Note on Bob's wall" }),
            )
            .await
            .unwrap();
        let wall_id = wall_post["wallPost"]["id"].as_str().unwrap().to_string();
        wait_until(8_000, || async {
            let bs = bob.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            bs["localProfile"]["wallPosts"]
                .as_array()
                .is_some_and(|arr| arr.iter().any(|w| w["id"] == wall_id))
        })
        .await;
        // Bob (wall_owner) CAN still delete Alice's WallNote on his own wall!
        bob.dispatch_ipc(
            WindowLabel::MainShell,
            "wall_post_delete",
            json!({ "wallPostId": wall_id }),
        )
        .await
        .unwrap();
        let bob_pid_hex = hex::encode(bob.live_mesh().local_peer_id());
        wait_until(8_000, || async {
            let as_ = alice.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            as_["peers"][&bob_pid_hex]["wallPosts"]
                .as_array()
                .is_some_and(|arr| !arr.iter().any(|w| w["id"] == wall_id))
        })
        .await;

        // Alice (EventAnchor host_root) CAN still delete her EventAnchor!
        alice
            .dispatch_ipc(
                WindowLabel::MainShell,
                "gathering_delete",
                json!({ "eventId": ev_id }),
            )
            .await
            .unwrap();
        wait_until(8_000, || async {
            let bs = bob.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            !bs["gatherings"].as_array().unwrap().iter().any(|e| e["eventId"] == ev_id)
        })
        .await;

        // -------------------------------------------------------------------
        // 7. Client-Server Hub backend: non-author DM delete rejected locally & on hub,
        //    and out-of-order forged tombstone on hub is superseded by Alice's live ChatMsg!
        // -------------------------------------------------------------------
        use crate::fabric::client_server::{ClientServerSpacetimeBackend, SpacetimeHubServer};
        let hub = SpacetimeHubServer::new();
        let cs_alice_b = ClientServerSpacetimeBackend::connect(
            hub.clone(),
            &FabricHandle::try_from_str("@cs-alice.myc").unwrap(),
        )
        .unwrap();
        let cs_bob_b = ClientServerSpacetimeBackend::connect(
            hub.clone(),
            &FabricHandle::try_from_str("@cs-bob.myc").unwrap(),
        )
        .unwrap();
        let cs_alice = SovereignUiRuntime::with_backend(cs_alice_b.clone())
            .await
            .unwrap();
        let cs_bob = SovereignUiRuntime::with_backend(cs_bob_b.clone())
            .await
            .unwrap();
        let (cs_a_ticket, _) = cs_alice_b.mint_pair_ticket().await.unwrap();
        let (cs_b_ticket, _) = cs_bob_b.mint_pair_ticket().await.unwrap();
        cs_alice_b
            .connect_pair_ticket(&cs_b_ticket, PairModeKind::StandingContact)
            .await
            .unwrap();
        cs_bob_b
            .connect_pair_ticket(&cs_a_ticket, PairModeKind::StandingContact)
            .await
            .unwrap();

        let cs_a_rid = cs_alice.local_root_id().await;
        let cs_b_rid = cs_bob.local_root_id().await;
        let cs_dm_scope = SpacetimeScope::pair(&cs_a_rid, &cs_b_rid);
        let cs_dm_ch = derive_canonical_pair_dm_channel(&cs_a_rid, &cs_b_rid);
        let (cs_min, cs_max) = sorted_root_pair(cs_a_rid, cs_b_rid);
        let cs_dm_policy = ScopePolicy::Pair(cs_min, cs_max);

        // Out-of-order forged tombstone published by Bob to the Hub BEFORE Alice publishes!
        let cs_ooo_id = "cs-ooo-chat-1";
        let cs_ooo_eid = derive_entity_id(cs_ooo_id);
        let _ = cs_bob_b
            .delete_record(
                ScopeId::from_raw_bytes(cs_dm_scope),
                EntityId::from_raw_bytes(cs_ooo_eid),
                ParentFold::zero(),
                cs_dm_policy.clone(),
                vec![RootId::from_raw_bytes(cs_a_rid)],
            )
            .await
            .unwrap();

        // Alice publishes her genuine live ChatMsg to the Hub -> supersedes Bob's forged tombstone on Hub & Bob!
        let cs_anchor = ContentAnchor {
            surface: ContentSurface::ChatMsg {
                channel_scope: cs_dm_scope,
                channel_id: cs_dm_ch,
                channel_kind: ChannelKind::DmPair(cs_min, cs_max),
                reply_to: None,
            },
            body: "Hub live ChatMsg supersedes forged tombstone".into(),
            repost_of: None,
            quote_of: None,
            media: None,
            mentions: Vec::new(),
            external_id: Some(cs_ooo_id.into()),
            pseudonym_seal_cbor: None,
            pseudonym_label: None,
        };
        let cs_wf = build_content_anchor_fact(cs_ooo_eid, cs_a_rid, &cs_anchor).unwrap();
        let _ = cs_alice_b
            .put_record(PutRecordRequest {
                scope_id: ScopeId::from_raw_bytes(cs_dm_scope),
                entity_id: EntityId::from_raw_bytes(cs_ooo_eid),
                parent_fold: ParentFold::zero(),
                edit_kind: RecordEditKind::Genesis,
                policy: cs_dm_policy.clone(),
                payload: OpaqueRecordPayload::from_vec(encode_rel_wire_fact(&cs_wf).unwrap()),
                custody_targets: vec![RootId::from_raw_bytes(cs_b_rid)],
                extra_direct_peers: vec![RootId::from_raw_bytes(cs_b_rid)],
                custody_ack: CustodyAckTracking::Untracked,
            })
            .await
            .unwrap();

        let bob_hub_rec = cs_bob_b
            .get_record(
                ScopeId::from_raw_bytes(cs_dm_scope),
                EntityId::from_raw_bytes(cs_ooo_eid),
            )
            .await
            .expect("Bob must receive Alice's genuine ChatMsg over Hub");
        assert!(!bob_hub_rec.is_tombstone);
        assert_eq!(bob_hub_rec.author_root_id, RootId::from_raw_bytes(cs_a_rid));

        // Now Bob's direct `delete_record` on Alice's live ChatMsg MUST fail!
        assert!(
            cs_bob_b
                .delete_record(
                    ScopeId::from_raw_bytes(cs_dm_scope),
                    EntityId::from_raw_bytes(cs_ooo_eid),
                    ParentFold::zero(),
                    cs_dm_policy,
                    vec![RootId::from_raw_bytes(cs_a_rid)],
                )
                .await
                .is_err(),
            "ClientServerSpacetimeBackend::delete_record must reject non-author ChatMsg delete"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn cold_boot_two_hop_ring_friends_mention_fires_before_author_reconnects_and_before_subscribe()
    {
        let alice_dir = temp_test_dir("cb-mention-alice");
        let bob_dir = temp_test_dir("cb-mention-bob");
        let carol_dir = temp_test_dir("cb-mention-carol");

        let alice = SovereignUiRuntime::new_in_dir_with_options(
            &alice_dir,
            "127.0.0.1:0",
            "@alice.myc",
        )
        .await
        .unwrap();
        let bob = SovereignUiRuntime::new_in_dir_with_options(&bob_dir, "127.0.0.1:0", "@bob.myc")
            .await
            .unwrap();
        let carol = SovereignUiRuntime::new_in_dir_with_options(
            &carol_dir,
            "127.0.0.1:0",
            "@carol.myc",
        )
        .await
        .unwrap();

        pair_nodes(&alice, &bob).await;
        pair_nodes(&bob, &carol).await;
        pair_nodes(&alice, &carol).await;

        let carol_rid_hex = hex::encode(carol.local_root_id().await);
        let alice_rid_hex = hex::encode(alice.local_root_id().await);
        wait_until(8_000, || async {
            let cs = carol
                .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
                .await
                .unwrap();
            cs["peers"].as_object().is_some_and(|m| {
                m.values()
                    .any(|p| p["rootId"] == alice_rid_hex && p["isFriend"] == true)
            })
        })
        .await;

        // Carol shuts down cold; Alice publishes a RING_FRIENDS @carol mention synced to Bob, then Alice ALSO goes offline!
        carol.flush_pending_persistence().await;
        drop(carol);

        let post_id = alice
            .dispatch_ipc(
                WindowLabel::MainShell,
                "feed_publish",
                json!({
                    "body": "Offline two-hop friend mention @carol",
                    "ring": "RING_FRIENDS",
                    "mentions": [{ "rootId": carol_rid_hex, "handle": "@carol.myc" }],
                }),
            )
            .await
            .unwrap()["post"]["id"]
            .as_str()
            .unwrap()
            .to_string();

        wait_until(8_000, || async {
            let _ = alice.trigger_consensus_pulse().await;
            let _ = bob.trigger_consensus_pulse().await;
            let has_post = bob
                .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
                .await
                .unwrap()["posts"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p["id"] == post_id);
            has_post && !bob.custodian_capsules_snapshot().await.is_empty()
        })
        .await;

        // Shut down Alice so ONLY Bob can deliver Alice's RING_FRIENDS post to cold-booted Carol2
        // (Alice is strictly absent from Carol2's live `presence`!).
        alice.flush_pending_persistence().await;
        drop(alice);

        let carol2 = SovereignUiRuntime::new_in_dir_with_options(
            &carol_dir,
            "127.0.0.1:0",
            "@carol.myc",
        )
        .await
        .unwrap();
        // Pair Bob <-> Carol2 BEFORE subscribing to `carol2.subscribe_events()` to verify BOTH:
        // 1) Option-B cold-boot `is_known_friend` authorizes RING_FRIENDS mention notification while Alice is offline, and
        // 2) `NotificationOutbox` preserves pre-subscriber notifications until `subscribe_events()` attaches!
        pair_nodes(&bob, &carol2).await;
        wait_until(8_000, || async {
            let _ = bob.trigger_consensus_pulse().await;
            let _ = carol2.trigger_consensus_pulse().await;
            carol2
                .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
                .await
                .unwrap()["posts"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p["id"] == post_id)
        })
        .await;

        let mut c2_rx = carol2.subscribe_events();
        let mut mention_notifs = Vec::new();
        while let Ok(raw) = c2_rx.try_recv() {
            if let Ok(v) = serde_json::from_str::<Value>(&raw)
                && v["type"] == "notification_dispatch"
                && v["postId"] == post_id
            {
                mention_notifs.push(v);
            }
        }
        assert_eq!(
            mention_notifs.len(),
            1,
            "Carol2 must receive exactly 1 buffered RING_FRIENDS mention notification even while Alice is offline: {mention_notifs:?}"
        );
        assert_eq!(mention_notifs[0]["category"], "mention");

        let _ = std::fs::remove_dir_all(&alice_dir);
        let _ = std::fs::remove_dir_all(&bob_dir);
        let _ = std::fs::remove_dir_all(&carol_dir);
    }

    #[test]
    fn sm38_notification_outbox_atomic_buffering_to_live_fifo_order() {
        let outbox = NotificationOutbox::default();
        let (tx, _) = broadcast::channel(32);
        for i in 0..5 {
            outbox.send(&tx, format!("msg-{i}"));
        }
        let mut rx = outbox.subscribe(&tx);
        for i in 5..8 {
            outbox.send(&tx, format!("msg-{i}"));
        }
        let mut received = Vec::new();
        while let Ok(m) = rx.try_recv() {
            received.push(m);
        }
        let expected: Vec<String> = (0..8).map(|i| format!("msg-{i}")).collect();
        assert_eq!(received, expected);
    }

    #[tokio::test]
    async fn sm39_cold_boot_preserves_group_governance_epochs_and_checkin_disable_clears_vk() {
        let dir = temp_test_dir("sm39-epoch-and-checkin");
        let gid = {
            let node =
                SovereignUiRuntime::new_in_dir_with_options(&dir, "127.0.0.1:0", "@host.myc")
                    .await
                    .unwrap();
            let created = node
                .dispatch_ipc(
                    WindowLabel::MainShell,
                    "group_create",
                    json!({
                        "title": "Epoch Group",
                        "description": "Durable epoch test",
                        "chatEnabled": true
                    }),
                )
                .await
                .unwrap();
            let gid_hex = created["group"]["id"].as_str().unwrap().to_string();
            let gid = crate::mycblob::parse_bao_root_hex(&gid_hex).unwrap();

            // Simulate advancing governance epoch to 7 and persisting via SelfPrefs
            {
                let mut guard = node.social.lock().await;
                guard.group_governance_epochs.insert(gid, 7);
                let mut prefs = get_self_prefs(&guard.rel);
                assert!(prefs.set_governance_epoch_for_group(gid, 7));
                let wf = build_self_prefs_fact(&prefs).unwrap();
                drop(guard);
                node.put_self_fact(derive_self_prefs_record_id(), wf, true)
                    .await
                    .unwrap();
            }

            // Create gathering with venue check-in enabled, then disable via `gathering_edit`
            let starts = now_unix_secs() + 7_200;
            let ev_created = node
                .dispatch_ipc(
                    WindowLabel::MainShell,
                    "gathering_create",
                    json!({
                        "title": "Check-in Event",
                        "startsUnixS": starts,
                        "checkinEnabled": true,
                        "publicAreaHint": "Park"
                    }),
                )
                .await
                .unwrap();
            let ev_hex = ev_created["gathering"]["eventId"].as_str().unwrap().to_string();
            assert_eq!(ev_created["gathering"]["checkinEnabled"], json!(true));
            assert!(
                node.dispatch_ipc(
                    WindowLabel::MainShell,
                    "gathering_checkin_qr",
                    json!({ "eventId": ev_hex }),
                )
                .await
                .is_ok()
            );

            let ev_edited = node
                .dispatch_ipc(
                    WindowLabel::MainShell,
                    "gathering_edit",
                    json!({
                        "eventId": ev_hex,
                        "checkinEnabled": false
                    }),
                )
                .await
                .unwrap();
            assert_eq!(ev_edited["gathering"]["checkinEnabled"], json!(false));
            let ev_id = crate::mycblob::parse_bao_root_hex(&ev_hex).unwrap();
            {
                let guard = node.social.lock().await;
                let (_, ev_anchor) = get_event_anchor(&guard.rel, &ev_id).unwrap();
                assert!(!ev_anchor.checkin_enabled);
                assert_eq!(ev_anchor.checkin_vk, None);
                assert_eq!(
                    get_self_scope_auth(&guard.rel, &ev_id).and_then(|a| a.checkin_seed),
                    None
                );
            }
            assert!(
                node.dispatch_ipc(
                    WindowLabel::MainShell,
                    "gathering_checkin_qr",
                    json!({ "eventId": ev_hex }),
                )
                .await
                .is_err()
            );
            node.backend.flush_pending_persistence().await;
            gid
        };

        // Cold reboot from encrypted vault and verify `group_governance_epochs[gid] == 7`!
        let rebooted =
            SovereignUiRuntime::new_in_dir_with_options(&dir, "127.0.0.1:0", "@host.myc")
                .await
                .unwrap();
        {
            let guard = rebooted.social.lock().await;
            assert_eq!(guard.group_governance_epochs.get(&gid).copied(), Some(7));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn deferred_pending_invite_persistence_never_clobbers_concurrent_friend_invite_accept_or_block() {
        let hub = crate::fabric::client_server::SpacetimeHubServer::new();
        let alice_b = crate::fabric::client_server::ClientServerSpacetimeBackend::connect(
            Arc::clone(&hub),
            &crate::fabric::FabricHandle::normalize("@alice.myc").unwrap(),
        )
        .unwrap();
        let bob_b = crate::fabric::client_server::ClientServerSpacetimeBackend::connect(
            Arc::clone(&hub),
            &crate::fabric::FabricHandle::normalize("@bob.myc").unwrap(),
        )
        .unwrap();
        let alice = SovereignUiRuntime::with_backend(alice_b).await.unwrap();
        let bob = SovereignUiRuntime::with_backend(bob_b).await.unwrap();

        let a_rid = alice.local_root_id().await;
        let b_rid = bob.local_root_id().await;
        let a_rid_hex = hex::encode(a_rid);
        let b_rid_hex = hex::encode(b_rid);

        let minted = alice
            .dispatch_ipc(WindowLabel::MainShell, "pair_ticket_mint", json!({}))
            .await
            .unwrap();
        let uri = minted["uri"].as_str().unwrap().to_string();
        let conn = bob
            .dispatch_ipc(
                WindowLabel::MainShell,
                "pair_ticket_connect",
                json!({ "uri": uri }),
            )
            .await
            .unwrap();
        assert_eq!(conn["status"], json!("invite_sent"));

        wait_until(8_000, || async {
            let sa = alice
                .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
                .await
                .unwrap();
            sa["pendingFriendInvites"].as_array().is_some_and(|arr| {
                arr.iter()
                    .any(|i| i["rootId"] == b_rid_hex && i["direction"] == "inbound")
            })
        })
        .await;

        // Snapshot the exact pre-accept `DeferredSelfPeerEdge` (`PendingInboundInvite` at `R_b.hlc`)
        // that a preempted `RecordIngested` background task holds across its unlocked gap.
        let stale_deferred_pending = {
            let guard = alice.social.lock().await;
            let live_pending = get_self_peer_edge(&guard.rel, &b_rid);
            assert!(live_pending.is_pending_inbound_invite());
            DeferredSelfPeerEdge::new(&SelfPeerEdge::default(), live_pending)
        };

        // Also verify that a concurrent `update_contact_policy` with an earlier pre-Dave policy
        // snapshot NEVER falsely promotes an unaccepted `SoftBridge` inbound peer on `ClientServerSpacetimeBackend`.
        let dave_b = crate::fabric::client_server::ClientServerSpacetimeBackend::connect(
            Arc::clone(&hub),
            &crate::fabric::FabricHandle::normalize("@dave.myc").unwrap(),
        )
        .unwrap();
        let dave_rid = dave_b.local_root_id().await;
        let (alice_ticket, _) = alice.backend.mint_pair_ticket().await.unwrap();
        let _ = dave_b
            .connect_pair_ticket(&alice_ticket, PairModeKind::SoftBridge)
            .await
            .unwrap();
        // Simulate Alice's background `ContactsChanged` handler flushing a stale `ContactPolicyState`
        // captured 1us before Dave connected (before `R_dave` invite capsule was even published!).
        alice
            .backend
            .update_contact_policy(ContactPolicyState::default())
            .await;
        let alice_pres_after_stale_policy = alice.backend.presence_snapshot().await;
        assert_eq!(
            alice_pres_after_stale_policy
                .get(&dave_rid)
                .map(|p| p.mode),
            Some(PairModeKind::SoftBridge),
            "quarantined unaccepted SoftBridge peer must never flip to StandingContact on stale policy flush"
        );

        // Foreground user accepts the invite (`Standing` at `R_a.hlc > R_b.hlc`).
        let acc = alice
            .dispatch_ipc(
                WindowLabel::MainShell,
                "friend_invite_accept",
                json!({ "rootId": b_rid_hex }),
            )
            .await
            .unwrap();
        assert_eq!(acc["status"], json!("accepted"));

        // Resume the preempted deferred persistence task with its stale `PendingInboundInvite` snapshot:
        // Verus-proven `reconcile_deferred_self_peer_edge_relation_kernel` MUST preserve `Standing`.
        let wrote_stale = persist_self_peer_edges(
            &alice.backend,
            &alice.social,
            &alice.persist_mutex,
            vec![(b_rid, stale_deferred_pending)],
        )
        .await;
        assert!(
            !wrote_stale,
            "stale PendingInboundInvite snapshot must never overwrite newer Standing friendship"
        );

        wait_until(8_000, || async {
            let _ = alice.trigger_consensus_pulse().await;
            let _ = bob.trigger_consensus_pulse().await;
            let sa = alice
                .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
                .await
                .unwrap();
            let sb = bob
                .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
                .await
                .unwrap();
            sa["peers"].as_object().is_some_and(|m| {
                m.values()
                    .any(|p| p["rootId"] == b_rid_hex && p["isFriend"] == json!(true))
            }) && sb["peers"].as_object().is_some_and(|m| {
                m.values()
                    .any(|p| p["rootId"] == a_rid_hex && p["isFriend"] == json!(true))
            })
        })
        .await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn tier3_indictment_slashes_voucher_work_before_revocation_policy_publication() {
        use crate::domain::tribunal_schema::StatutoryCouncilAttestation;
        use crate::fabric::NetworkTrustPort;
        use crate::fabric::types::{PrincipalId, WorkKib};
        use mycelium_crypto::{CryptoSubstrate, Suite01Frodo1344SlhSha2};
        use mycelium_data::REPORT_CAT_CHILD_SAFETY;

        let victim_dir = temp_test_dir("t3-order-victim");
        let voucher_dir = temp_test_dir("t3-order-voucher");
        let seed_dir = temp_test_dir("t3-order-seed");
        let accused_dir = temp_test_dir("t3-order-accused");

        let victim = SovereignUiRuntime::new_in_dir_with_options(&victim_dir, "127.0.0.1:0", "@t3victim.myc").await.unwrap();
        let voucher = SovereignUiRuntime::new_in_dir_with_options(&voucher_dir, "127.0.0.1:0", "@t3voucher.myc").await.unwrap();
        let seed = SovereignUiRuntime::new_in_dir_with_options(&seed_dir, "127.0.0.1:0", "@t3seed.myc").await.unwrap();
        let accused = SovereignUiRuntime::new_in_dir_with_options(&accused_dir, "127.0.0.1:0", "@t3accused.myc").await.unwrap();

        pair_nodes(&voucher, &accused).await;
        pair_nodes(&voucher, &victim).await;
        pair_nodes(&victim, &seed).await;

        let accused_rid = accused.local_root_id().await;
        let accused_hex = hex::encode(accused_rid);
        let victim_hex = hex::encode(victim.local_root_id().await);
        let intro = voucher
            .dispatch_ipc(
                WindowLabel::MainShell,
                "friend_introduce",
                json!({ "peerAId": accused_hex, "peerBId": victim_hex, "note": "Vouched" }),
            )
            .await
            .unwrap();
        let intro_id = intro["introId"].as_str().unwrap().to_string();
        wait_until(8_000, || async {
            let _ = voucher.trigger_consensus_pulse().await;
            let _ = accused.trigger_consensus_pulse().await;
            let _ = victim.trigger_consensus_pulse().await;
            let sa = accused.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            let sv = victim.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await.unwrap();
            sa["introductions"].as_array().unwrap().iter().any(|i| i["id"] == json!(intro_id))
                && sv["introductions"].as_array().unwrap().iter().any(|i| i["id"] == json!(intro_id))
        })
        .await;
        accused.dispatch_ipc(WindowLabel::MainShell, "introduction_accept", json!({ "introId": intro_id })).await.unwrap();
        victim.dispatch_ipc(WindowLabel::MainShell, "introduction_accept", json!({ "introId": intro_id })).await.unwrap();
        wait_until(8_000, || async {
            let _ = accused.trigger_consensus_pulse().await;
            let _ = victim.trigger_consensus_pulse().await;
            victim.has_peer_root_in_live_peers(&accused.transport().local_peer_id(), &accused_rid).await
        })
        .await;

        let (vk0, sk0) = Suite01Frodo1344SlhSha2.sig_keygen(&[0x51u8; 64]).unwrap();
        let (vk1, sk1) = Suite01Frodo1344SlhSha2.sig_keygen(&[0x52u8; 64]).unwrap();
        let (vk2, _sk2) = Suite01Frodo1344SlhSha2.sig_keygen(&[0x53u8; 64]).unwrap();
        for n in [&victim, &voucher, &seed, &accused] {
            n.set_statutory_council_vks([vk0.clone(), vk1.clone(), vk2.clone()]).await;
        }

        let trust_port = victim.backend().network_trust_opt().unwrap().clone();
        let seed_dev = PrincipalId::from_device_id(DeviceId::from_raw_bytes(seed.transport().local_peer_id()));
        let voucher_dev = PrincipalId::from_device_id(DeviceId::from_raw_bytes(voucher.transport().local_peer_id()));
        trust_port.record_verified_work(seed_dev, voucher_dev, WorkKib::new(50_000)).unwrap();

        // Spawn a tight concurrent observer checking the exact first microsecond `is_device_revoked` flips true!
        let victim_backend = Arc::clone(victim.backend());
        let trust_obs = trust_port.clone();
        let observer = tokio::spawn(async move {
            loop {
                if victim_backend
                    .is_device_revoked(DeviceId::from_raw_bytes(accused_rid))
                    .await
                    .is_revoked()
                {
                    let work_at_revocation: u64 = trust_obs
                        .export_snapshot()
                        .work_edges
                        .iter()
                        .find(|&&(f, t, _)| f == *seed_dev.as_bytes() && t == *voucher_dev.as_bytes())
                        .map_or(0, |&(_, _, w)| w);
                    return work_at_revocation;
                }
                tokio::task::yield_now().await;
            }
        });

        let primary_eid = [0xE1u8; 32];
        let mut att = StatutoryCouncilAttestation {
            case_id: crate::domain::tribunal_schema::derive_tribunal_case_id(&accused_rid, &primary_eid),
            accused_root: accused_rid,
            primary_entity_id: primary_eid,
            category_code: REPORT_CAT_CHILD_SAFETY,
            verdict_hlc_ms: seed.backend().spacetime_now_ms().await.get(),
            reach_tier: 3,
            is_permanent: true,
            log_duration_q16: mycelium_trust::LOG_DURATION_ETERNITY_Q16,
            purge_entity_ids: vec![[0xE2u8; 32], [0xE3u8; 32]],
            withheld_nullifier_digests: Vec::new(),
            council_signatures: Vec::new(),
        };
        att.sign_with_council_key(0, &sk0).unwrap();
        att.sign_with_council_key(1, &sk1).unwrap();
        seed.publish_statutory_council_indictment(att).await.unwrap();

        wait_until(10_000, || async {
            let _ = seed.trigger_consensus_pulse().await;
            let _ = victim.trigger_consensus_pulse().await;
            victim.is_device_revoked(&accused_rid).await
        })
        .await;

        let work_at_first_revocation = tokio::time::timeout(Duration::from_secs(5), observer)
            .await
            .expect("observer finished")
            .expect("observer join");
        assert!(
            work_at_first_revocation < 50_000,
            "voucher verified work MUST already be slashed at the exact instant is_device_revoked becomes observable (got {work_at_first_revocation})"
        );

        let _ = std::fs::remove_dir_all(&victim_dir);
        let _ = std::fs::remove_dir_all(&voucher_dir);
        let _ = std::fs::remove_dir_all(&seed_dir);
        let _ = std::fs::remove_dir_all(&accused_dir);
    }
}
