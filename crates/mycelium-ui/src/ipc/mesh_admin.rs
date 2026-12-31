// SPDX-License-Identifier: AGPL-3.0-or-later
//! Pairing tickets, mesh relay endpoints, and P2P APK quorum IPC handlers.

#![allow(clippy::too_many_arguments, clippy::type_complexity)]


use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use mycelium_caps::HardwarePostureTier;
use mycelium_crypto::{PINNED_STATUTORY_ESP_KEM_EK, SUITE03_KEM_WIRE_LEN};
use mycelium_data::{ScopePolicy, SketchCell, SpacetimeCapsule, SpacetimeScope};
use serde_json::{Value, json};
use tokio::sync::{broadcast, mpsc};

use crate::apk_updater::{ApkReleaseManifest, ApkWitnessAttestation, PeerTrustLineage};
use crate::cap_isolation::VerifiedTauriManifests;
use crate::domain::contacts_view::is_active_standing_edge;
use crate::domain::social_schema::*;
use crate::domain::tribunal_schema::{
    ATTR_PAIR_NO_CONTACT, ATTR_TRIBUNAL_DOSSIER, PairNoContactFacet, TribunalDossierFacet,
    build_pair_no_contact_fact, collect_finalized_indictment_case_ids_in_rel,
    derive_pair_no_contact_record_id, project_dossier_status_in_rel,
};
use crate::domain::visibility::{SCOPE_RING_FOAF, SCOPE_RING_PUBLIC};
use crate::error::UiError;
use crate::fabric::mesh::MeshSpacetimeBackend;
use crate::fabric::port::{FabricInboundEvent, PutRecordRequest, SpacetimeBackend};
use crate::fabric::types::{
    ApkBinaryBytes, ApkSeederRole, ApkVersionCode, CapsuleDigest, CertSha256, ClockSkewMs,
    CouncilVerifyingKeys, CustodyAckTracking, DeviceId, DisplayNameHint, EndpointSpec, EntityId,
    FabricHandle, InstallConsent, InvitePsk32, LocalIpList, MlDsaVerifyingKey, MlKemDecapsKey,
    MlKemEncapsKey, NetworkHandoverMode, OpaqueRecordPayload, PairModeKind, ParentFold, PeerCount,
    PersistMode, PurgeDisposition, RecordEditKind, RelayClearPolicy, RootId, ScopeId, VaultDirPath,
};
use crate::mycblob::MycblobStreamer;
use crate::qr_svg::render_qr_svg;
use crate::runtime::*;
use crate::transport::{LiveMeshEngine, LivePairTicket};
use crate::transport_port::CapsuleTransport;

use super::projections::{req_hex32, req_str};

pub(crate) fn effective_invite_base_url() -> Option<String> {
    std::env::var("MYCELIUM_INVITE_BASE_URL")
        .ok()
        .or_else(|| option_env!("MYCELIUM_INVITE_BASE_URL").map(ToString::to_string))
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty())
}

#[must_use]
pub(crate) fn format_pair_ticket_share_url(uri: &str) -> String {
    let trimmed = uri.trim();
    if let Some(base) = effective_invite_base_url()
        && let Some(ticket_b64) = trimmed.strip_prefix("myc://pair/v1/")
    {
        format!("{base}/#pair/v1/{ticket_b64}")
    } else {
        trimmed.to_string()
    }
}

#[must_use]
pub(crate) fn extract_canonical_pair_ticket_uri(raw: &str) -> String {
    fn take_token(rest: &str) -> &str {
        rest.split(|c: char| {
            c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | ')' | ']' | '}')
        })
        .next()
        .unwrap_or(rest)
        .trim_end_matches(['.', ',', '!', ';'])
    }
    let trimmed = raw.trim();
    if let Some((_, rest)) = trimmed.split_once("myc://pair/v1/") {
        return format!("myc://pair/v1/{}", take_token(rest));
    }
    if let Some((_, rest)) = trimmed.split_once("#pair/v1/") {
        return format!("myc://pair/v1/{}", take_token(rest));
    }
    if let Some(rest) = trimmed.strip_prefix("pair/v1/") {
        return format!("myc://pair/v1/{}", take_token(rest));
    }
    trimmed.to_string()
}

fn is_active_standing_friend_edge(guard: &SocialState, lrid: &[u8; 32], peer_root: &[u8; 32]) -> bool {
    if peer_root == lrid || is_peer_blocked(&guard.rel, peer_root) {
        return false;
    }
    let edge = get_self_peer_edge(&guard.rel, peer_root);
    is_active_standing_edge(&edge)
}

impl SovereignUiRuntime {
    pub(super) async fn cmd_pair_ticket_mint(&self, _payload: Value) -> Result<Value, UiError> {
        if let Some(lm) = self.backend.live_mesh_opt() {
            lm.ensure_relay_registered_for_pairing().await;
        }
        let (_, uri) = self.backend.mint_pair_ticket().await?;
        let share_url = format_pair_ticket_share_url(uri.as_str());
        Ok(json!({
            "ok": true,
            "uri": uri.as_str(),
            "shareUrl": share_url,
            "qrSvg": render_qr_svg(uri.as_str().as_bytes(), 4)?,
        }))
    }

    pub(super) async fn cmd_pair_ticket_rotate(&self, _payload: Value) -> Result<Value, UiError> {
        let new_psk = random_bytes::<32>()?;
        self.backend
            .rotate_standing_invite_psk(InvitePsk32::from_raw_bytes(new_psk))
            .await?;
        self.put_self_fact(
            derive_self_rotated_psk_record_id(),
            build_self_rotated_psk_fact(&SelfRotatedPskFacet {
                rotated_invite_psk: Some(new_psk),
            })?,
            true,
        )
        .await?;
        self.refresh_sonic_cache().await;
        let (ticket, uri) = self.backend.mint_pair_ticket().await?;
        let share_url = format_pair_ticket_share_url(uri.as_str());
        let qr_svg = render_qr_svg(uri.as_str().as_bytes(), 4)?;
        Ok(json!({
            "ok": true,
            "status": "rotated",
            "uri": uri.as_str(),
            "shareUrl": share_url,
            "peerId": hex::encode(ticket.peer_id_array()),
            "handle": ticket.handle,
            "displayName": ticket.display_name,
            "qrSvg": qr_svg,
        }))
    }

    pub(super) async fn cmd_pair_ticket_connect(&self, payload: Value) -> Result<Value, UiError> {
        let raw_uri = payload
            .get("uri")
            .and_then(Value::as_str)
            .ok_or_else(|| UiError::InvalidIpcRequest("missing `uri`".into()))?;
        let canonical_uri = extract_canonical_pair_ticket_uri(raw_uri);
        let ticket = LivePairTicket::decode_uri(&canonical_uri)?;
        let ticket_pid = ticket.peer_id_array();
        let (already_standing_pre, was_pre_dissolved, pre_dissolved_root_hint): (
            bool,
            bool,
            Option<[u8; 32]>,
        ) = {
            let guard = self.social.lock().await;
            let lrid = guard.identity.local_root_id.into_bytes();
            let pre_root = resolve_id_to_root(&guard, &ticket_pid);
            for cand in [pre_root, ticket_pid] {
                if is_peer_blocked(&guard.rel, &cand)
                    || has_active_inbound_pair_no_contact(&guard.rel, &lrid, &cand)
                {
                    return Err(UiError::InvalidIpcRequest(
                        "This account is blocked. Unblock in Settings first.".into(),
                    ));
                }
            }
            let mut was_dissolved = false;
            let mut dissolved_root_hint = None;
            for cand in [pre_root, ticket_pid] {
                let e = get_self_peer_edge(&guard.rel, &cand);
                if e.is_dissolved() {
                    was_dissolved = true;
                    if cand != ticket_pid && dissolved_root_hint.is_none() {
                        dissolved_root_hint = Some(cand);
                    }
                }
            }
            for (r, e) in all_self_peer_edges(&guard.rel) {
                if e.is_blocked() && e.blocked_devices().contains(&ticket_pid) {
                    return Err(UiError::InvalidIpcRequest(
                        "This account is blocked. Unblock in Settings first.".into(),
                    ));
                }
                if e.dissolved_devices().contains(&ticket_pid) {
                    was_dissolved = true;
                    if r != ticket_pid && dissolved_root_hint.is_none() {
                        dissolved_root_hint = Some(r);
                    }
                }
            }
            let already_standing = pre_root == lrid
                || (!was_dissolved && is_active_standing_friend_edge(&guard, &lrid, &pre_root));
            (already_standing, was_dissolved, dissolved_root_hint)
        };

        let connect_mode = if already_standing_pre {
            PairModeKind::StandingContact
        } else {
            PairModeKind::SoftBridge
        };
        let mut ev_rx = self.backend.subscribe_fabric_events();
        let info = self
            .backend
            .connect_pair_ticket(&ticket, connect_mode)
            .await?;

        let info_did = DeviceId::from_raw_bytes(info.peer_id);
        let mut contact_root_opt = info
            .root_id
            .filter(|r| *r != [0u8; 32] && *r != info.peer_id);
        if contact_root_opt.is_none()
            && info.root_id == Some(info.peer_id)
            && info.peer_id != [0u8; 32]
            && self
                .backend
                .has_known_root_kem_or_manifest(RootId::from_raw_bytes(info.peer_id))
                .await
        {
            contact_root_opt = Some(info.peer_id);
        }
        let mut presence_display_opt: Option<String> = None;
        let wait_deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(8_000);
        let mut wait_iters = 0u32;
        loop {
            let fresh_presence = self.backend.presence_snapshot().await;
            if let Some(found) = fresh_presence
                .values()
                .find(|p| p.primary_device_id == info_did || p.device_ids.contains(&info_did))
            {
                let root_verified = found.root_id.as_bytes() != &info.peer_id
                    || self
                        .backend
                        .has_known_root_kem_or_manifest(found.root_id)
                        .await;
                if root_verified {
                    contact_root_opt = Some(found.root_id.into_bytes());
                    presence_display_opt = found
                        .display_name_hint
                        .as_ref()
                        .map(|d| d.as_str().trim().to_string())
                        .filter(|s| !s.is_empty());
                    break;
                }
            }
            if contact_root_opt.is_some() {
                break;
            }
            let now = tokio::time::Instant::now();
            if now >= wait_deadline {
                break;
            }
            wait_iters = wait_iters.saturating_add(1);
            if wait_iters % 8 == 0 {
                let _ = self.backend.trigger_reconciliation_pulse().await;
            }
            let step = (wait_deadline - now).min(std::time::Duration::from_millis(25));
            let _ = tokio::time::timeout(step, ev_rx.recv()).await;
        }
        self.sync_backend_caches().await;
        let sanitized_ticket_hint = sanitize_standing_ticket_uri(&canonical_uri);
        let partner_display = if !info.display_name.trim().is_empty() {
            Some(info.display_name.trim().to_string())
        } else if presence_display_opt.is_some() {
            presence_display_opt
        } else if !ticket.display_name.trim().is_empty() {
            Some(ticket.display_name.trim().to_string())
        } else {
            None
        };

        let peer_id_is_known_root = info.peer_id != [0u8; 32]
            && self
                .backend
                .has_known_root_kem_or_manifest(RootId::from_raw_bytes(info.peer_id))
                .await;

        let (
            lrid,
            partner_root,
            is_standing_now,
            auto_accepted_mutual_invite,
            edge_to_write,
            stale_dissolved_edges,
            local_handle,
            local_display_name,
            had_local_unblocked_pnc,
            connect_now_ms,
        ) = {
            let guard = self.social.lock().await;
            let lrid = guard.identity.local_root_id.into_bytes();
            let resolved_from_rel = {
                let mapped = resolve_id_to_root(&guard, &info.peer_id);
                (mapped != [0u8; 32] && (mapped != info.peer_id || peer_id_is_known_root))
                    .then_some(mapped)
            };
            let partner_root = contact_root_opt
                .or(pre_dissolved_root_hint)
                .or(resolved_from_rel)
                .ok_or_else(|| {
                    UiError::InvalidIpcRequest(
                        "Still connecting to this contact — keep both apps open and try again."
                            .into(),
                    )
                })?;
            for cand in [partner_root, info.peer_id] {
                if is_peer_blocked(&guard.rel, &cand)
                    || has_active_inbound_pair_no_contact(&guard.rel, &lrid, &cand)
                {
                    return Err(UiError::InvalidIpcRequest(
                        "This account is blocked. Unblock in Settings first.".into(),
                    ));
                }
            }
            let mut stale_edges = Vec::new();
            for (r, mut se) in all_self_peer_edges(&guard.rel) {
                if r != partner_root
                    && (se.dissolved_devices().contains(&ticket_pid)
                        || se.dissolved_devices().contains(&info.peer_id)
                        || se.dissolved_devices().contains(&partner_root)
                        || (r == ticket_pid && se.is_dissolved()))
                {
                    se.clear_dissolved();
                    stale_edges.push((r, se));
                }
            }
            let mut e = get_self_peer_edge(&guard.rel, &partner_root);
            if info.peer_id != [0u8; 32] {
                e.primary_device_hint = Some(info.peer_id);
            }
            let pending_inbound_fs = guard
                .rel
                .attr_facts(ATTR_FRIENDSHIP_DISSOLUTION)
                .into_iter()
                .filter(|f| !f.is_tombstone)
                .filter_map(|f| {
                    let fs = f.decode_value::<FriendshipDissolutionFacet>().ok()?;
                    (fs.request_pending
                        && !fs.dissolved
                        && fs.target_root == lrid
                        && fs.initiator_root == partner_root)
                        .then_some(((f.hlc_ms, f.hlc_logical), fs))
                })
                .max_by_key(|(h, _)| *h)
                .map(|(_, fs)| fs);
            let has_mutual_inbound_invite = partner_root != lrid
                && (e.is_pending_inbound_invite() || pending_inbound_fs.is_some());
            let mut is_standing_now = partner_root == lrid
                || (!was_pre_dissolved
                    && is_active_standing_friend_edge(&guard, &lrid, &partner_root));
            let mut auto_accepted_mutual = false;
            e.clear_dissolved();
            if !is_standing_now && has_mutual_inbound_invite {
                if let Some(fs) = pending_inbound_fs {
                    if e.display_name_hint.is_none()
                        && let Some(dn) = fs.initiator_display_name.filter(|s| !s.trim().is_empty())
                    {
                        e.display_name_hint = Some(dn);
                    }
                    if e.handle_hint.is_none()
                        && let Some(h) = fs.initiator_handle.filter(|s| !s.trim().is_empty())
                    {
                        e.handle_hint = Some(h);
                    }
                }
                let _ = e.transition_to_standing(sanitized_ticket_hint.clone());
                if !info.handle.trim().is_empty() {
                    e.handle_hint = Some(info.handle.clone());
                }
                if partner_display.is_some() {
                    e.display_name_hint = partner_display.clone();
                }
                is_standing_now = true;
                auto_accepted_mutual = true;
            } else if is_standing_now {
                if sanitized_ticket_hint.is_some() {
                    e.set_ticket_hint(sanitized_ticket_hint.clone());
                }
                if e.handle_hint.is_none() && !info.handle.trim().is_empty() {
                    e.handle_hint = Some(info.handle.clone());
                }
                if e.display_name_hint.is_none() && partner_display.is_some() {
                    e.display_name_hint = partner_display.clone();
                }
            } else {
                let _ = e.transition_to_pending_outbound(sanitized_ticket_hint.clone());
                if !info.handle.trim().is_empty() {
                    e.handle_hint = Some(info.handle.clone());
                }
                if partner_display.is_some() {
                    e.display_name_hint = partner_display.clone();
                }
            }
            let local_proj =
                resolve_identity_projection(&guard, self.backend.blob_streamer(), &lrid);
            let had_local_unblocked_pnc = guard
                .rel
                .attr_facts(ATTR_PAIR_NO_CONTACT)
                .into_iter()
                .any(|f| {
                    !f.is_tombstone
                        && f.decode_value::<PairNoContactFacet>().is_ok_and(|p| {
                            p.initiator_root == lrid && p.target_root == partner_root && !p.active
                        })
                });
            let connect_now_ms = spacetime_now_ms(&guard);
            (
                lrid,
                partner_root,
                is_standing_now,
                auto_accepted_mutual,
                (partner_root != lrid).then_some(e),
                stale_edges,
                local_proj.handle,
                local_proj.display_name,
                had_local_unblocked_pnc,
                connect_now_ms,
            )
        };

        for (sr, se) in stale_dissolved_edges {
            if let Ok(swf) = build_self_peer_edge_fact(sr, &se) {
                let _ = self
                    .put_self_fact(derive_self_peer_edge_record_id(&sr), swf, false)
                    .await;
            }
        }
        if let Some(edge) = edge_to_write {
            let wf = build_self_peer_edge_fact(partner_root, &edge)?;
            self.put_self_fact(derive_self_peer_edge_record_id(&partner_root), wf, false)
                .await?;
        }
        self.push_contact_policy(PersistMode::Immediate).await;

        if had_local_unblocked_pnc && partner_root != lrid {
            let typed_lrid = RootId::from_raw_bytes(lrid);
            let typed_partner = RootId::from_raw_bytes(partner_root);
            let pair_scope = ScopeId::pair(typed_lrid, typed_partner);
            self.ensure_det_scope(pair_scope, vec![typed_lrid, typed_partner])
                .await;
            let (min_r, max_r) = sorted_root_pair(lrid, partner_root);
            if let Ok(pnc_wf) = build_pair_no_contact_fact(&PairNoContactFacet {
                initiator_root: lrid,
                target_root: partner_root,
                active: false,
                updated_ms: connect_now_ms,
            }) && let Ok(pnc_enc) = encode_rel_wire_fact(&pnc_wf)
            {
                let _ = self
                    .commit_record(
                        PutRecordRequest {
                            scope_id: pair_scope,
                            entity_id: EntityId::from_raw_bytes(derive_pair_no_contact_record_id(
                                &lrid,
                                &partner_root,
                            )),
                            parent_fold: ParentFold::zero(),
                            edit_kind: RecordEditKind::Edit,
                            policy: ScopePolicy::Pair(min_r, max_r),
                            payload: OpaqueRecordPayload::from_vec(pnc_enc),
                            custody_targets: vec![typed_partner],
                            extra_direct_peers: vec![typed_partner],
                            custody_ack: CustodyAckTracking::Tracked,
                        },
                        PersistMode::Immediate,
                        false,
                    )
                    .await;
            }
        }

        if is_standing_now {
            if partner_root != lrid && (connect_mode.is_soft_bridge() || auto_accepted_mutual_invite)
            {
                self.backend
                    .promote_peer_to_standing(RootId::from_raw_bytes(partner_root))
                    .await;
            }
            if auto_accepted_mutual_invite && partner_root != lrid {
                let our_uri_opt = self
                    .backend
                    .mint_pair_ticket()
                    .await
                    .ok()
                    .map(|(_, u)| u.into_string());
                let typed_lrid = RootId::from_raw_bytes(lrid);
                let typed_partner = RootId::from_raw_bytes(partner_root);
                let pair_scope = ScopeId::pair(typed_lrid, typed_partner);
                self.ensure_det_scope(pair_scope, vec![typed_lrid, typed_partner])
                    .await;
                let (min_r, max_r) = sorted_root_pair(lrid, partner_root);
                let fs = FriendshipDissolutionFacet {
                    initiator_root: lrid,
                    target_root: partner_root,
                    dissolved: false,
                    request_pending: false,
                    initiator_display_name: Some(local_display_name),
                    initiator_handle: Some(local_handle),
                    initiator_ticket_uri: our_uri_opt,
                };
                if let Ok(wf) = build_friendship_dissolution_fact(&fs)
                    && let Ok(payload_bytes) = encode_rel_wire_fact(&wf)
                {
                    let eid = EntityId::from_raw_bytes(derive_friendship_state_record_id(
                        &lrid,
                        &partner_root,
                    ));
                    let _ = self
                        .commit_record(
                            PutRecordRequest {
                                scope_id: pair_scope,
                                entity_id: eid,
                                parent_fold: ParentFold::zero(),
                                edit_kind: RecordEditKind::Edit,
                                policy: ScopePolicy::Pair(min_r, max_r),
                                payload: OpaqueRecordPayload::from_vec(payload_bytes),
                                custody_targets: vec![typed_partner],
                                extra_direct_peers: vec![typed_partner],
                                custody_ack: CustodyAckTracking::Tracked,
                            },
                            PersistMode::Immediate,
                            false,
                        )
                        .await;
                }
                emit_wrapped(
                    &self.events_tx,
                    "contacts_changed",
                    json!({ "acceptedRootId": hex::encode(partner_root) }),
                );
            }
            self.sync_backend_caches().await;
            self.backend.flush_pending_persistence().await;
            return Ok(json!({
                "ok": true,
                "status": "connected",
                "pendingAcceptance": false,
                "peerId": hex::encode(info.peer_id),
                "rootId": hex::encode(partner_root),
                "handle": info.handle,
                "displayName": partner_display.unwrap_or_else(|| info.handle.clone()),
                "udpAddr": info.udp_addr,
            }));
        }

        // Bilateral Friend Invite Request: keep partner in `soft_bridge_roots` until accepted.
        let our_uri_opt = self
            .backend
            .mint_pair_ticket()
            .await
            .ok()
            .map(|(_, u)| u.into_string());
        let typed_lrid = RootId::from_raw_bytes(lrid);
        let typed_partner = RootId::from_raw_bytes(partner_root);
        let pair_scope = ScopeId::pair(typed_lrid, typed_partner);
        self.ensure_det_scope(pair_scope, vec![typed_lrid, typed_partner])
            .await;
        let (min_r, max_r) = sorted_root_pair(lrid, partner_root);
        let fs = FriendshipDissolutionFacet {
            initiator_root: lrid,
            target_root: partner_root,
            dissolved: false,
            request_pending: true,
            initiator_display_name: Some(local_display_name),
            initiator_handle: Some(local_handle),
            initiator_ticket_uri: our_uri_opt,
        };
        let wf = build_friendship_dissolution_fact(&fs)?;
        let payload_bytes = encode_rel_wire_fact(&wf)?;
        let eid = EntityId::from_raw_bytes(derive_friendship_state_record_id(&lrid, &partner_root));
        let _ = self
            .commit_record(
                PutRecordRequest {
                    scope_id: pair_scope,
                    entity_id: eid,
                    parent_fold: ParentFold::zero(),
                    edit_kind: RecordEditKind::Edit,
                    policy: ScopePolicy::Pair(min_r, max_r),
                    payload: OpaqueRecordPayload::from_vec(payload_bytes),
                    custody_targets: vec![typed_partner],
                    extra_direct_peers: vec![typed_partner],
                    custody_ack: CustodyAckTracking::Tracked,
                },
                PersistMode::Immediate,
                false,
            )
            .await?;

        self.sync_backend_caches().await;
        self.backend.flush_pending_persistence().await;
        emit_wrapped(
            &self.events_tx,
            "contacts_changed",
            json!({ "pendingOutboundRootId": hex::encode(partner_root) }),
        );
        Ok(json!({
            "ok": true,
            "status": "invite_sent",
            "pendingAcceptance": true,
            "peerId": hex::encode(info.peer_id),
            "rootId": hex::encode(partner_root),
            "handle": info.handle,
            "displayName": partner_display.unwrap_or_else(|| info.handle.clone()),
            "udpAddr": info.udp_addr,
        }))
    }

    pub(super) async fn cmd_friend_invite_accept(&self, payload: Value) -> Result<Value, UiError> {
        self.sync_backend_caches().await;
        let raw_id = req_hex32(&payload, &["rootId", "peerId"], "missing `rootId`")?;
        let (
            lrid,
            peer_root,
            edge,
            stale_edges,
            ticket_hint,
            already_online_standing,
            local_handle,
            local_display_name,
            partner_display_name,
        ) = {
            let guard = self.social.lock().await;
            let lrid = guard.identity.local_root_id.into_bytes();
            let peer_root = resolve_id_to_root(&guard, &raw_id);
            if peer_root == lrid {
                return Err(UiError::InvalidIpcRequest(
                    "cannot accept friend invite from local root".into(),
                ));
            }
            let typed_root = RootId::from_raw_bytes(peer_root);
            if is_peer_blocked(&guard.rel, &peer_root)
                || has_active_inbound_pair_no_contact(&guard.rel, &lrid, &peer_root)
                || guard
                    .presence
                    .get(&typed_root)
                    .is_some_and(|p| p.revocation.is_revoked())
            {
                return Err(UiError::InvalidIpcRequest(
                    "This account is blocked. Unblock in Settings first.".into(),
                ));
            }
            let mut edge = get_self_peer_edge(&guard.rel, &peer_root);
            let pending_fs = guard
                .rel
                .attr_facts(ATTR_FRIENDSHIP_DISSOLUTION)
                .into_iter()
                .filter(|f| !f.is_tombstone)
                .filter_map(|f| {
                    let fs = f.decode_value::<FriendshipDissolutionFacet>().ok()?;
                    (fs.request_pending
                        && !fs.dissolved
                        && fs.target_root == lrid
                        && fs.initiator_root == peer_root)
                        .then_some(((f.hlc_ms, f.hlc_logical), fs))
                })
                .max_by_key(|(h, _)| *h);
            if !edge.is_pending_inbound_invite() && pending_fs.is_none() {
                return Err(UiError::InvalidIpcRequest(
                    "No pending friend invite from this account".into(),
                ));
            }
            let mut fs_ticket_hint = None;
            if let Some((pending_hlc, fs)) = pending_fs {
                if edge.friendship_watermark.is_none_or(|cur| cur < pending_hlc) {
                    edge.friendship_watermark = Some(pending_hlc);
                }
                if edge.display_name_hint.is_none()
                    && let Some(dn) = fs.initiator_display_name.filter(|s| !s.trim().is_empty())
                {
                    edge.display_name_hint = Some(dn);
                }
                if edge.handle_hint.is_none()
                    && let Some(h) = fs.initiator_handle.filter(|s| !s.trim().is_empty())
                {
                    edge.handle_hint = Some(h);
                }
                if edge.standing_ticket_hint().is_none()
                    && let Some(u) = fs.initiator_ticket_uri
                {
                    fs_ticket_hint = sanitize_standing_ticket_uri(&u);
                }
            }
            let _ = edge.transition_to_standing(fs_ticket_hint);

            let mut stale_edges = Vec::new();
            for (r, mut se) in all_self_peer_edges(&guard.rel) {
                if r != peer_root
                    && (se.dissolved_devices().contains(&peer_root)
                        || guard.presence.get(&typed_root).is_some_and(|p| {
                            p.device_ids
                                .iter()
                                .any(|d| se.dissolved_devices().contains(d.as_bytes()))
                                || se
                                    .dissolved_devices()
                                    .contains(p.primary_device_id.as_bytes())
                        }))
                {
                    se.clear_dissolved();
                    stale_edges.push((r, se));
                }
            }

            let already_online_standing = guard.presence.get(&typed_root).is_some_and(|p| {
                p.online.is_online() && !p.revocation.is_revoked()
            });
            let local_proj =
                resolve_identity_projection(&guard, self.backend.blob_streamer(), &lrid);
            let partner_proj =
                resolve_identity_projection(&guard, self.backend.blob_streamer(), &peer_root);
            let partner_display = edge
                .display_name_hint
                .clone()
                .filter(|s| !s.trim().is_empty() && partner_proj.display_name == partner_proj.handle)
                .unwrap_or(partner_proj.display_name);
            let ticket_hint = edge.standing_ticket_hint().map(ToString::to_string);
            (
                lrid,
                peer_root,
                edge,
                stale_edges,
                ticket_hint,
                already_online_standing,
                local_proj.handle,
                local_proj.display_name,
                partner_display,
            )
        };

        for (sr, se) in stale_edges {
            if let Ok(swf) = build_self_peer_edge_fact(sr, &se) {
                let _ = self
                    .put_self_fact(derive_self_peer_edge_record_id(&sr), swf, false)
                    .await;
            }
        }
        let wf = build_self_peer_edge_fact(peer_root, &edge)?;
        self.put_self_fact(derive_self_peer_edge_record_id(&peer_root), wf, false)
            .await?;
        self.push_contact_policy(PersistMode::Immediate).await;
        let typed_lrid = RootId::from_raw_bytes(lrid);
        let typed_root = RootId::from_raw_bytes(peer_root);
        self.backend.promote_peer_to_standing(typed_root).await;
        if let Some(ref uri_str) = ticket_hint
            && !already_online_standing
            && let Ok(ticket) = LivePairTicket::decode_uri(uri_str)
        {
            self.backend
                .spawn_dial_ticket(ticket, PairModeKind::StandingContact);
        }

        let pair_scope = ScopeId::pair(typed_lrid, typed_root);
        self.ensure_det_scope(pair_scope, vec![typed_lrid, typed_root])
            .await;
        let (min_r, max_r) = sorted_root_pair(lrid, peer_root);
        let fs = FriendshipDissolutionFacet {
            initiator_root: lrid,
            target_root: peer_root,
            dissolved: false,
            request_pending: false,
            initiator_display_name: Some(local_display_name),
            initiator_handle: Some(local_handle),
            initiator_ticket_uri: None,
        };
        let fs_wf = build_friendship_dissolution_fact(&fs)?;
        let fs_enc = encode_rel_wire_fact(&fs_wf)?;
        let eid = EntityId::from_raw_bytes(derive_friendship_state_record_id(&lrid, &peer_root));
        let _ = self
            .commit_record(
                PutRecordRequest {
                    scope_id: pair_scope,
                    entity_id: eid,
                    parent_fold: ParentFold::zero(),
                    edit_kind: RecordEditKind::Edit,
                    policy: ScopePolicy::Pair(min_r, max_r),
                    payload: OpaqueRecordPayload::from_vec(fs_enc),
                    custody_targets: vec![typed_root],
                    extra_direct_peers: vec![typed_root],
                    custody_ack: CustodyAckTracking::Tracked,
                },
                PersistMode::Immediate,
                false,
            )
            .await?;

        self.sync_backend_caches().await;
        self.backend.flush_pending_persistence().await;
        let root_hex = hex::encode(peer_root);
        emit_wrapped(
            &self.events_tx,
            "contacts_changed",
            json!({ "acceptedRootId": root_hex }),
        );
        Ok(json!({
            "ok": true,
            "status": "accepted",
            "rootId": root_hex,
            "displayName": partner_display_name,
        }))
    }

    pub(super) async fn cmd_friend_invite_decline(&self, payload: Value) -> Result<Value, UiError> {
        self.sync_backend_caches().await;
        let raw_id = req_hex32(&payload, &["rootId", "peerId"], "missing `rootId`")?;
        let (lrid, peer_root, pids, new_edge) = {
            let guard = self.social.lock().await;
            let lrid = guard.identity.local_root_id.into_bytes();
            let peer_root = resolve_id_to_root(&guard, &raw_id);
            if peer_root == lrid {
                return Err(UiError::InvalidIpcRequest(
                    "cannot decline friend invite from local root".into(),
                ));
            }
            let typed_root = RootId::from_raw_bytes(peer_root);
            let mut pid_set: BTreeSet<[u8; 32]> = BTreeSet::from([raw_id, peer_root]);
            if let Some(p) = guard.presence.get(&typed_root) {
                pid_set.insert(p.primary_device_id.into_bytes());
                pid_set.extend(p.device_ids.iter().map(|d| d.into_bytes()));
            }
            let pids: Vec<[u8; 32]> = pid_set.into_iter().collect();
            let mut edge = get_self_peer_edge(&guard.rel, &peer_root);
            edge.transition_to_dissolved(pids.iter().copied());
            (lrid, peer_root, pids, edge)
        };

        let typed_lrid = RootId::from_raw_bytes(lrid);
        let typed_root = RootId::from_raw_bytes(peer_root);
        let pair_scope = ScopeId::pair(typed_lrid, typed_root);
        self.ensure_det_scope(pair_scope, vec![typed_lrid, typed_root])
            .await;
        let (min_r, max_r) = sorted_root_pair(lrid, peer_root);
        let fs = FriendshipDissolutionFacet {
            initiator_root: lrid,
            target_root: peer_root,
            dissolved: true,
            request_pending: false,
            initiator_display_name: None,
            initiator_handle: None,
            initiator_ticket_uri: None,
        };
        let fs_wf = build_friendship_dissolution_fact(&fs)?;
        let fs_enc = encode_rel_wire_fact(&fs_wf)?;
        let mut new_edge = new_edge;
        let eid = EntityId::from_raw_bytes(derive_friendship_state_record_id(&lrid, &peer_root));
        let rec = self
            .commit_record(
                PutRecordRequest {
                    scope_id: pair_scope,
                    entity_id: eid,
                    parent_fold: ParentFold::zero(),
                    edit_kind: RecordEditKind::Edit,
                    policy: ScopePolicy::Pair(min_r, max_r),
                    payload: OpaqueRecordPayload::from_vec(fs_enc),
                    custody_targets: vec![typed_root],
                    extra_direct_peers: vec![typed_root],
                    custody_ack: CustodyAckTracking::Tracked,
                },
                PersistMode::Batched,
                false,
            )
            .await?;

        new_edge.friendship_watermark = Some((rec.hlc.physical.get(), rec.hlc.logical.get()));
        let wf = build_self_peer_edge_fact(peer_root, &new_edge)?;
        self.put_self_fact(derive_self_peer_edge_record_id(&peer_root), wf, false)
            .await?;
        {
            let mut guard = self.social.lock().await;
            guard.presence.remove(&typed_root);
        }
        self.push_contact_policy(PersistMode::Batched).await;
        let device_ids: Vec<DeviceId> = pids.into_iter().map(DeviceId::from_raw_bytes).collect();
        self.backend
            .disconnect_or_purge_peers_with_persist(
                &device_ids,
                PurgeDisposition::DissolveFriendship,
                PersistMode::Batched,
            )
            .await;
        self.backend.flush_pending_persistence().await;
        let root_hex = hex::encode(peer_root);
        emit_wrapped(
            &self.events_tx,
            "contacts_changed",
            json!({ "declinedRootId": root_hex }),
        );
        Ok(json!({
            "ok": true,
            "status": "declined",
            "rootId": root_hex,
        }))
    }

    pub(super) async fn cmd_qr_decode_gray(&self, payload: Value) -> Result<Value, UiError> {
        let width = payload
            .get("width")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .filter(|&v| (21..=4096).contains(&v))
            .ok_or_else(|| UiError::InvalidIpcRequest("missing or invalid `width`".into()))?;
        let height = payload
            .get("height")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .filter(|&v| (21..=4096).contains(&v))
            .ok_or_else(|| UiError::InvalidIpcRequest("missing or invalid `height`".into()))?;
        let b64 = req_str(&payload, &["grayBase64"], "missing `grayBase64`")?;
        let gray = BASE64_STANDARD
            .decode(b64)
            .map_err(|e| UiError::InvalidIpcRequest(format!("invalid `grayBase64`: {e}")))?;
        let w = width as usize;
        let h = height as usize;
        if gray.len() < w.saturating_mul(h) {
            return Err(UiError::InvalidIpcRequest(
                "grayscale luminance buffer shorter than width * height".into(),
            ));
        }
        let decoded = crate::qr_decode::decode_qr_luminance(&gray, w, h, w);
        Ok(json!({
            "ok": true,
            "decoded": decoded,
        }))
    }

    pub(super) async fn cmd_mesh_update_endpoints(&self, payload: Value) -> Result<Value, UiError> {
        let ips: Option<Vec<std::net::IpAddr>> = payload
            .get("ips")
            .or_else(|| payload.get("localIps"))
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .filter_map(|s| s.trim().parse::<std::net::IpAddr>().ok())
                    .collect()
            });
        let force_handover = payload
            .get("forceHandover")
            .or_else(|| payload.get("rebind"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let wake_only = payload
            .get("wakeOnly")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if force_handover {
            let typed_ips = LocalIpList::from_vec(ips.unwrap_or_default());
            self.backend
                .notify_network_handover(typed_ips, NetworkHandoverMode::ForceHandoverRebind)
                .await;
            if let Some(lm) = self.backend.live_mesh_opt() {
                lm.wake_known_friends_once().await;
            }
        } else if let Some(ip_vec) = ips {
            if let Some(lm) = self.backend.live_mesh_opt() {
                lm.set_external_local_ips(ip_vec).await;
                if lm.connected_peers().await.is_empty() {
                    lm.wake_known_friends_once().await;
                }
            }
        } else if wake_only
            && let Some(lm) = self.backend.live_mesh_opt()
        {
            lm.register_with_bridges_and_friends().await;
            lm.wake_known_friends_once().await;
        }
        let relays = payload
            .get("relayAddrs")
            .or_else(|| payload.get("relays"))
            .or_else(|| payload.get("bridges"))
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(EndpointSpec::try_from_str)
                    .collect::<Result<Vec<_>, _>>()
            })
            .transpose()?;
        let clear_relays = if relays.as_ref().is_some_and(Vec::is_empty) {
            RelayClearPolicy::ClearAll
        } else {
            RelayClearPolicy::PreserveOrReplace
        };
        let listen = payload
            .get("udpListenAddr")
            .or_else(|| payload.get("listenAddr"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(EndpointSpec::try_from_str)
            .transpose()?;
        let (addr, saved) = self
            .backend
            .update_endpoints(listen, relays, clear_relays)
            .await?;
        let minted_uri = self
            .backend
            .mint_pair_ticket()
            .await
            .map(|(_, u)| u.into_string())
            .unwrap_or_default();
        Ok(json!({
            "ok": true,
            "status": "ok",
            "udpListenAddr": addr.to_string(),
            "uri": minted_uri,
            "ticketUri": minted_uri,
            "relays": saved,
            "relayAddrs": saved,
            "bridges": saved
        }))
    }


    pub(super) async fn cmd_apk_update_status(&self) -> Result<Value, UiError> {
        Ok(self.backend.apk_update_status_json().await)
    }

    pub(super) async fn cmd_apk_register_installed(&self, payload: Value) -> Result<Value, UiError> {
        let ver = payload
            .get("versionCode")
            .and_then(Value::as_u64)
            .ok_or_else(|| UiError::InvalidIpcRequest("missing `versionCode`".into()))?;
        let cert = req_hex32(
            &payload,
            &["signingCertSha256Hex"],
            "missing or invalid `signingCertSha256Hex`",
        )?;
        self.backend
            .apk_register_installed(
                ApkVersionCode::new(ver),
                CertSha256::from_raw_bytes(cert),
            )
            .await
    }

    pub(super) async fn cmd_apk_seed_release_manifest(&self, payload: Value) -> Result<Value, UiError> {
        let m: ApkReleaseManifest = serde_json::from_value(
            payload
                .get("manifest")
                .cloned()
                .ok_or_else(|| UiError::InvalidIpcRequest("missing `manifest`".into()))?,
        )
        .map_err(|e| UiError::InvalidIpcRequest(format!("invalid APK manifest: {e}")))?;
        self.backend.apk_seed_release_manifest(m).await
    }

    pub(super) async fn cmd_apk_update_prepare_install(&self, payload: Value) -> Result<Value, UiError> {
        let exp = payload
            .get("versionCode")
            .and_then(Value::as_u64)
            .map(ApkVersionCode::new);
        let user_consented = payload
            .get("userConsented")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let consent = if user_consented {
            InstallConsent::Consented
        } else {
            InstallConsent::NotConsented
        };
        self.backend.apk_prepare_install(exp, consent).await
    }

    pub async fn new_in_dir(vault_dir: impl AsRef<Path>) -> Result<Self, UiError> {
        Self::new_in_dir_with_options(vault_dir, "127.0.0.1:0", "mycelium").await
    }

    pub async fn new_in_dir_with_options(
        vault_dir: impl AsRef<Path>, udp_bind_addr: &str, handle_name: &str,
    ) -> Result<Self, UiError> {
        let (vault, bind, handle) = (
            VaultDirPath::from_path(vault_dir.as_ref()),
            EndpointSpec::try_from_str(udp_bind_addr)?,
            FabricHandle::try_from_social_str(handle_name)?,
        );
        Self::with_backend(MeshSpacetimeBackend::new_in_dir_with_options(&vault, &bind, &handle).await?).await
    }

    pub async fn new_in_dir_with_posture(
        vault_dir: impl AsRef<Path>, udp_bind_addr: &str, handle_name: &str, posture: HardwarePostureTier,
    ) -> Result<Self, UiError> {
        let (vault, bind, handle) = (
            VaultDirPath::from_path(vault_dir.as_ref()),
            EndpointSpec::try_from_str(udp_bind_addr)?,
            FabricHandle::try_from_social_str(handle_name)?,
        );
        let backend = MeshSpacetimeBackend::new_in_dir_with_posture(
            &vault, &bind, &handle, crate::fabric::AttestationPosture::from_tier(posture),
        ).await?;
        Self::with_backend(backend).await
    }

    pub async fn new_relay_in_dir(
        vault_dir: PathBuf, udp_bind_addr: &str, requested_handle: &str,
    ) -> Result<Self, UiError> {
        let (vault, bind, handle) = (
            VaultDirPath::new(vault_dir),
            EndpointSpec::try_from_str(udp_bind_addr)?,
            FabricHandle::try_from_social_str(requested_handle)?,
        );
        Self::with_backend(MeshSpacetimeBackend::new_relay_in_dir(&vault, &bind, &handle).await?).await
    }

    pub async fn new_temp(label: &str) -> Result<Self, UiError> {
        let n = TEMP_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("mycelium-runtime-{label}-{}-{n}", std::process::id()));
        Self::new_in_dir_with_options(dir, "127.0.0.1:0", label).await
    }

    pub async fn new_with_udp(bind_addr: &str, handle_name: &str) -> Result<Self, UiError> {
        let n = TEMP_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("mycelium-udp-{handle_name}-{}-{n}", std::process::id()));
        Self::new_in_dir_with_options(dir, bind_addr, handle_name).await
    }

    pub async fn new_with_transport(
        vault_dir: impl AsRef<Path>, handle_name: &str, transport: Arc<dyn CapsuleTransport>,
        inbound_rx: mpsc::Receiver<FabricInboundEvent>, local_kem_pair_opt: Option<(Vec<u8>, Vec<u8>)>,
    ) -> Result<Self, UiError> {
        let vault = VaultDirPath::from_path(vault_dir.as_ref());
        let handle = FabricHandle::try_from_social_str(handle_name)?;
        let kem_pair = match local_kem_pair_opt {
            Some((ek, dk)) => Some((MlKemEncapsKey::try_from_vec(ek)?, MlKemDecapsKey::try_from_vec(dk)?)),
            None => None,
        };
        let backend = MeshSpacetimeBackend::new_with_transport(&vault, &handle, transport, inbound_rx, kem_pair).await?;
        Self::with_backend(backend).await
    }

    #[must_use] pub fn backend(&self) -> &Arc<dyn SpacetimeBackend> { &self.backend }
    #[must_use] pub fn transport(&self) -> &Arc<dyn CapsuleTransport> {
        self.backend.transport_opt().expect("SovereignUiRuntime::transport requires a transport-backed SpacetimeBackend")
    }
    #[must_use] pub fn live_mesh(&self) -> &Arc<LiveMeshEngine> {
        self.backend.live_mesh_opt().expect("SovereignUiRuntime::live_mesh requires a MeshSpacetimeBackend")
    }
    #[must_use] pub fn subscribe_events(&self) -> broadcast::Receiver<String> { self.notif_outbox.subscribe(&self.events_tx) }
    #[must_use] pub fn udp_listen_addr(&self) -> SocketAddr { self.transport().local_addr() }
    #[must_use] pub fn udp_advertised_addr(&self) -> SocketAddr { self.transport().advertised_addr() }
    #[must_use] pub fn manifests(&self) -> &VerifiedTauriManifests { &self.manifests }
    #[must_use] pub fn mycblob(&self) -> &MycblobStreamer { self.backend.blob_streamer() }

    pub fn set_statutory_esp_kem_ek_override(&self, ek: [u8; SUITE03_KEM_WIRE_LEN]) {
        if let Ok(mut slot) = self.statutory_esp_kem_ek.write() { *slot = ek; }
    }
    #[must_use] pub(crate) fn statutory_esp_kem_ek(&self) -> [u8; SUITE03_KEM_WIRE_LEN] {
        self.statutory_esp_kem_ek.read().map_or(PINNED_STATUTORY_ESP_KEM_EK, |g| *g)
    }

    pub(crate) async fn refresh_sonic_cache(&self) {
        if let Ok((_, uri)) = self.backend.mint_pair_ticket().await
            && let Ok(mut cache) = self.sonic_cache.write()
        {
            cache.uri = uri.into_string();
            cache.pcm_le_bytes = None;
        }
    }

    pub(crate) async fn sync_local_display_name_to_backend(&self) {
        let dn = {
            let guard = self.social.lock().await;
            let lrid = guard.identity.local_root_id.into_bytes();
            guard.rel.first_entity_attr_fact(&lrid, ATTR_PROFILE_META)
                .and_then(|f| f.decode_value::<ProfileMetaFacet>().ok())
                .map(|m| m.display_name)
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| guard.identity.display_name.as_str().to_string())
        };
        if let Some(hint) = DisplayNameHint::from_untrusted_opt(&dn) {
            self.backend.set_local_display_name(hint).await;
            self.refresh_sonic_cache().await;
        }
    }

    pub fn get_sonic_pair_pcm_bytes(&self, override_text: &str) -> Result<Vec<u8>, UiError> {
        let trimmed = override_text.trim();
        let standing_uri = self.sonic_cache.read().ok().and_then(|cache| {
            (!cache.uri.is_empty() && (trimmed.is_empty() || trimmed == cache.uri))
                .then(|| (cache.uri.clone(), cache.pcm_le_bytes.clone()))
        });
        if let Some((uri, cached_pcm)) = standing_uri {
            if let Some(bytes) = cached_pcm { return Ok(bytes); }
            let pcm = crate::sonic_pair::encode_sonic_pcm_le_bytes(&uri)?;
            if let Ok(mut cache) = self.sonic_cache.write() && cache.uri == uri {
                cache.pcm_le_bytes = Some(pcm.clone());
            }
            return Ok(pcm);
        }
        crate::sonic_pair::encode_sonic_pcm_le_bytes(trimmed)
    }

    pub async fn local_root_id(&self) -> [u8; 32] { self.backend.local_root_id().await.into_bytes() }
    pub async fn local_handle(&self) -> String { self.backend.local_handle().await.into_string() }
    pub async fn has_peer_root_in_live_peers(&self, peer_id: &[u8; 32], root_id: &[u8; 32]) -> bool {
        let (pid, rid) = (DeviceId::from_raw_bytes(*peer_id), RootId::from_raw_bytes(*root_id));
        self.backend.presence_snapshot().await.get(&rid)
            .is_some_and(|p| p.primary_device_id == pid || p.device_ids.contains(&pid))
    }
    pub async fn has_known_root_kem_or_manifest(&self, root_id: &[u8; 32]) -> bool {
        self.backend.has_known_root_kem_or_manifest(RootId::from_raw_bytes(*root_id)).await
    }
    pub async fn custodian_capsules_snapshot(&self) -> Vec<SpacetimeCapsule> { self.backend.custodian_capsules_snapshot().await }
    pub async fn custody_srtt_deliv_s(&self) -> u64 { self.backend.custody_srtt_deliv_s().await.get() }
    pub async fn is_device_revoked(&self, device_id: &[u8; 32]) -> bool {
        self.backend.is_device_revoked(DeviceId::from_raw_bytes(*device_id)).await.is_revoked()
    }
    pub async fn peer_rateless_prefix_cells(&self, peer_id: &[u8; 32]) -> Vec<SketchCell> {
        self.backend.peer_rateless_prefix_cells(DeviceId::from_raw_bytes(*peer_id)).await
    }

    pub async fn set_release_council_vks(&self, vks: [Vec<u8>; 3]) -> Result<(), UiError> {
        if let Ok(mut pf) = self.social.lock().await.purged_filter.write()
            && pf.statutory_council_vks.iter().all(Vec::is_empty)
        {
            pf.statutory_council_vks = vks.clone();
        }
        let [k0, k1, k2] = vks;
        let council = CouncilVerifyingKeys::new([
            MlDsaVerifyingKey::try_from_vec(k0)?,
            MlDsaVerifyingKey::try_from_vec(k1)?,
            MlDsaVerifyingKey::try_from_vec(k2)?,
        ]);
        self.backend.set_release_council_vks(council).await;
        Ok(())
    }

    /// Configures the 2-of-3 `Suite 0x01` Statutory Council public keys used at wire admission
    /// to authorize Track-A (`1..=2`) contraband purge certificates.
    pub async fn set_statutory_council_vks(&self, vks: [Vec<u8>; 3]) {
        if let Ok(mut pf) = self.social.lock().await.purged_filter.write() {
            pf.statutory_council_vks = vks;
        }
    }

    /// Publishes a 2-of-3 `Suite 0x01` Council-attested Track-A (`1..=2`) statutory contraband
    /// indictment certificate onto `Contacts2HopFoaf` without opening any civilian tribunal.
    pub async fn publish_statutory_council_indictment(
        &self,
        attestation: crate::domain::tribunal_schema::StatutoryCouncilAttestation,
    ) -> Result<Value, UiError> {
        self.sync_backend_caches().await;
        let cf = crate::domain::tribunal_schema::IndictmentCertFacet::from_statutory_council_attestation(
            attestation,
        )?;
        let (cert_eid, cert_enc, foaf_scope, targets) = {
            let guard = self.social.lock().await;
            let lrid = guard.identity.local_root_id.into_bytes();
            let pf_guard = guard.purged_filter.read().ok();
            if !crate::domain::admission::validate_indictment_cert_facet_with_context(
                lrid,
                cf.cert.verdict_hlc_ms,
                &cf,
                pf_guard.as_deref(),
            ) {
                return Err(UiError::InvalidIpcRequest(
                    "Statutory Council Track-A attestation failed 2-of-3 Suite 0x01 threshold verification"
                        .into(),
                ));
            }
            let cert_eid =
                crate::domain::tribunal_schema::derive_indictment_cert_record_id(&cf.cert.case_id);
            let cwf = crate::domain::tribunal_schema::build_indictment_cert_fact(lrid, &cf)?;
            (
                cert_eid,
                encode_rel_wire_fact(&cwf)?,
                ScopeId::from_raw_bytes(SpacetimeScope::feed(&lrid, SCOPE_RING_FOAF)),
                all_connected_non_self_peer_roots(&guard),
            )
        };
        let _ = self
            .commit_record(
                PutRecordRequest {
                    scope_id: foaf_scope,
                    entity_id: EntityId::from_raw_bytes(cert_eid),
                    parent_fold: ParentFold::zero(),
                    edit_kind: RecordEditKind::Edit,
                    policy: ScopePolicy::Contacts2HopFoaf,
                    payload: OpaqueRecordPayload::from_vec(cert_enc),
                    custody_targets: Vec::new(),
                    extra_direct_peers: targets,
                    custody_ack: CustodyAckTracking::Untracked,
                },
                PersistMode::Immediate,
                false,
            )
            .await?;
        Ok(json!({
            "ok": true,
            "caseId": hex::encode(cf.cert.case_id),
            "accusedRootId": hex::encode(cf.cert.accused_peer_id.0),
            "reachTier": cf.cert.reach_tier.code(),
            "isPermanent": cf.is_permanent,
        }))
    }
    pub async fn set_simulated_clock_skew_ms(&self, skew_ms: i64) {
        self.backend.set_simulated_clock_skew_ms(ClockSkewMs::new(skew_ms)).await;
        let now_ms = self.backend.spacetime_now_ms().await.get();
        self.social.lock().await.now_ms = now_ms;
    }
    pub async fn set_peer_trust_lineage(&self, root_id: [u8; 32], lineage: PeerTrustLineage) {
        self.backend.set_peer_trust_lineage(RootId::from_raw_bytes(root_id), lineage).await;
    }
    pub async fn broadcast_apk_gossip(
        &self, manifest: Option<ApkReleaseManifest>, witness: ApkWitnessAttestation,
    ) -> Result<usize, UiError> {
        self.backend.broadcast_apk_gossip(manifest, witness).await.map(PeerCount::get)
    }
    pub async fn attest_and_broadcast_apk_witness(
        &self, manifest: &ApkReleaseManifest, is_seeder: bool,
    ) -> Result<ApkWitnessAttestation, UiError> {
        let apk_bytes = if is_seeder { Some(ApkBinaryBytes::try_from_vec(b"APK-TEST-BLOB".to_vec())?) } else { None };
        let role = if is_seeder { ApkSeederRole::ApexSeeder } else { ApkSeederRole::ChecksumWitness };
        self.backend.seed_verified_apk(manifest.clone(), apk_bytes, role).await
    }
    pub async fn flush_pending_persistence(&self) { self.persist_notif_dedupe_and_flush().await; }
    pub async fn evaluate_algebraic_diff_for_peer(
        &self, peer_id: &[u8; 32],
    ) -> Option<(bool, usize, Vec<[u8; 32]>, Vec<[u8; 32]>)> {
        self.backend.evaluate_algebraic_diff_for_peer(DeviceId::from_raw_bytes(*peer_id)).await
            .map(|(clean, count, lo, ro)| (
                clean, count.get(),
                lo.into_iter().map(CapsuleDigest::into_bytes).collect(),
                ro.into_iter().map(CapsuleDigest::into_bytes).collect(),
            ))
    }

    pub async fn upsert_scoped_capsule(
        &self,
        scope_id: [u8; 32],
        entity_id: [u8; 32],
        parent_fold: [u8; 16],
        plaintext: &[u8],
        is_edit: bool,
    ) -> Result<SpacetimeCapsule, UiError> {
        let sid = ScopeId::from_raw_bytes(scope_id);
        let eid = EntityId::from_raw_bytes(entity_id);
        let rec = self
            .backend
            .put_record(PutRecordRequest {
                scope_id: sid,
                entity_id: eid,
                parent_fold: ParentFold::from_raw_bytes(parent_fold),
                edit_kind: if is_edit {
                    RecordEditKind::Edit
                } else {
                    RecordEditKind::Genesis
                },
                policy: ScopePolicy::AuthorContacts1Hop,
                payload: OpaqueRecordPayload::from_slice(plaintext),
                custody_targets: Vec::new(),
                extra_direct_peers: Vec::new(),
                custody_ack: CustodyAckTracking::Untracked,
            })
            .await?;
        let _ = apply_fabric_record_locked(
            &mut *self.social.lock().await,
            rec,
            self.backend.blob_streamer(),
            true,
        );
        self.backend
            .get_capsule(sid, eid)
            .await
            .ok_or_else(|| UiError::InvalidIpcRequest("stored record missing".into()))
    }

    pub async fn tombstone_scoped_capsule(
        &self,
        scope_id: [u8; 32],
        entity_id: [u8; 32],
    ) -> Result<SpacetimeCapsule, UiError> {
        let sid = ScopeId::from_raw_bytes(scope_id);
        let eid = EntityId::from_raw_bytes(entity_id);
        let rec = self
            .backend
            .delete_record(
                sid,
                eid,
                ParentFold::zero(),
                ScopePolicy::AuthorContacts1Hop,
                Vec::new(),
            )
            .await?;
        let _ = apply_fabric_record_locked(
            &mut *self.social.lock().await,
            rec,
            self.backend.blob_streamer(),
            true,
        );
        self.backend
            .get_capsule(sid, eid)
            .await
            .ok_or_else(|| UiError::InvalidIpcRequest("deleted record missing".into()))
    }

    pub async fn decrypted_capsule_payload(
        &self,
        scope_id: &[u8; 32],
        entity_id: &[u8; 32],
    ) -> Option<Vec<u8>> {
        self.backend
            .get_record(
                ScopeId::from_raw_bytes(*scope_id),
                EntityId::from_raw_bytes(*entity_id),
            )
            .await
            .filter(|r| !r.is_tombstone)
            .map(|r| r.payload.into_vec())
    }

    pub async fn stored_capsule(
        &self,
        scope_id: &[u8; 32],
        entity_id: &[u8; 32],
    ) -> Option<SpacetimeCapsule> {
        self.backend
            .get_capsule(
                ScopeId::from_raw_bytes(*scope_id),
                EntityId::from_raw_bytes(*entity_id),
            )
            .await
    }

    pub async fn trigger_consensus_pulse(&self) -> Result<usize, UiError> {
        let count = self
            .backend
            .trigger_reconciliation_pulse()
            .await
            .map(PeerCount::get)?;
        let target_rev = self.backend.records_revision();
        let (needs_record_catchup, has_open_dossier, has_pending_induction) = {
            let guard = self.social.lock().await;
            let lrid = guard.identity.local_root_id.into_bytes();
            let stale_rev = target_rev != 0 && guard.synced_records_revision != target_rev;
            let finalized = collect_finalized_indictment_case_ids_in_rel(&guard.rel);
            let open_dossier = guard
                .rel
                .attr_facts(ATTR_TRIBUNAL_DOSSIER)
                .into_iter()
                .any(|f| {
                    !f.is_tombstone
                        && f.decode_value::<TribunalDossierFacet>().is_ok_and(|d| {
                            project_dossier_status_in_rel(&guard.rel, &d.case_id, Some(&finalized))
                                .is_open()
                        })
                });
            let pending_ind =
                has_unreconciled_accepted_group_inductions(&guard, &lrid);
            (stale_rev, open_dossier, pending_ind)
        };
        if needs_record_catchup || has_open_dossier || has_pending_induction {
            self.sync_backend_caches().await;
        }
        if has_pending_induction
            && reconcile_accepted_group_inductions_with(
                &self.backend,
                &self.social,
                PersistMode::Batched,
            )
            .await
        {
            self.backend.flush_pending_persistence().await;
        }
        if has_open_dossier {
            let _ = top_up_and_reconcile_open_tribunal_panels_with(&self.backend, &self.social)
                .await;
        }
        Ok(count)
    }

    pub(crate) async fn publish_self_dht_author_record(&self) {
        let local_root = self.backend.local_root_id().await;
        let pub_scope = SpacetimeScope::feed(local_root.as_bytes(), SCOPE_RING_PUBLIC);
        let pub_eids: Vec<[u8; 32]> = {
            let guard = self.social.lock().await;
            guard
                .rel
                .scope_timeline_facts(&pub_scope, None)
                .into_iter()
                .filter(|f| f.author_root == local_root.into_bytes())
                .map(|f| f.record_id)
                .collect()
        };
        let mut caps = Vec::with_capacity(pub_eids.len());
        for eid in pub_eids {
            if let Some(c) = self
                .backend
                .get_capsule(
                    ScopeId::from_raw_bytes(pub_scope),
                    EntityId::from_raw_bytes(eid),
                )
                .await
            {
                caps.push(c);
            }
        }
        self.backend.dht_publish_author_record(caps).await;
    }

    pub(crate) async fn refresh_outbound_custody_acks(&self) {
        let acked = self.backend.acked_custody_entities().await;
        if acked.is_empty() {
            return;
        }
        let mut guard = self.social.lock().await;
        let fallback_now = guard.now_ms.max(now_unix_ms());
        for rec in acked {
            let ts = rec.acked_ms.get();
            guard
                .custody_acked_ms
                .entry(rec.entity_id.into_bytes())
                .or_insert(if ts > 0 { ts } else { fallback_now });
        }
    }
}
