// SPDX-License-Identifier: AGPL-3.0-or-later
//! Social feed, wall notes, initial state, peer inspection, friends, introductions, and media IPC handlers.

#![allow(clippy::too_many_arguments, clippy::type_complexity)]

use std::collections::{BTreeSet, HashMap, HashSet};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use mycelium_data::relational::{
    Cid, StoredRelFact,
};
use mycelium_data::{
    ExodusImporter, ExodusPlatform, ScopePolicy, SpacetimeScope,
};
use serde_json::{Value, json};

use crate::domain::contacts_view::{
    project_contact_row_json,
    project_contacts_dto_maps,
};
use crate::domain::conversations::{
    avatar_color_hex_for_seed, normalize_handle_key,
    short_tag_for_root,
};
use crate::domain::posts::{
    FeedPostJson, PostLinkCapsule, build_feed_post_event_value, compute_reaction_summary,
    decode_post_capsule_uri, encode_post_capsule_uri, extract_data_url_bytes,
    format_relative_timestamp, initials_for_name, project_body_spans,
};
use crate::domain::social_graph::normalize_social_handle;
use crate::domain::social_schema::*;
use crate::emoji_catalog::{
    build_emoji_catalog_json, build_emoji_preferences_json, parse_emoji_sex_code,
    parse_skin_tone_index,
};
use crate::error::UiError;
use crate::fabric::port::PutRecordRequest;
use crate::fabric::types::{
    AppVisibility, AssetFilename, AuthorDirectoryQuery, BlobPlaintext, CustodyAckTracking,
    DeviceId, EntityId, MimeType, OpaqueRecordPayload, PairModeKind, ParentFold, PersistMode,
    ProfileImageBytes, PurgeDisposition, RecordEditKind, RecoveryRotationPolicy, RootId, ScopeId,
};
use crate::transport::LivePairTicket;
use crate::media_webp::{
    PreparedAttachment, compressed_wire_size_ok, prepare_uploaded_attachment,
};
use crate::mycblob::parse_bao_root_hex;
use crate::qr_svg::render_qr_svg;
use crate::runtime::*;
use crate::verified_client_fsm::within_ipc_tree_walk_bound;
use crate::verified_kernels::{
    CONTENT_SURFACE_FEED_OR_COMMENT, CONTENT_SURFACE_WALL_NOTE, INTRO_STATUS_ACCEPTED,
    INTRO_STATUS_PENDING, INTRO_STATUS_REJECTED,
    MEDIA_KIND_NONE,
    admit_attachment_payload, authorize_content_tombstone_kernel,
    event_chat_title_tap_step, is_dht_author_lease_live, merge_introduction_status, should_emit_receipt_advance,
};

use super::airshare::prune_and_build_airshare_status_json;
use super::groups::build_groups_json_list;
use super::projections::*;

impl SovereignUiRuntime {
    pub(super) async fn cmd_initial_state(&self) -> Result<Value, UiError> {
        self.sync_backend_caches().await;
        self.refresh_outbound_custody_acks().await;
        let guard = self.social.lock().await;
        let mycblob = self.backend.blob_streamer();
        let (now_s, now_ms) = (spacetime_now_s(&guard), spacetime_now_ms(&guard));
        let (online_pids, online_rids) = resolve_online_peer_sets(&guard);
        let lrid = guard.identity.local_root_id.into_bytes();
        let lpid = guard.identity.local_peer_id.into_bytes();
        let prefs = get_self_prefs(&guard.rel);

        let contact_rows = join_state_contacts_6nf(&guard);
        let (peers_map, connected_peers) =
            project_contacts_dto_maps(&lrid, &contact_rows, &guard.ledger, |row| {
                build_peer_card_enrichment(&guard, mycblob, &contact_rows, row, true)
            });

        let feed_posts = collect_feed_posts_ui(&guard, mycblob);
        let reply_counts = compute_recursive_reply_counts(&feed_posts, &guard);
        let posts_json: Vec<Value> = feed_posts
            .iter()
            .map(|p| {
                project_post_card_with_state(&guard, p, &reply_counts, &online_pids, &online_rids, now_s)
            })
            .collect();
        let linked_devices = build_linked_devices_json(&guard);
        let local_wall_dtos = collect_wall_posts_for_target(&guard, mycblob, &lrid);
        let (active_convs, archived_convs) =
            build_split_conversations_json(&guard, mycblob, &online_pids, &online_rids, now_s);
        let gatherings_json = build_gatherings_json_list(&guard, mycblob, &online_pids, &online_rids);
        let chat_messages = build_all_chat_messages_json(&guard, mycblob, now_s);
        let conv_records = derive_conversation_records(&guard, mycblob);
        let chat_channels: Vec<String> = conv_records.into_iter().map(|(c, _, _)| c.id).collect();
        let followed_authors = collect_followed_authors_list(&guard, mycblob);
        let muted_handles_set: BTreeSet<String> = prefs.muted_handles.iter().cloned().collect();
        let mut muted_root_set: BTreeSet<[u8; 32]> = BTreeSet::new();
        for (r, e) in all_self_peer_edges(&guard.rel) {
            let proj = resolve_identity_projection(&guard, mycblob, &r);
            let norm_h = normalize_handle_key(&proj.handle);
            if e.muted || (!norm_h.is_empty() && muted_handles_set.contains(&norm_h)) {
                muted_root_set.insert(r);
            }
        }
        for row in &contact_rows {
            let norm_h = normalize_handle_key(&row.handle);
            if !norm_h.is_empty() && muted_handles_set.contains(&norm_h) {
                muted_root_set.insert(row.root_id);
            }
        }
        let muted_root_ids: Vec<String> = muted_root_set.into_iter().map(hex::encode).collect();
        let muted_handles_out: Vec<String> = muted_handles_set.into_iter().collect();
        let muted_canonical_handles: Vec<String> = muted_handles_out
            .iter()
            .map(|h| canonical_handle_or_empty(h))
            .collect();
        let local_canonical_handle = canonical_handle_or_empty(guard.identity.handle.as_str());
        let app_installer_url = crate::transport::endpoints::effective_app_installer_url();
        let invite_base_url = super::mesh_admin::effective_invite_base_url();
        let (
            blocked_root_ids,
            blocked_accounts,
            review_opted_in,
            pending_review_count,
            my_reach_restriction_tier,
            my_restriction_expires_at_ms,
        ) = super::tribunal::build_initial_state_safety_fields(&guard, mycblob);
        let avatar_durl = hydrate_data_url_opt(
            guard
                .identity
                .avatar_bytes
                .as_ref()
                .map(ProfileImageBytes::as_bytes),
            guard.identity.avatar_mime.as_ref().map(MimeType::as_str),
        );
        let banner_durl = hydrate_data_url_opt(
            guard
                .identity
                .banner_bytes
                .as_ref()
                .map(ProfileImageBytes::as_bytes),
            guard.identity.banner_mime.as_ref().map(MimeType::as_str),
        );
        let relay_addrs = guard.identity.relay_addrs.clone();
        let groups_json = build_groups_json_list(&guard, mycblob);
        let pending_friend_invites = build_pending_friend_invites_json(&guard, mycblob);
        let pending_group_inductions = build_pending_group_inductions_json(&guard, mycblob);
        let local_board_opted_in = prefs.local_board_opted_in;
        let local_default_pseudonymous = prefs.local_default_pseudonymous;
        let local_profile_json = json!({
            "peerId": hex::encode(lpid),
            "rootId": hex::encode(lrid),
            "shortTag": short_tag_for_root(&lrid),
            "handle": guard.identity.handle,
            "canonicalHandle": local_canonical_handle,
            "displayName": guard.identity.display_name,
            "initials": initials_for_name(guard.identity.display_name.as_str(), guard.identity.handle.as_str()),
            "bio": guard.identity.bio,
            "avatarDataUrl": avatar_durl,
            "avatarColorHex": avatar_color_hex_for_seed(&hex::encode(lrid)),
            "bannerDataUrl": banner_durl,
            "wallPosts": local_wall_dtos,
            "wallNotes": local_wall_dtos,
            "relayAddrs": relay_addrs,
            "hasBackup": guard.identity.backup_presence.is_present(),
            "backupRevision": guard.identity.backup_revision,
        });
        let local_node_json = json!({
            "ula": guard.identity.ula_ipv6,
            "zone3Online": guard.identity.zone3_status.is_online(),
            "vaultUnlocked": guard.identity.vault_status.is_unlocked(),
            "septalAtp": guard.identity.septal_atp,
            "septalMaxAtp": guard.identity.septal_max_atp,
            "currentEpoch": guard.identity.current_epoch,
        });
        let mut resp = json!({
            "localHandle": guard.identity.handle,
            "localPeerId": hex::encode(lpid),
            "localRootId": hex::encode(lrid),
            "rootId": hex::encode(lrid),
            "deviceId": hex::encode(lpid),
            "deviceEpoch": guard.identity.device_manifest.epoch,
            "linkedDevices": linked_devices,
            "localProfile": local_profile_json,
            "relayAddrs": guard.identity.relay_addrs,
            "udpListenAddr": guard.identity.listen_addr.to_string(),
            "connectedPeers": connected_peers,
            "meshClockOffsetMs": 0,
            "properTimeMs": now_ms,
            "hlcPhysicalMs": now_ms,
            "hlcLogical": 0,
            "localNode": local_node_json,
            "peers": Value::Object(peers_map),
            "followedAuthors": followed_authors
                .iter()
                .map(|(rid, fa)| project_followed_author_json(fa, is_peer_muted(&guard, rid, &fa.handle)))
                .collect::<Vec<_>>(),
            "introductions": build_introductions_json_list(&guard, mycblob),
            "pendingFriendInvites": pending_friend_invites,
            "pendingGroupInductions": pending_group_inductions,
            "mutedHandles": muted_handles_out,
            "mutedRootIds": muted_root_ids,
            "posts": posts_json,
            "groups": groups_json,
            "localBoardOptedIn": local_board_opted_in,
            "localDefaultPseudonymous": local_default_pseudonymous,
            "chatChannels": chat_channels,
            "conversations": active_convs,
            "archivedConversations": archived_convs,
            "chatMessages": chat_messages,
            "gatherings": gatherings_json,
            "privacySettings": { "deliveryReceiptsEnabled": true, "readReceiptsEnabled": prefs.read_receipts_enabled },
            "emojiPreferences": build_emoji_preferences_json(prefs.emoji_sex_code, prefs.emoji_skin_tone_code),
            "l2CustodyBeaconHex": hex::encode(guard.identity.l2_custody_beacon.to_bytes()),
            "l2MulticastPermitted": guard.identity.l2_multicast.is_permitted(),
            "lastDetoxReport": Value::Null,
        });
        drop(guard);
        let (airshare_json, airshare_cleanup) = {
            let mut air = self.airshare.lock().await;
            prune_and_build_airshare_status_json(&mut air, now_s)
        };
        if let Some(lm) = self.backend.live_mesh_opt() {
            for tag in airshare_cleanup.tags_to_unregister {
                lm.unregister_extra_rendezvous_tag(&tag).await;
            }
            for sid in airshare_cleanup.sessions_to_unregister {
                lm.unregister_airshare_wire_session(&sid);
            }
        }
        if let Some(obj) = resp.as_object_mut() {
            obj.insert("appVersion".into(), json!(env!("CARGO_PKG_VERSION")));
            obj.insert("appInstallerUrl".into(), json!(app_installer_url));
            obj.insert("inviteBaseUrl".into(), json!(invite_base_url));
            obj.insert("localCanonicalHandle".into(), json!(local_canonical_handle));
            obj.insert("mutedCanonicalHandles".into(), json!(muted_canonical_handles));
            obj.insert("airshare".into(), airshare_json);
            obj.insert("blockedRootIds".into(), json!(blocked_root_ids));
            obj.insert("blockedAccounts".into(), json!(blocked_accounts));
            obj.insert("reviewOptedIn".into(), json!(review_opted_in));
            obj.insert("pendingReviewCount".into(), json!(pending_review_count));
            obj.insert("myReachRestrictionTier".into(), json!(my_reach_restriction_tier));
            obj.insert("myRestrictionExpiresAtMs".into(), json!(my_restriction_expires_at_ms));
        }
        Ok(resp)
    }

    pub(super) async fn cmd_ui_focus_state(&self, payload: Value) -> Result<Value, UiError> {
        let fg_opt = payload.get("appInForeground").and_then(Value::as_bool);
        if let Some(fg) = fg_opt {
            let vis = if fg {
                AppVisibility::Foreground
            } else {
                AppVisibility::Background
            };
            self.backend.set_app_foreground(vis).await;
        }
        let toggle_event_header =
            payload.get("toggleEventHeader").and_then(Value::as_bool) == Some(true);
        let visible_up_to_ms = payload
            .get("visibleUpToTimestampMs")
            .or_else(|| payload.get("visibleUpToMs"))
            .and_then(Value::as_u64);
        let conv_update = payload
            .get("activeConversationId")
            .or_else(|| payload.get("conversationId"))
            .map(|v| {
                v.as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string)
            });
        {
            let mut guard = self.social.lock().await;
            if let Some(fg) = fg_opt {
                guard.app_in_foreground = fg;
            }
            if let Some(next_conv) = conv_update {
                guard.active_conversation_id = next_conv;
            }
            if toggle_event_header {
                if let Some(ch) = guard.active_conversation_id.clone() {
                    let cur = *guard.event_header_states.get(&ch).unwrap_or(&0);
                    let (next_state, _) = event_chat_title_tap_step(cur);
                    guard.event_header_states.insert(ch, next_state);
                }
            }
        }
        self.sync_backend_caches().await;
        let mut receipt_reqs: Vec<(PutRecordRequest, ReceiptScopeInit)> = Vec::new();
        let mut local_read_wm_upd: Option<([u8; 32], SelfChannelEdge, bool)> = None;
        let (active_conv, in_fg) = {
            let guard = self.social.lock().await;
            let prefs = get_self_prefs(&guard.rel);
            if let Some(ch) = guard.active_conversation_id.clone() {
                if guard.app_in_foreground {
                    let lrid = guard.identity.local_root_id.into_bytes();
                    let vis_limit_opt = match visible_up_to_ms {
                        Some(0) => None,
                        Some(ms) => Some(ms),
                        None => Some(u64::MAX),
                    };
                    if let Some(limit_ms) = vis_limit_opt {
                        let prev_unread = derive_conversation_records(&guard, self.backend.blob_streamer())
                            .into_iter()
                            .find(|(c, _, _)| c.id == ch)
                            .map_or(0, |(c, _, _)| c.unread_count);
                        let mut max_channel_stamp: Option<([u8; 32], (u64, u32))> = None;
                        let mut latest_by_author: HashMap<[u8; 32], ([u8; 32], u64, u32)> =
                            HashMap::new();
                        for fact in guard.rel.attr_facts(ATTR_CONTENT_ANCHOR) {
                            if fact.is_tombstone || is_peer_blocked(&guard.rel, &fact.author_root) {
                                continue;
                            }
                            let Ok(anchor) = fact.decode_value::<ContentAnchor>() else {
                                continue;
                            };
                            let ContentSurface::ChatMsg {
                                channel_scope,
                                channel_id,
                                ..
                            } = &anchor.surface
                            else {
                                continue;
                            };
                            if channel_id != &ch || fact.hlc_ms > limit_ms {
                                continue;
                            }
                            if is_entity_locally_purged(&guard.rel, &fact.record_id) {
                                continue;
                            }
                            let ch_edge = get_self_channel_edge(&guard.rel, channel_scope);
                            if ch_edge
                                .clear_watermark
                                .is_some_and(|wm| (fact.hlc_ms, fact.hlc_logical) <= wm)
                            {
                                continue;
                            }
                            let stamp = (fact.hlc_ms, fact.hlc_logical);
                            if max_channel_stamp.is_none_or(|(_, prev)| stamp > prev) {
                                max_channel_stamp = Some((*channel_scope, stamp));
                            }
                            if fact.author_root != lrid && visible_up_to_ms.is_some_and(|ms| ms > 0) {
                                latest_by_author
                                    .entry(fact.author_root)
                                    .and_modify(|cur| {
                                        if stamp >= (cur.1, cur.2) {
                                            *cur = (*channel_scope, fact.hlc_ms, fact.hlc_logical);
                                        }
                                    })
                                    .or_insert((*channel_scope, fact.hlc_ms, fact.hlc_logical));
                            }
                        }
                        if let Some((cs, max_stamp)) = max_channel_stamp {
                            let mut ch_edge = get_self_channel_edge(&guard.rel, &cs);
                            if ch_edge
                                .local_read_watermark
                                .is_none_or(|prev| max_stamp > prev)
                            {
                                if ch_edge.channel_id.is_empty() {
                                    ch_edge.channel_id = ch.clone();
                                }
                                ch_edge.local_read_watermark = Some(max_stamp);
                                local_read_wm_upd = Some((cs, ch_edge, prev_unread > 0));
                            }
                        }
                        if visible_up_to_ms.is_some_and(|ms| ms > 0)
                            && should_emit_receipt_advance(prefs.read_receipts_enabled, 0, 1)
                        {
                            for (sender_root, (channel_scope, max_ms, max_log)) in latest_by_author
                            {
                                let pair_scope = SpacetimeScope::pair(&lrid, &sender_root);
                                let (prev_read_ms, prev_read_log) =
                                    prev_receipt_watermark(&guard, pair_scope, channel_scope, lrid)
                                        .and_then(|w| w.read_up_to)
                                        .unwrap_or((0, 0));
                                let advances_read = max_ms > 0
                                    && ((max_ms > prev_read_ms
                                        && should_emit_receipt_advance(
                                            prefs.read_receipts_enabled,
                                            prev_read_ms,
                                            max_ms,
                                        ))
                                        || (max_ms == prev_read_ms && max_log > prev_read_log));
                                if advances_read
                                    && let Some(pair_req) = build_pairwise_chat_receipt_request(
                                        &guard,
                                        channel_scope,
                                        &ch,
                                        lrid,
                                        sender_root,
                                        max_ms,
                                        max_log,
                                        true,
                                    )
                                {
                                    receipt_reqs.push(pair_req);
                                }
                            }
                        }
                    }
                }
            }
            (guard.active_conversation_id.clone(), guard.app_in_foreground)
        };
        let mut needs_flush = false;
        let mut emit_convs_updated = false;
        if let Some((cs, ch_edge, had_unread)) = local_read_wm_upd
            && let Ok(wf) = build_self_channel_edge_fact(cs, &ch_edge)
        {
            let _ = self
                .put_self_fact(derive_self_channel_edge_record_id(&cs), wf, false)
                .await;
            needs_flush = true;
            emit_convs_updated = had_unread;
        }
        if !receipt_reqs.is_empty() {
            for (req, init) in receipt_reqs {
                dispatch_receipt_with_scope_init_opt(
                    &self.backend,
                    &self.social,
                    req,
                    init,
                    PersistMode::Batched,
                )
                .await;
            }
            self.persist_notif_dedupe_and_flush().await;
            needs_flush = false;
        }
        if needs_flush {
            self.backend.flush_pending_persistence().await;
        }
        if emit_convs_updated {
            let convs_payload = {
                let guard = self.social.lock().await;
                let mycblob = self.backend.blob_streamer();
                let now_s = spacetime_now_s(&guard);
                let (online_pids, online_rids) = resolve_online_peer_sets(&guard);
                let (active, archived) = build_split_conversations_json(
                    &guard,
                    mycblob,
                    &online_pids,
                    &online_rids,
                    now_s,
                );
                json!({
                    "conversations": active,
                    "archivedConversations": archived,
                })
            };
            emit_wrapped(&self.events_tx, "conversations_updated", convs_payload);
        }
        Ok(json!({ "ok": true, "activeConversationId": active_conv, "appInForeground": in_fg }))
    }

    pub(super) async fn cmd_privacy_settings_update(&self, payload: Value) -> Result<Value, UiError> {
        let mut prefs = {
            let guard = self.social.lock().await;
            get_self_prefs(&guard.rel)
        };
        if let Some(v) = payload.get("readReceiptsEnabled").and_then(Value::as_bool) {
            prefs.read_receipts_enabled = v;
        }
        let r = prefs.read_receipts_enabled;
        let wf = build_self_prefs_fact(&prefs)?;
        self.put_self_fact(derive_self_prefs_record_id(), wf, true)
            .await?;
        let ps = json!({ "deliveryReceiptsEnabled": true, "readReceiptsEnabled": r });
        emit_wrapped(&self.events_tx, "privacy_settings_updated", ps.clone());
        Ok(json!({ "ok": true, "privacySettings": ps }))
    }

    pub(super) async fn cmd_emoji_catalog(&self, payload: Value) -> Result<Value, UiError> {
        let query = payload.get("query").and_then(Value::as_str);
        let prefs = {
            let guard = self.social.lock().await;
            get_self_prefs(&guard.rel)
        };
        Ok(build_emoji_catalog_json(
            prefs.emoji_sex_code,
            prefs.emoji_skin_tone_code,
            query,
        ))
    }

    pub(super) async fn cmd_emoji_preferences_update(&self, payload: Value) -> Result<Value, UiError> {
        let mut prefs = {
            let guard = self.social.lock().await;
            get_self_prefs(&guard.rel)
        };
        if let Some(sex_raw) = payload.get("sex").and_then(Value::as_str) {
            prefs.emoji_sex_code = parse_emoji_sex_code(sex_raw);
        } else if let Some(sex_num) = payload.get("sexCode").and_then(Value::as_u64) {
            prefs.emoji_sex_code = if sex_num <= 2 { sex_num as u8 } else { 0 };
        }
        let idx_opt = payload.get("skinToneIndex").and_then(Value::as_u64);
        let hand_opt = payload.get("skinToneHand").and_then(Value::as_str);
        if idx_opt.is_some() || hand_opt.is_some() {
            prefs.emoji_skin_tone_code = parse_skin_tone_index(idx_opt, hand_opt);
        }
        let (sex, tone) = (prefs.emoji_sex_code, prefs.emoji_skin_tone_code);
        let wf = build_self_prefs_fact(&prefs)?;
        self.put_self_fact(derive_self_prefs_record_id(), wf, true)
            .await?;
        let prefs_json = build_emoji_preferences_json(sex, tone);
        emit_wrapped(
            &self.events_tx,
            "settings_updated",
            json!({ "emojiPreferences": prefs_json }),
        );
        Ok(json!({
            "ok": true,
            "emojiPreferences": prefs_json,
            "catalog": build_emoji_catalog_json(sex, tone, None),
        }))
    }

    pub(super) async fn cmd_peer_inspect(&self, payload: Value) -> Result<Value, UiError> {
        self.sync_backend_caches().await;
        let key = payload
            .get("peerId")
            .or_else(|| payload.get("rootId"))
            .or_else(|| payload.get("handle"))
            .and_then(Value::as_str)
            .unwrap_or("");
        {
            let guard = self.social.lock().await;
            let mycblob = self.backend.blob_streamer();
            let lrid = guard.identity.local_root_id.into_bytes();
            let parsed_opt = parse_bao_root_hex(key).ok();
            let norm_key = normalize_handle_key(key);
            let rows = join_state_contacts_6nf(&guard);
            if let Some(row) = parsed_opt
                .and_then(|id| {
                    rows.iter().find(|r| {
                        r.root_id == id || r.primary_device_id == id || r.device_ids.contains(&id)
                    })
                })
                .or_else(|| {
                    (!norm_key.is_empty()).then(|| {
                        rows.iter()
                            .find(|r| normalize_handle_key(&r.handle) == norm_key)
                    })?
                })
            {
                let enr = build_peer_card_enrichment(&guard, mycblob, &rows, row, true);
                return Ok(project_contact_row_json(&lrid, row, &guard.ledger, &enr, true));
            }
            let followed = collect_followed_authors_list(&guard, mycblob);
            if let Some((fa_rid, fa)) = parsed_opt
                .and_then(|rid| followed.iter().find(|(r, _)| *r == rid))
                .or_else(|| {
                    followed
                        .iter()
                        .find(|(_, fa)| !norm_key.is_empty() && normalize_handle_key(&fa.handle) == norm_key)
                })
            {
                if !is_peer_blocked(&guard.rel, fa_rid) {
                    let edge = get_self_peer_edge(&guard.rel, fa_rid);
                    let now_ms = spacetime_now_ms(&guard);
                    let rem = mycelium_trust::remaining_reblock_cooldown_ms(now_ms, edge.unblocked_at_ms);
                    let reblock_at = if rem > 0 { now_ms.saturating_add(rem) } else { 0 };
                    let (tier, _) = active_reach_restriction_for_root(&guard, fa_rid);
                    let mut dto = project_followed_author_json(
                        fa,
                        is_peer_muted(&guard, fa_rid, &fa.handle),
                    );
                    if let Some(obj) = dto.as_object_mut() {
                        let walls = collect_wall_posts_for_target(&guard, mycblob, fa_rid);
                        obj.insert("isBlocked".into(), json!(false));
                        obj.insert("isFriend".into(), json!(false));
                        obj.insert("reblockAvailableAtMs".into(), json!(reblock_at));
                        obj.insert("restrictionTier".into(), json!(tier));
                        obj.insert("wallPosts".into(), json!(walls));
                        obj.insert("wallNotes".into(), json!(walls));
                    }
                    return Ok(dto);
                }
            }
            // Non-friend / unfriended (`dissolved == true, blocked == false`) local 6NF profile lookup
            let non_friend_rid = parsed_opt
                .map(|raw| resolve_id_to_root(&guard, &raw))
                .filter(|r| {
                    *r != lrid
                        && (guard.rel.first_entity_attr_fact(r, ATTR_PROFILE_META).is_some()
                            || guard.rel.first_entity_attr_fact(r, ATTR_SELF_PEER_EDGE).is_some())
                })
                .or_else(|| {
                    (!norm_key.is_empty())
                        .then(|| {
                            guard
                                .lookup_roots_by_handle_key(&norm_key)
                                .and_then(|roots| roots.iter().copied().find(|r| *r != lrid))
                        })
                        .flatten()
                });
            if let Some(nf_rid) = non_friend_rid {
                if is_peer_blocked(&guard.rel, &nf_rid) {
                    return Err(UiError::InvalidIpcRequest(
                        "This account is blocked. Unblock in Settings first.".into(),
                    ));
                }
                let proj = resolve_identity_projection(&guard, mycblob, &nf_rid);
                let edge = get_self_peer_edge(&guard.rel, &nf_rid);
                let now_ms = spacetime_now_ms(&guard);
                let rem =
                    mycelium_trust::remaining_reblock_cooldown_ms(now_ms, edge.unblocked_at_ms);
                let reblock_at = if rem > 0 { now_ms.saturating_add(rem) } else { 0 };
                let (tier, _) = active_reach_restriction_for_root(&guard, &nf_rid);
                let walls = collect_wall_posts_for_target(&guard, mycblob, &nf_rid);
                let is_following = edge.follow_state == FOLLOW_STATE_FOLLOWED;
                return Ok(json!({
                    "peerId": proj.peer_id_hex,
                    "rootId": proj.root_hex,
                    "shortTag": proj.short_tag,
                    "handle": proj.handle,
                    "displayName": proj.display_name,
                    "initials": proj.initials,
                    "bio": proj.bio,
                    "avatarDataUrl": proj.avatar_data_url,
                    "avatarColorHex": proj.avatar_color_hex,
                    "online": false,
                    "isFriend": false,
                    "isBlocked": false,
                    "isMuted": is_peer_muted(&guard, &nf_rid, &proj.handle),
                    "isFollowing": is_following,
                    "following": is_following,
                    "reblockAvailableAtMs": reblock_at,
                    "restrictionTier": tier,
                    "wallPosts": walls,
                    "wallNotes": walls,
                }));
            }
        }
        if let Ok(Some(dir_q)) = AuthorDirectoryQuery::parse(key) {
            if let Ok(Some(rec)) = self.backend.dht_lookup_author_record(&dir_q).await {
                let guard = self.social.lock().await;
                if is_peer_blocked(&guard.rel, &rec.root_id) {
                    return Err(UiError::InvalidIpcRequest(
                        "This account is blocked. Unblock in Settings first.".into(),
                    ));
                }
                let edge = get_self_peer_edge(&guard.rel, &rec.root_id);
                let now_ms = spacetime_now_ms(&guard);
                let rem =
                    mycelium_trust::remaining_reblock_cooldown_ms(now_ms, edge.unblocked_at_ms);
                let reblock_at = if rem > 0 { now_ms.saturating_add(rem) } else { 0 };
                let (tier, _) = active_reach_restriction_for_root(&guard, &rec.root_id);
                let mut dto = project_dht_author_json(
                    &rec,
                    is_peer_muted(&guard, &rec.root_id, &rec.handle),
                    edge.follow_state == FOLLOW_STATE_FOLLOWED,
                );
                if let Some(obj) = dto.as_object_mut() {
                    obj.insert("isBlocked".into(), json!(false));
                    obj.insert("isFriend".into(), json!(false));
                    obj.insert("reblockAvailableAtMs".into(), json!(reblock_at));
                    obj.insert("restrictionTier".into(), json!(tier));
                }
                return Ok(dto);
            }
        }
        Err(UiError::InvalidIpcRequest(format!("peer `{key}` not found")))
    }

    pub(super) async fn cmd_feed_list(&self, payload: Value) -> Result<Value, UiError> {
        self.sync_backend_caches().await;
        let scope = payload
            .get("scope")
            .or_else(|| payload.get("tab"))
            .or_else(|| payload.get("filter"))
            .and_then(Value::as_str)
            .unwrap_or("for_you")
            .trim()
            .to_ascii_lowercase();
        let filter_group_id = payload
            .get("groupId")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        let guard = self.social.lock().await;
        let local_opted_in = get_self_prefs(&guard.rel).local_board_opted_in;
        if scope == "local" && !local_opted_in {
            return Ok(json!({ "ok": true, "posts": [] }));
        }
        let mycblob = self.backend.blob_streamer();
        let now_s = spacetime_now_s(&guard);
        let (online_pids, online_rids) = resolve_online_peer_sets(&guard);
        let posts = collect_feed_posts_ui(&guard, mycblob);
        let rc = compute_recursive_reply_counts(&posts, &guard);
        let cards: Vec<Value> = posts
            .iter()
            .filter_map(|p| {
                let c = project_post_card_with_state(&guard, p, &rc, &online_pids, &online_rids, now_s);
                let keep = match scope.as_str() {
                    "following" => c["showInFollowing"].as_bool().unwrap_or(false),
                    "friends" => c["showInFriends"].as_bool().unwrap_or(false),
                    "local" => p.is_local && local_opted_in,
                    "group" => match filter_group_id.as_deref() {
                        Some(gid) => p.group_id.as_deref() == Some(gid),
                        None => p.group_id.is_some(),
                    },
                    _ => !p.is_local,
                };
                keep.then_some(c)
            })
            .collect();
        Ok(json!({ "ok": true, "posts": cards }))
    }

    pub(super) async fn cmd_feed_thread(&self, payload: Value) -> Result<Value, UiError> {
        self.sync_backend_caches().await;
        let post_id = payload
            .get("postId")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| UiError::InvalidIpcRequest("missing `postId`".into()))?;
        let guard = self.social.lock().await;
        let mycblob = self.backend.blob_streamer();
        let now_s = spacetime_now_s(&guard);
        let lrid = guard.identity.local_root_id.into_bytes();
        let local_root_hex = hex::encode(lrid);
        let (online_pids, online_rids) = resolve_online_peer_sets(&guard);
        let posts = collect_feed_posts_for_view(&guard, mycblob, true);
        let mut rc = compute_recursive_reply_counts_for_view(&posts, &guard, true);

        struct CommentNode {
            id_str: String,
            root_post_id_str: String,
            parent_id_str: String,
            fact: StoredRelFact,
            anchor: ContentAnchor,
        }
        let comment_nodes: Vec<CommentNode> = guard
            .rel
            .attr_facts(ATTR_CONTENT_ANCHOR)
            .into_iter()
            .filter_map(|fact| {
                if fact.is_tombstone {
                    return None;
                }
                let anchor = fact.decode_value::<ContentAnchor>().ok()?;
                let ContentSurface::Comment {
                    root_post_id,
                    parent_id,
                } = anchor.surface
                else {
                    return None;
                };
                if is_peer_blocked(&guard.rel, &fact.author_root) {
                    return None;
                }
                let id_str = content_id_str(&fact.record_id, &anchor);
                let root_post_id_str = resolve_content_id_str(&guard.rel, &root_post_id);
                let parent_id_str = resolve_content_id_str(&guard.rel, &parent_id);
                Some(CommentNode {
                    id_str,
                    root_post_id_str,
                    parent_id_str,
                    fact: fact.clone(),
                    anchor,
                })
            })
            .collect();

        let project_comment_node =
            |cn: &CommentNode, root_post_id: &str, nested_replies: Vec<Value>| -> Value {
                let fact = &cn.fact;
                let anchor = &cn.anchor;
                let author_root = fact.author_root;
                let proj = resolve_identity_projection(&guard, mycblob, &author_root);
                let react_map = reaction_actors_for_target(&guard, &fact.record_id, false);
                let (reactions, my_reactions, like_count, _) =
                    compute_reaction_summary(&react_map, &local_root_hex);
                let is_liked = my_reactions.iter().any(|r| r == "❤️" || r == "❤");
                let (body_spans, mentions) =
                    project_body_spans(&anchor.body, &anchor.mentions, |p, t| {
                        resolve_mention_target_in_state(&guard, mycblob, p, t)
                    });
                let (media_mime, media_kind, media_data_url, animated) = anchor
                    .media
                    .as_ref()
                    .map(|m| {
                        let (_, _, _, url, _, anim) = hydrate_media_ref(mycblob, m, &cn.id_str);
                        (
                            Some(m.mime.clone()),
                            Some(media_kind_from_mime(&m.mime)),
                            url,
                            anim,
                        )
                    })
                    .unwrap_or((None, None, None, false));
                let is_edited = guard
                    .record_envelopes
                    .get(&(fact.scope_id, fact.record_id))
                    .is_some_and(|e| e.is_edited);
                let rec_ms = fact.hlc_ms;
                let ts_s = rec_ms / 1000;
                let edited_at_ms = if is_edited { rec_ms } else { 0 };
                let is_from_me = author_root == lrid;
                let is_author_online =
                    online_pids.contains(&author_root) || online_rids.contains(&author_root);
                let rel = format_relative_timestamp(ts_s, now_s.max(ts_s));
                let mut base = json!({
                    "id": cn.id_str,
                    "postId": cn.root_post_id_str,
                    "parentId": cn.parent_id_str,
                    "parentPostId": cn.parent_id_str,
                    "rootPostId": root_post_id,
                    "peerId": proj.root_hex,
                    "rootId": proj.root_hex,
                    "authorPeerId": proj.root_hex,
                    "authorRootId": proj.root_hex,
                    "authorHandle": proj.handle,
                    "handle": proj.handle,
                    "authorShortTag": proj.short_tag,
                    "shortTag": proj.short_tag,
                    "authorDisplayName": proj.display_name,
                    "displayName": proj.display_name,
                    "initials": proj.initials,
                    "avatarColorHex": proj.avatar_color_hex,
                    "authorAvatarDataUrl": proj.avatar_data_url,
                    "avatarDataUrl": proj.avatar_data_url,
                    "isAuthorOnline": is_author_online,
                    "body": anchor.body,
                    "bodySpans": body_spans,
                    "mentions": mentions,
                    "createdAtMs": rec_ms,
                    "timestampMs": rec_ms,
                    "timestampUnixS": ts_s,
                    "createdAtUnixS": ts_s,
                    "timestamp": rel,
                    "relativeTime": rel,
                    "ring": "Friends"
                });
                let extra = json!({
                    "isEdited": is_edited,
                    "editedAtMs": edited_at_ms,
                    "isDeleted": false,
                    "deletedAtMs": 0,
                    "isFromMe": is_from_me,
                    "canEdit": is_from_me,
                    "canDelete": is_from_me,
                    "canReact": true,
                    "mediaMime": media_mime,
                    "mediaKind": media_kind,
                    "mediaDataUrl": media_data_url,
                    "animated": animated,
                    "reactions": reactions,
                    "myReactions": my_reactions,
                    "likeCount": like_count,
                    "isLikedByMe": is_liked,
                    "isRepostedByMe": false,
                    "replyCount": nested_replies.len(),
                    "repostCount": 0,
                    "isTopLevel": false,
                    "showInForYou": false,
                    "showInFollowing": false,
                    "showInFriends": false,
                    "replies": nested_replies
                });
                if let (Some(bm), Some(em)) = (base.as_object_mut(), extra.as_object()) {
                    bm.extend(em.iter().map(|(k, v)| (k.clone(), v.clone())));
                    attach_safety_post_dto_fields(&guard, &fact.record_id, false, false, bm);
                    bm.insert("canAuthorContextNote".into(), json!(false));
                }
                base
            };

        let post_by_id: HashMap<&str, &FeedPostJson> =
            posts.iter().map(|p| (p.id.as_str(), p)).collect();
        let comment_by_id: HashMap<&str, &CommentNode> =
            comment_nodes.iter().map(|cn| (cn.id_str.as_str(), cn)).collect();
        let focus_post = post_by_id.get(post_id).copied();
        let focus_comment = if focus_post.is_none() {
            comment_by_id.get(post_id).copied()
        } else {
            None
        };
        let focus_wall_post = if focus_post.is_none() && focus_comment.is_none() {
            let peid = derive_entity_id(post_id);
            get_content_anchor(&guard.rel, &peid).and_then(|(wfact, wanchor)| {
                let ContentSurface::WallNote { wall_owner } = wanchor.surface else {
                    return None;
                };
                if is_peer_blocked(&guard.rel, &wfact.author_root) {
                    return None;
                }
                let wall_fp = project_wall_note_as_feed_post_json(
                    &guard,
                    mycblob,
                    wfact,
                    &wanchor,
                    wall_owner,
                );
                rc.insert(wall_fp.id.clone(), wall_fp.reply_count);
                Some(wall_fp)
            })
        } else {
            None
        };
        if focus_post.is_none() && focus_comment.is_none() && focus_wall_post.is_none() {
            return Err(UiError::InvalidIpcRequest(format!(
                "post `{post_id}` not found"
            )));
        }

        let mut ancestors_rev: Vec<Value> = Vec::new();
        let mut seen_anc = HashSet::new();
        seen_anc.insert(post_id.to_string());
        let mut anc_steps = 0usize;
        let mut cur_post_parent = if let Some(fp) = focus_post {
            fp.parent_post_id.as_deref()
        } else if let Some(fc) = focus_comment {
            let mut cur_c = Some(fc);
            while let Some(cn) = cur_c {
                if !within_ipc_tree_walk_bound(anc_steps, seen_anc.len()) {
                    break;
                }
                anc_steps += 1;
                if let Some(&pcn) = comment_by_id.get(cn.parent_id_str.as_str()) {
                    if !seen_anc.insert(cn.parent_id_str.clone()) {
                        break;
                    }
                    ancestors_rev.push(project_comment_node(
                        pcn,
                        &pcn.root_post_id_str,
                        Vec::new(),
                    ));
                    cur_c = Some(pcn);
                } else {
                    break;
                }
            }
            Some(fc.root_post_id_str.as_str())
        } else {
            None
        };
        while let Some(pid) = cur_post_parent {
            if !within_ipc_tree_walk_bound(anc_steps, seen_anc.len()) {
                break;
            }
            anc_steps += 1;
            if !seen_anc.insert(pid.to_string()) {
                break;
            }
            if let Some(&parent_post) = post_by_id.get(pid) {
                ancestors_rev.push(project_post_card_with_state(
                    &guard,
                    parent_post,
                    &rc,
                    &online_pids,
                    &online_rids,
                    now_s,
                ));
                cur_post_parent = parent_post.parent_post_id.as_deref();
            } else {
                let peid = derive_entity_id(pid);
                if let Some((wfact, wanchor)) = get_content_anchor(&guard.rel, &peid) {
                    if let ContentSurface::WallNote { wall_owner } = wanchor.surface {
                        if !is_peer_blocked(&guard.rel, &wfact.author_root) {
                            let wall_fp = project_wall_note_as_feed_post_json(
                                &guard,
                                mycblob,
                                wfact,
                                &wanchor,
                                wall_owner,
                            );
                            rc.insert(wall_fp.id.clone(), wall_fp.reply_count);
                            ancestors_rev.push(project_post_card_with_state(
                                &guard,
                                &wall_fp,
                                &rc,
                                &online_pids,
                                &online_rids,
                                now_s,
                            ));
                        }
                    }
                }
                break;
            }
        }
        ancestors_rev.reverse();
        let root_post_id = ancestors_rev
            .first()
            .and_then(|v| v["id"].as_str())
            .map(ToString::to_string)
            .unwrap_or_else(|| {
                focus_post
                    .map(|fp| fp.id.clone())
                    .or_else(|| focus_wall_post.as_ref().map(|fwp| fwp.id.clone()))
                    .unwrap_or_else(|| focus_comment.unwrap().root_post_id_str.clone())
            });

        enum ThreadChild<'a> {
            Post(&'a FeedPostJson),
            Comment(&'a CommentNode),
        }
        #[allow(clippy::too_many_arguments)]
        fn build_unified_replies<'a>(
            pid: &str,
            depth: usize,
            root_post_id: &str,
            posts: &'a [FeedPostJson],
            comment_nodes: &'a [CommentNode],
            guard: &SocialState,
            rc: &HashMap<String, usize>,
            op: &HashSet<[u8; 32]>,
            or: &HashSet<[u8; 32]>,
            now_s: u64,
            project_comment: &dyn Fn(&CommentNode, &str, Vec<Value>) -> Value,
            seen: &mut HashSet<String>,
            flat_out: &mut Vec<Value>,
        ) -> Vec<Value> {
            if depth > 64 || !within_ipc_tree_walk_bound(flat_out.len(), seen.len()) {
                return Vec::new();
            }
            let mut kids: Vec<(u64, &str, ThreadChild<'a>)> = posts
                .iter()
                .filter(|p| p.parent_post_id.as_deref() == Some(pid))
                .map(|p| (p.timestamp_ms, p.id.as_str(), ThreadChild::Post(p)))
                .chain(
                    comment_nodes
                        .iter()
                        .filter(|cn| cn.parent_id_str == pid)
                        .map(|cn| (cn.fact.hlc_ms, cn.id_str.as_str(), ThreadChild::Comment(cn))),
                )
                .collect();
            kids.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(b.1)));
            let mut nested_out = Vec::new();
            for (_, id_str, child) in kids {
                if !within_ipc_tree_walk_bound(flat_out.len(), seen.len()) {
                    break;
                }
                if !seen.insert(id_str.to_string()) {
                    continue;
                }
                let flat_idx = flat_out.len();
                flat_out.push(Value::Null);
                let sub_replies = build_unified_replies(
                    id_str,
                    depth + 1,
                    root_post_id,
                    posts,
                    comment_nodes,
                    guard,
                    rc,
                    op,
                    or,
                    now_s,
                    project_comment,
                    seen,
                    flat_out,
                );
                let mut node_json = match child {
                    ThreadChild::Post(p) => project_post_card_with_state(guard, p, rc, op, or, now_s),
                    ThreadChild::Comment(cn) => project_comment(cn, root_post_id, sub_replies.clone()),
                };
                if let Some(obj) = node_json.as_object_mut() {
                    obj.entry("replies").or_insert_with(|| json!(sub_replies));
                }
                flat_out[flat_idx] = json!({ "post": node_json.clone(), "depth": depth });
                nested_out.push(node_json);
            }
            nested_out
        }

        let mut flat_replies = Vec::new();
        let mut seen_replies = HashSet::new();
        seen_replies.insert(post_id.to_string());
        let nested_tree = build_unified_replies(
            post_id,
            1,
            &root_post_id,
            &posts,
            &comment_nodes,
            &guard,
            &rc,
            &online_pids,
            &online_rids,
            now_s,
            &project_comment_node,
            &mut seen_replies,
            &mut flat_replies,
        );
        let (mut focal_card, focus_comments) = if let Some(fp) = focus_post {
            (
                project_post_card_with_state(&guard, fp, &rc, &online_pids, &online_rids, now_s),
                json!(fp.comments),
            )
        } else if let Some(ref fwp) = focus_wall_post {
            (
                project_post_card_with_state(&guard, fwp, &rc, &online_pids, &online_rids, now_s),
                json!(fwp.comments),
            )
        } else {
            let fc = focus_comment.unwrap();
            (
                project_comment_node(fc, &root_post_id, nested_tree.clone()),
                json!([]),
            )
        };
        if let Some(obj) = focal_card.as_object_mut() {
            obj.insert("replies".into(), json!(nested_tree));
        }
        Ok(json!({
            "ok": true,
            "focalPostId": post_id,
            "rootPostId": root_post_id,
            "focal": focal_card.clone(),
            "post": focal_card,
            "ancestors": ancestors_rev,
            "replies": flat_replies,
            "comments": focus_comments,
        }))
    }

    pub(super) async fn cmd_feed_search(&self, payload: Value) -> Result<Value, UiError> {
        self.sync_backend_caches().await;
        let query = payload
            .get("query")
            .or_else(|| payload.get("q"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let bare_query = query.trim_start_matches('@');
        let tag_split = bare_query.split_once('#');
        let (local_posts, local_authors, matched_events, matched_messages, matched_convs) =
            if query.is_empty() {
                (Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new())
            } else {
                let guard = self.social.lock().await;
                let mycblob = self.backend.blob_streamer();
                let now_s = spacetime_now_s(&guard);
                let (online_pids, online_rids) = resolve_online_peer_sets(&guard);
                let all = collect_feed_posts_ui(&guard, mycblob);
                let rc = compute_recursive_reply_counts(&all, &guard);
                let matches_text = |s: &str| -> bool {
                    let low = s.to_ascii_lowercase();
                    low.contains(&query) || (!bare_query.is_empty() && low.contains(bare_query))
                };
                let matches_handle_tag = |handle: &str, short_tag: &str| -> bool {
                    if let Some((hp, tp)) = tag_split {
                        !tp.is_empty()
                            && (hp.is_empty() || handle.to_ascii_lowercase().contains(hp))
                            && short_tag.to_ascii_lowercase().starts_with(tp)
                    } else {
                        false
                    }
                };
                let matches_any = |v: &Value, keys: &[&str]| -> bool {
                    keys.iter()
                        .any(|k| v.get(*k).and_then(Value::as_str).is_some_and(matches_text))
                };
                let matches_json_handle_tag = |v: &Value, handle_key: &str, tag_key: &str| -> bool {
                    v.get(handle_key)
                        .and_then(Value::as_str)
                        .zip(v.get(tag_key).and_then(Value::as_str))
                        .is_some_and(|(h, t)| matches_handle_tag(h, t))
                };
                let mp: Vec<Value> = all
                    .iter()
                    .filter(|p| {
                        matches_text(&p.body)
                            || matches_text(&p.handle)
                            || p.display_name.as_deref().is_some_and(matches_text)
                            || matches_handle_tag(&p.handle, &p.short_tag)
                            || p.comments.iter().any(|c| {
                                !c.is_deleted
                                    && (matches_text(&c.body)
                                        || matches_text(&c.author_handle)
                                        || c.author_display_name.as_deref().is_some_and(matches_text)
                                        || matches_handle_tag(&c.author_handle, &c.short_tag))
                            })
                    })
                    .map(|p| {
                        project_post_card_with_state(&guard, p, &rc, &online_pids, &online_rids, now_s)
                    })
                    .collect();
                let contact_rows = join_state_contacts_6nf(&guard);
                let lrid = guard.identity.local_root_id.into_bytes();
                let ma: Vec<Value> = contact_rows
                    .iter()
                    .filter(|row| {
                        let short_tag = short_tag_for_root(&row.root_id);
                        matches_text(&row.handle)
                            || matches_text(&row.display_name)
                            || matches_handle_tag(&row.handle, &short_tag)
                    })
                    .map(|row| {
                        let enr =
                            build_peer_card_enrichment(&guard, mycblob, &contact_rows, row, false);
                        project_contact_row_json(&lrid, row, &guard.ledger, &enr, false)
                    })
                    .collect();
                let me: Vec<Value> =
                    build_gatherings_json_list(&guard, mycblob, &online_pids, &online_rids)
                        .into_iter()
                        .filter(|e| {
                            matches_any(
                                e,
                                &[
                                    "title",
                                    "description",
                                    "publicAreaHint",
                                    "revealedVenue",
                                    "exactVenueAddress",
                                    "venue",
                                ],
                            ) || matches_json_handle_tag(e, "hostHandle", "hostShortTag")
                        })
                        .collect();
                let mm: Vec<Value> = build_all_chat_messages_json(&guard, mycblob, now_s)
                    .into_iter()
                    .filter(|m| {
                        matches_any(m, &["body", "senderHandle", "senderDisplayName"])
                            || matches_json_handle_tag(m, "senderHandle", "senderShortTag")
                    })
                    .collect();
                let (active_convs, archived_convs) =
                    build_split_conversations_json(&guard, mycblob, &online_pids, &online_rids, now_s);
                let mc: Vec<Value> = active_convs
                    .into_iter()
                    .chain(archived_convs)
                    .filter(|c| {
                        matches_any(
                            c,
                            &[
                                "title",
                                "partnerHandle",
                                "lastMessageBody",
                                "lastMessagePreview",
                                "subtitle",
                            ],
                        ) || matches_json_handle_tag(c, "partnerHandle", "partnerShortTag")
                    })
                    .collect();
                (mp, ma, me, mm, mc)
            };
        let dht_extra = if !query.is_empty() {
            if let Ok(Some(dir_q)) = AuthorDirectoryQuery::parse(&query) {
                if let Ok(Some(rec)) = self.backend.dht_lookup_author_record(&dir_q).await {
                    let guard = self.social.lock().await;
                    let rhex = hex::encode(rec.root_id);
                    let edge = get_self_peer_edge(&guard.rel, &rec.root_id);
                    (!is_peer_blocked(&guard.rel, &rec.root_id)
                        && is_dht_author_lease_live(rec.hlc_physical_ms, spacetime_now_ms(&guard))
                        && !local_authors
                            .iter()
                            .any(|a| a["rootId"].as_str() == Some(rhex.as_str())))
                    .then(|| {
                        project_dht_author_json(
                            &rec,
                            is_peer_muted(&guard, &rec.root_id, &rec.handle),
                            edge.follow_state == FOLLOW_STATE_FOLLOWED,
                        )
                    })
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        };
        let authors: Vec<Value> = local_authors.into_iter().chain(dht_extra).collect();
        Ok(json!({
            "ok": true,
            "posts": local_posts,
            "friends": authors.clone(),
            "authors": authors,
            "events": matched_events,
            "messages": matched_messages,
            "conversations": matched_convs,
        }))
    }

    pub(super) async fn cmd_feed_publish(&self, payload: Value) -> Result<Value, UiError> {
        if payload.get("isLocal").and_then(Value::as_bool) == Some(true) {
            return self.cmd_local_post_publish(payload).await;
        }
        self.sync_backend_caches().await;
        let group_id_opt: Option<[u8; 32]> = payload
            .get("groupId")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(parse_bao_root_hex)
            .transpose()?;
        let body = payload
            .get("body")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let ring = parse_ring_to_byte(
            payload
                .get("ring")
                .and_then(Value::as_str)
                .unwrap_or("RING_FRIENDS"),
        );
        let reply_to_id = payload
            .get("parentPostId")
            .or_else(|| payload.get("replyToId"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let (local_rid, now_s, quote_cand) = {
            let g = self.social.lock().await;
            let qc = resolve_shared_post_from_payload(&g, &payload);
            if let Some(src_gid) = qc.as_ref().and_then(|q| q.source_group_id)
                && group_id_opt != Some(src_gid)
            {
                return Err(UiError::InvalidIpcRequest(
                    "Private group posts cannot be quoted or reposted outside their group".into(),
                ));
            }
            if let Some(ref pid) = reply_to_id
                && let Some(parent_gid) = source_group_id_for_entity(&g, &derive_entity_id(pid))
                && group_id_opt != Some(parent_gid)
            {
                return Err(UiError::InvalidIpcRequest(
                    "Replies to a private group post must stay within that group".into(),
                ));
            }
            (g.identity.local_root_id.into_bytes(), spacetime_now_s(&g), qc)
        };
        let media = decode_media_payload(
            self.backend.blob_streamer(),
            &payload,
            false,
            local_rid,
            now_s,
        )?;
        let comp_len = media
            .as_ref()
            .map(|m| compressed_wire_size_ok(&m.bytes))
            .transpose()?
            .unwrap_or(0);
        let media_code = media
            .as_ref()
            .map_or(MEDIA_KIND_NONE, PreparedAttachment::kind_code);
        if !admit_attachment_payload(
            body.len(),
            comp_len,
            quote_cand.is_some(),
            false,
            media_code,
            false,
        ) {
            return Err(UiError::InvalidIpcRequest(
                if body.is_empty() && media.is_none() && quote_cand.is_none() {
                    "post body empty".into()
                } else {
                    "Compressed attachment exceeds 12 MB network limit".into()
                },
            ));
        }

        let eid = random_bytes::<32>()?;
        let post_id = hex::encode(eid);
        let (scope_id, policy, mentions, pfold, custody_targets, extra_direct_peers, reply_parent_eid) = {
            let guard = self.social.lock().await;
            let (scope_id, policy, mut custody, mut extra_direct) = if let Some(gid) = group_id_opt {
                if get_group_anchor(&guard.rel, &gid).is_none()
                    || !is_active_group_member(&guard.rel, &gid, &local_rid)
                {
                    return Err(UiError::InvalidIpcRequest(
                        "You must be an active member of this group to post".into(),
                    ));
                }
                let grp_members: Vec<RootId> = get_active_group_members(&guard.rel, &gid)
                    .into_iter()
                    .map(|m| m.member_root)
                    .filter(|&r| r != local_rid)
                    .map(RootId::from_raw_bytes)
                    .collect();
                (
                    SpacetimeScope::group(&gid, 0),
                    ScopePolicy::ExplicitRatchetMembers,
                    grp_members.clone(),
                    grp_members,
                )
            } else {
                if ring == SCOPE_RING_PUBLIC || ring == SCOPE_RING_FOAF {
                    super::tribunal::enforce_commons_reach_unrestricted(&guard)?;
                }
                (
                    SpacetimeScope::feed(&local_rid, ring),
                    ring_to_scope_policy(ring),
                    Vec::new(),
                    Vec::new(),
                )
            };
            let mentions =
                pin_mentions_with_payload(&guard, self.backend.blob_streamer(), &payload, &body);
            if group_id_opt.is_none() {
                push_ring_authorized_mention_custody(&guard, &mut custody, local_rid, ring, &mentions);
            }
            let mut reply_peid = None;
            if let Some(ref pid) = reply_to_id {
                let peid = derive_entity_id(pid);
                reply_peid = Some(peid);
                if let Some((orig, _)) = get_content_anchor(&guard.rel, &peid) {
                    push_unique_remote_root(&mut custody, local_rid, orig.author_root);
                }
                if let Some(wo) = wall_owner_for_content_target(&guard.rel, &peid) {
                    push_unique_remote_root(&mut custody, local_rid, wo);
                    push_unique_remote_root(&mut extra_direct, local_rid, wo);
                }
            }
            if let Some(ref qc) = quote_cand {
                push_unique_remote_root(&mut custody, local_rid, qc.quote_ref.target_author);
                if let Some(wo) = wall_owner_for_content_target(&guard.rel, &qc.quote_ref.target_id)
                {
                    push_unique_remote_root(&mut custody, local_rid, wo);
                    push_unique_remote_root(&mut extra_direct, local_rid, wo);
                }
            }
            let pfold: [u8; 16] = reply_peid.map_or([0u8; 16], |pe| pe[..16].try_into().unwrap());
            (scope_id, policy, mentions, pfold, custody, extra_direct, reply_peid)
        };

        let media_ref = if let Some(ref att) = media {
            Some(
                self.publish_media_cas_if_needed(
                    scope_id,
                    policy.clone(),
                    custody_targets.clone(),
                    extra_direct_peers.clone(),
                    att,
                )
                .await?,
            )
        } else {
            None
        };
        if let Some(ref qc) = quote_cand {
            self.ensure_quote_fallback_media_in_scope(
                scope_id,
                policy.clone(),
                custody_targets.clone(),
                extra_direct_peers.clone(),
                qc,
            )
            .await?;
        }

        let anchor = ContentAnchor {
            surface: ContentSurface::FeedPost {
                ring,
                reply_to: reply_parent_eid,
                group_id: group_id_opt,
                is_local_island: false,
            },
            body,
            repost_of: quote_cand.as_ref().and_then(|q| q.repost_of_id),
            quote_of: quote_cand.map(|q| q.quote_ref),
            media: media_ref,
            mentions,
            external_id: None,
            pseudonym_seal_cbor: None,
            pseudonym_label: None,
        };
        let wf = build_content_anchor_fact(eid, local_rid, &anchor)?;
        let encoded = encode_rel_wire_fact(&wf)?;
        let _ = self
            .commit_record(
                PutRecordRequest {
                    scope_id: ScopeId::from_raw_bytes(scope_id),
                    entity_id: EntityId::from_raw_bytes(eid),
                    parent_fold: ParentFold::from_raw_bytes(pfold),
                    edit_kind: RecordEditKind::Genesis,
                    policy,
                    payload: OpaqueRecordPayload::from_vec(encoded),
                    custody_targets,
                    extra_direct_peers,
                    custody_ack: CustodyAckTracking::Untracked,
                },
                PersistMode::Immediate,
                false,
            )
            .await?;

        let post_card = {
            let guard = self.social.lock().await;
            let (online_pids, online_rids) = resolve_online_peer_sets(&guard);
            project_single_feed_post_card_by_id(
                &guard,
                self.backend.blob_streamer(),
                &post_id,
                &online_pids,
                &online_rids,
                now_s,
            )
            .unwrap_or_else(|| json!({ "id": post_id }))
        };
        if ring == SCOPE_RING_PUBLIC {
            self.publish_self_dht_author_record().await;
        }
        if let Ok(fp) = serde_json::from_value::<FeedPostJson>(post_card.clone()) {
            emit_wrapped(&self.events_tx, "feed_post", build_feed_post_event_value(&fp));
        }
        Ok(json!({ "ok": true, "post": post_card }))
    }

    pub(super) async fn cmd_feed_edit(&self, payload: Value) -> Result<Value, UiError> {
        self.sync_backend_caches().await;
        let post_id = payload
            .get("postId")
            .or_else(|| payload.get("id"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| UiError::InvalidIpcRequest("missing `postId`".into()))?;
        let new_body = payload
            .get("body")
            .and_then(Value::as_str)
            .map(str::trim)
            .ok_or_else(|| UiError::InvalidIpcRequest("edited post body empty".into()))?;
        let eid = derive_entity_id(post_id);
        let (scope_id, policy, pfold, is_public, wall_owner_opt, custody_targets, extra_direct_peers, encoded) = {
            let guard = self.social.lock().await;
            let lrid = guard.identity.local_root_id.into_bytes();
            let (fact, mut anchor) = get_content_anchor(&guard.rel, &eid)
                .filter(|(_, a)| {
                    matches!(
                        a.surface,
                        ContentSurface::FeedPost { .. }
                            | ContentSurface::Comment { .. }
                            | ContentSurface::WallNote { .. }
                    )
                })
                .ok_or_else(|| UiError::InvalidIpcRequest(format!("post `{post_id}` not found")))?;
            if fact.author_root != lrid {
                return Err(UiError::InvalidIpcRequest(
                    "cannot edit another author's post".into(),
                ));
            }
            if new_body.is_empty() && anchor.media.is_none() && anchor.quote_of.is_none() {
                return Err(UiError::InvalidIpcRequest(
                    "edited post body empty".into(),
                ));
            }
            let env = guard
                .record_envelopes
                .get(&(fact.scope_id, eid))
                .cloned()
                .ok_or_else(|| UiError::InvalidIpcRequest(format!("post `{post_id}` not found")))?;
            anchor.body = new_body.to_string();
            anchor.mentions =
                pin_mentions_with_payload(&guard, self.backend.blob_streamer(), &payload, new_body);
            let is_pub = matches!(anchor.surface, ContentSurface::FeedPost { ring, .. } if ring == SCOPE_RING_PUBLIC);
            let wall_owner_opt = match anchor.surface {
                ContentSurface::WallNote { wall_owner } => Some(wall_owner),
                _ => None,
            };
            let mut custody = Vec::new();
            let mut extra_direct = Vec::new();
            if let Some(wo) = wall_owner_opt {
                push_unique_remote_root(&mut custody, lrid, wo);
                push_unique_remote_root(&mut extra_direct, lrid, wo);
            }
            match anchor.surface {
                ContentSurface::FeedPost { ring: r, group_id: None, is_local_island: false, .. } => {
                    push_ring_authorized_mention_custody(&guard, &mut custody, lrid, r, &anchor.mentions);
                }
                ContentSurface::WallNote { .. } | ContentSurface::Comment { .. } => {
                    push_ring_authorized_mention_custody(
                        &guard,
                        &mut custody,
                        lrid,
                        crate::domain::visibility::SCOPE_RING_FRIENDS,
                        &anchor.mentions,
                    );
                }
                _ => {}
            }
            let wf = build_content_anchor_fact(eid, lrid, &anchor)?;
            (
                fact.scope_id,
                env.policy,
                env.parent_fold,
                is_pub,
                wall_owner_opt,
                custody,
                extra_direct,
                encode_rel_wire_fact(&wf)?,
            )
        };
        let _ = self
            .commit_record(
                PutRecordRequest {
                    scope_id: ScopeId::from_raw_bytes(scope_id),
                    entity_id: EntityId::from_raw_bytes(eid),
                    parent_fold: pfold,
                    edit_kind: RecordEditKind::Edit,
                    policy,
                    payload: OpaqueRecordPayload::from_vec(encoded),
                    custody_targets,
                    extra_direct_peers,
                    custody_ack: CustodyAckTracking::Untracked,
                },
                PersistMode::Immediate,
                false,
            )
            .await?;
        let (post_card, wall_dto_opt) = {
            let guard = self.social.lock().await;
            let mycblob = self.backend.blob_streamer();
            let now_s = spacetime_now_s(&guard);
            let (online_pids, online_rids) = resolve_online_peer_sets(&guard);
            let card = project_single_feed_post_card_by_id(
                &guard,
                mycblob,
                post_id,
                &online_pids,
                &online_rids,
                now_s,
            )
            .unwrap_or_else(|| json!({ "id": post_id, "body": new_body, "isEdited": true }));
            let wall_dto = wall_owner_opt
                .and_then(|wo| project_single_wall_post_by_id(&guard, mycblob, &wo, post_id));
            (card, wall_dto)
        };
        if is_public {
            self.publish_self_dht_author_record().await;
        }
        emit_wrapped(&self.events_tx, "feed_edited", post_card.clone());
        if let Some(wall_dto) = wall_dto_opt {
            emit_wrapped(&self.events_tx, "wall_post_edited", json!(wall_dto));
        }
        Ok(json!({ "ok": true, "post": post_card }))
    }

    pub(super) async fn cmd_feed_delete(&self, payload: Value) -> Result<Value, UiError> {
        self.sync_backend_caches().await;
        let post_id = payload
            .get("postId")
            .or_else(|| payload.get("id"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| UiError::InvalidIpcRequest("missing `postId`".into()))?;
        let eid = derive_entity_id(post_id);
        let (scope_id, policy, pfold, is_public, is_wall_note, custody_targets) = {
            let guard = self.social.lock().await;
            let lrid = guard.identity.local_root_id.into_bytes();
            let (fact, anchor) = get_content_anchor(&guard.rel, &eid)
                .ok_or_else(|| UiError::InvalidIpcRequest(format!("post `{post_id}` not found")))?;
            let (authorized, is_wall, custody) = match anchor.surface {
                ContentSurface::ChatMsg { .. } => {
                    return Err(UiError::InvalidIpcRequest(
                        "use chat_delete for chat messages".into(),
                    ));
                }
                ContentSurface::WallNote { wall_owner } => {
                    let mut c = Vec::new();
                    push_unique_remote_root(&mut c, lrid, wall_owner);
                    push_unique_remote_root(&mut c, lrid, fact.author_root);
                    let ok = authorize_content_tombstone_kernel(
                        CONTENT_SURFACE_WALL_NOTE,
                        u8::from(fact.author_root == lrid),
                        u8::from(wall_owner == lrid),
                    ) == 1;
                    (ok, true, c)
                }
                ContentSurface::FeedPost { .. } | ContentSurface::Comment { .. } => {
                    let ok = authorize_content_tombstone_kernel(
                        CONTENT_SURFACE_FEED_OR_COMMENT,
                        u8::from(fact.author_root == lrid),
                        0,
                    ) == 1;
                    (ok, false, Vec::new())
                }
                ContentSurface::Unknown { .. } => (false, false, Vec::new()),
            };
            if !authorized {
                return Err(UiError::InvalidIpcRequest(
                    "cannot delete another author's post".into(),
                ));
            }
            let env = guard
                .record_envelopes
                .get(&(fact.scope_id, eid))
                .cloned()
                .ok_or_else(|| UiError::InvalidIpcRequest(format!("post `{post_id}` not found")))?;
            let is_pub = matches!(anchor.surface, ContentSurface::FeedPost { ring, .. } if ring == SCOPE_RING_PUBLIC);
            (fact.scope_id, env.policy, env.parent_fold, is_pub, is_wall, custody)
        };
        self.delete_and_apply(
            ScopeId::from_raw_bytes(scope_id),
            EntityId::from_raw_bytes(eid),
            pfold,
            policy,
            custody_targets,
        )
        .await?;
        if is_public {
            self.publish_self_dht_author_record().await;
        }
        emit_wrapped(&self.events_tx, "feed_deleted", json!({ "postId": post_id }));
        if is_wall_note {
            emit_wrapped(
                &self.events_tx,
                "wall_post_deleted",
                json!({ "wallPostId": post_id }),
            );
        }
        Ok(json!({ "ok": true, "postId": post_id }))
    }

    pub(super) async fn cmd_feed_comment(&self, payload: Value) -> Result<Value, UiError> {
        self.sync_backend_caches().await;
        let raw_post_id = payload
            .get("postId")
            .or_else(|| payload.get("id"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let raw_root_id = payload
            .get("rootPostId")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let raw_parent_id = payload
            .get("parentCommentId")
            .or_else(|| payload.get("replyToId"))
            .or_else(|| payload.get("parentPostId"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let body = payload
            .get("body")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let (
            local_rid,
            now_s,
            root_post_eid,
            parent_eid,
            ring,
            root_group_id,
            root_is_local_island,
            group_custody_peers,
            post_author,
            parent_author,
            wall_owner,
        ) = {
            let g = self.social.lock().await;
            let lrid = g.identity.local_root_id.into_bytes();
            let canonicalize_pure_repost = |eid: [u8; 32]| -> [u8; 32] {
                get_content_anchor(&g.rel, &eid)
                    .and_then(|(_, a)| {
                        if a.repost_of.is_some() && a.body.trim().is_empty() {
                            a.repost_of
                        } else {
                            None
                        }
                    })
                    .unwrap_or(eid)
            };
            let (resolved_root_eid, resolved_parent_eid) = if let Some(rp) = raw_root_id {
                let reid = canonicalize_pure_repost(derive_entity_id(rp));
                let peid = raw_parent_id
                    .or(raw_post_id)
                    .map(|s| canonicalize_pure_repost(derive_entity_id(s)))
                    .unwrap_or(reid);
                (reid, peid)
            } else {
                let pid_str = raw_post_id
                    .ok_or_else(|| UiError::InvalidIpcRequest("missing `postId`".into()))?;
                let peid = canonicalize_pure_repost(derive_entity_id(pid_str));
                if let Some((
                    _,
                    ContentAnchor {
                        surface: ContentSurface::Comment { root_post_id, .. },
                        ..
                    },
                )) = get_content_anchor(&g.rel, &peid)
                {
                    let parent = raw_parent_id
                        .map(|s| canonicalize_pure_repost(derive_entity_id(s)))
                        .unwrap_or(peid);
                    (canonicalize_pure_repost(root_post_id), parent)
                } else {
                    let parent = raw_parent_id
                        .map(|s| canonicalize_pure_repost(derive_entity_id(s)))
                        .unwrap_or(peid);
                    (peid, parent)
                }
            };
            let local_board_bytes = ScopeId::local_board().into_bytes();
            let (ring, root_gid, root_local, author) = get_content_anchor(&g.rel, &resolved_root_eid)
                .map(|(f, a)| match a.surface {
                    ContentSurface::FeedPost {
                        ring,
                        group_id,
                        is_local_island,
                        ..
                    } => (
                        ring,
                        group_id,
                        is_local_island || f.scope_id == local_board_bytes,
                        Some(f.author_root),
                    ),
                    _ => (
                        SCOPE_RING_FRIENDS,
                        None,
                        f.scope_id == local_board_bytes,
                        Some(f.author_root),
                    ),
                })
                .unwrap_or((SCOPE_RING_FRIENDS, None, false, None));
            let grp_peers = if let Some(gid) = root_gid {
                if get_group_anchor(&g.rel, &gid).is_none()
                    || !is_active_group_member(&g.rel, &gid, &lrid)
                {
                    return Err(UiError::InvalidIpcRequest(
                        "You must be an active member of this group to comment".into(),
                    ));
                }
                get_active_group_members(&g.rel, &gid)
                    .into_iter()
                    .map(|m| m.member_root)
                    .filter(|&r| r != lrid)
                    .map(RootId::from_raw_bytes)
                    .collect::<Vec<_>>()
            } else {
                if root_local {
                    if !get_self_prefs(&g.rel).local_board_opted_in {
                        return Err(UiError::InvalidIpcRequest(
                            "Turn on the Local board before commenting nearby".into(),
                        ));
                    }
                    super::tribunal::enforce_commons_reach_unrestricted(&g)?;
                }
                Vec::new()
            };
            let parent_author = (resolved_parent_eid != resolved_root_eid)
                .then(|| get_content_anchor(&g.rel, &resolved_parent_eid).map(|(f, _)| f.author_root))
                .flatten();
            let wall_owner = wall_owner_for_content_target(&g.rel, &resolved_root_eid)
                .or_else(|| wall_owner_for_content_target(&g.rel, &resolved_parent_eid));
            (
                lrid,
                spacetime_now_s(&g),
                resolved_root_eid,
                resolved_parent_eid,
                ring,
                root_gid,
                root_local,
                grp_peers,
                author,
                parent_author,
                wall_owner,
            )
        };
        let media = decode_media_payload(
            self.backend.blob_streamer(),
            &payload,
            false,
            local_rid,
            now_s,
        )?;
        let comp_len = media
            .as_ref()
            .map(|m| compressed_wire_size_ok(&m.bytes))
            .transpose()?
            .unwrap_or(0);
        let media_code = media
            .as_ref()
            .map_or(MEDIA_KIND_NONE, PreparedAttachment::kind_code);
        if !admit_attachment_payload(body.len(), comp_len, false, false, media_code, false) {
            return Err(UiError::InvalidIpcRequest(
                if body.is_empty() && media.is_none() {
                    "comment body empty".into()
                } else {
                    "Compressed attachment exceeds 12 MB network limit".into()
                },
            ));
        }

        let eid = random_bytes::<32>()?;
        let (scope_id, policy, mut custody_targets, extra_direct_peers) =
            if let Some(gid) = root_group_id {
                (
                    SpacetimeScope::group(&gid, 0),
                    ScopePolicy::ExplicitRatchetMembers,
                    group_custody_peers.clone(),
                    group_custody_peers,
                )
            } else if root_is_local_island {
                (
                    ScopeId::local_board().into_bytes(),
                    ScopePolicy::ProximityIsland,
                    Vec::new(),
                    Vec::new(),
                )
            } else {
                let mut c = Vec::new();
                let mut e = Vec::new();
                if let Some(pa) = post_author {
                    push_unique_remote_root(&mut c, local_rid, pa);
                }
                if let Some(p_auth) = parent_author {
                    push_unique_remote_root(&mut c, local_rid, p_auth);
                }
                if let Some(wo) = wall_owner {
                    push_unique_remote_root(&mut c, local_rid, wo);
                    push_unique_remote_root(&mut e, local_rid, wo);
                }
                (
                    SpacetimeScope::feed(&local_rid, ring),
                    ring_to_scope_policy(ring),
                    c,
                    e,
                )
            };
        let mentions = {
            let guard = self.social.lock().await;
            let m = pin_mentions_with_payload(&guard, self.backend.blob_streamer(), &payload, &body);
            if root_group_id.is_none() && !root_is_local_island {
                push_ring_authorized_mention_custody(&guard, &mut custody_targets, local_rid, ring, &m);
            }
            m
        };
        let media_ref = if let Some(ref att) = media {
            Some(
                self.publish_media_cas_if_needed(
                    scope_id,
                    policy.clone(),
                    custody_targets.clone(),
                    extra_direct_peers.clone(),
                    att,
                )
                .await?,
            )
        } else {
            None
        };
        let (encoded, pfold) = {
            let anchor = ContentAnchor {
                surface: ContentSurface::Comment {
                    root_post_id: root_post_eid,
                    parent_id: parent_eid,
                },
                body,
                repost_of: None,
                quote_of: None,
                media: media_ref,
                mentions,
                external_id: None,
                pseudonym_seal_cbor: None,
                pseudonym_label: None,
            };
            let wf = build_content_anchor_fact(eid, local_rid, &anchor)?;
            let pfold: [u8; 16] = root_post_eid[..16].try_into().unwrap();
            (encode_rel_wire_fact(&wf)?, pfold)
        };
        let _ = self
            .commit_record(
                PutRecordRequest {
                    scope_id: ScopeId::from_raw_bytes(scope_id),
                    entity_id: EntityId::from_raw_bytes(eid),
                    parent_fold: ParentFold::from_raw_bytes(pfold),
                    edit_kind: RecordEditKind::Genesis,
                    policy,
                    payload: OpaqueRecordPayload::from_vec(encoded),
                    custody_targets,
                    extra_direct_peers,
                    custody_ack: CustodyAckTracking::Untracked,
                },
                PersistMode::Immediate,
                false,
            )
            .await?;
        let dto_json = {
            let guard = self.social.lock().await;
            let mycblob = self.backend.blob_streamer();
            if let Some((fact, anchor)) = get_content_anchor(&guard.rel, &eid) {
                json!(project_comment_dto(
                    &guard,
                    mycblob,
                    fact,
                    &anchor,
                    &root_post_eid,
                    &parent_eid
                ))
            } else {
                json!({ "id": hex::encode(eid) })
            }
        };
        Ok(json!({ "ok": true, "comment": dto_json }))
    }

    pub(super) async fn cmd_feed_repost(&self, payload: Value) -> Result<Value, UiError> {
        self.sync_backend_caches().await;
        let post_id = payload
            .get("postId")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| UiError::InvalidIpcRequest("missing `postId`".into()))?
            .to_string();
        let quote_body = payload
            .get("body")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let ring = parse_ring_to_byte(
            payload
                .get("ring")
                .and_then(Value::as_str)
                .unwrap_or("RING_FRIENDS"),
        );
        let eid = random_bytes::<32>()?;
        let new_id = hex::encode(eid);
        let (
            local_rid,
            scope_id,
            policy,
            custody_targets,
            extra_direct_peers,
            quote_cand,
            mentions,
            now_s,
        ) = {
            let guard = self.social.lock().await;
            if ring == SCOPE_RING_PUBLIC || ring == SCOPE_RING_FOAF {
                super::tribunal::enforce_commons_reach_unrestricted(&guard)?;
            }
            let lrid = guard.identity.local_root_id.into_bytes();
            let now_s = spacetime_now_s(&guard);
            let quote_cand = resolve_shared_post_from_payload(&guard, &payload)
                .or_else(|| resolve_shared_post_by_id(&guard, &post_id));
            if quote_cand
                .as_ref()
                .and_then(|q| q.source_group_id)
                .is_some()
                || source_group_id_for_entity(&guard, &derive_entity_id(&post_id)).is_some()
            {
                return Err(UiError::InvalidIpcRequest(
                    "Private group posts cannot be quoted or reposted outside their group".into(),
                ));
            }
            let mut custody = Vec::new();
            let mut extra_direct = Vec::new();
            if let Some(ref qc) = quote_cand {
                push_unique_remote_root(&mut custody, lrid, qc.quote_ref.target_author);
                if let Some(wo) = wall_owner_for_content_target(&guard.rel, &qc.quote_ref.target_id)
                {
                    push_unique_remote_root(&mut custody, lrid, wo);
                    push_unique_remote_root(&mut extra_direct, lrid, wo);
                }
            } else {
                let tid = derive_entity_id(&post_id);
                if let Some(wo) = wall_owner_for_content_target(&guard.rel, &tid) {
                    push_unique_remote_root(&mut custody, lrid, wo);
                    push_unique_remote_root(&mut extra_direct, lrid, wo);
                }
            }
            let mentions = pin_mentions_with_payload(
                &guard,
                self.backend.blob_streamer(),
                &payload,
                &quote_body,
            );
            push_ring_authorized_mention_custody(&guard, &mut custody, lrid, ring, &mentions);
            (
                lrid,
                SpacetimeScope::feed(&lrid, ring),
                ring_to_scope_policy(ring),
                custody,
                extra_direct,
                quote_cand,
                mentions,
                now_s,
            )
        };
        if let Some(ref qc) = quote_cand {
            self.ensure_quote_fallback_media_in_scope(
                scope_id,
                policy.clone(),
                custody_targets.clone(),
                extra_direct_peers.clone(),
                qc,
            )
            .await?;
        }
        let target_eid = quote_cand
            .as_ref()
            .and_then(|q| q.repost_of_id)
            .unwrap_or_else(|| derive_entity_id(&post_id));
        let anchor = ContentAnchor {
            surface: ContentSurface::FeedPost {
                ring,
                reply_to: None,
                group_id: None,
                is_local_island: false,
            },
            body: quote_body,
            repost_of: Some(target_eid),
            quote_of: quote_cand.map(|q| q.quote_ref),
            media: None,
            mentions,
            external_id: None,
            pseudonym_seal_cbor: None,
            pseudonym_label: None,
        };
        let wf = build_content_anchor_fact(eid, local_rid, &anchor)?;
        let encoded = encode_rel_wire_fact(&wf)?;
        let _ = self
            .commit_record(
                PutRecordRequest {
                    scope_id: ScopeId::from_raw_bytes(scope_id),
                    entity_id: EntityId::from_raw_bytes(eid),
                    parent_fold: ParentFold::zero(),
                    edit_kind: RecordEditKind::Genesis,
                    policy,
                    payload: OpaqueRecordPayload::from_vec(encoded),
                    custody_targets,
                    extra_direct_peers,
                    custody_ack: CustodyAckTracking::Untracked,
                },
                PersistMode::Immediate,
                false,
            )
            .await?;
        let card = {
            let guard = self.social.lock().await;
            let (online_pids, online_rids) = resolve_online_peer_sets(&guard);
            project_single_feed_post_card_by_id(
                &guard,
                self.backend.blob_streamer(),
                &new_id,
                &online_pids,
                &online_rids,
                now_s,
            )
            .unwrap_or_else(|| json!({ "id": new_id }))
        };
        if ring == SCOPE_RING_PUBLIC {
            self.publish_self_dht_author_record().await;
        }
        Ok(json!({ "ok": true, "post": card }))
    }

    pub(super) async fn cmd_feed_unrepost(&self, payload: Value) -> Result<Value, UiError> {
        self.sync_backend_caches().await;
        let orig_id = payload
            .get("postId")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| UiError::InvalidIpcRequest("missing `postId`".into()))?;
        let orig_eid = derive_entity_id(orig_id);
        let mut to_delete: Vec<(ScopeId, EntityId, ParentFold, ScopePolicy, Vec<RootId>)> =
            Vec::new();
        {
            let guard = self.social.lock().await;
            let lrid = guard.identity.local_root_id.into_bytes();
            for fact in guard.rel.attr_facts(ATTR_CONTENT_ANCHOR) {
                if fact.is_tombstone || fact.author_root != lrid {
                    continue;
                }
                let Ok(anchor) = fact.decode_value::<ContentAnchor>() else {
                    continue;
                };
                if matches!(anchor.surface, ContentSurface::FeedPost { .. })
                    && (anchor.repost_of == Some(orig_eid)
                        || (fact.record_id == orig_eid && anchor.repost_of.is_some()))
                {
                    if let Some(env) = guard.record_envelopes.get(&(fact.scope_id, fact.record_id)) {
                        let mut custody = Vec::new();
                        if let Some(repost_target) = anchor.repost_of {
                            if let Some((tf, _)) = get_content_anchor(&guard.rel, &repost_target) {
                                push_unique_remote_root(&mut custody, lrid, tf.author_root);
                            }
                            if let Some(wo) =
                                wall_owner_for_content_target(&guard.rel, &repost_target)
                            {
                                push_unique_remote_root(&mut custody, lrid, wo);
                            }
                        }
                        to_delete.push((
                            ScopeId::from_raw_bytes(fact.scope_id),
                            EntityId::from_raw_bytes(fact.record_id),
                            env.parent_fold,
                            env.policy.clone(),
                            custody,
                        ));
                    }
                }
            }
        }
        for (sid, eid, pfold, policy, custody) in to_delete {
            let _ = self.delete_and_apply(sid, eid, pfold, policy, custody).await;
        }
        Ok(json!({ "ok": true, "postId": orig_id }))
    }

    pub(super) async fn cmd_feed_react(&self, payload: Value) -> Result<Value, UiError> {
        self.sync_backend_caches().await;
        let post_id = payload
            .get("postId")
            .or_else(|| payload.get("id"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| UiError::InvalidIpcRequest("missing `postId`".into()))?
            .to_string();
        let raw_target_eid = derive_entity_id(&post_id);
        let emoji = parse_reaction_emoji(&payload)?;
        let explicit_added = payload.get("added").and_then(Value::as_bool);
        let (target_eid, scope_id, eid, policy, custody_targets, extra_direct_peers, encoded) = {
            let guard = self.social.lock().await;
            let target_eid = get_content_anchor(&guard.rel, &raw_target_eid)
                .and_then(|(_, a)| {
                    if a.repost_of.is_some() && a.body.trim().is_empty() {
                        a.repost_of
                    } else {
                        None
                    }
                })
                .unwrap_or(raw_target_eid);
            let lrid = guard.identity.local_root_id.into_bytes();
            let lhex = hex::encode(lrid);
            let active = explicit_added.unwrap_or_else(|| {
                !reaction_actors_for_target(&guard, &target_eid, false)
                    .get(&emoji)
                    .is_some_and(|s| s.contains(&lhex))
            });
            let local_board_bytes = ScopeId::local_board().into_bytes();
            let (ring, target_gid, target_local, post_author) =
                get_content_anchor(&guard.rel, &target_eid)
                    .map(|(f, a)| match a.surface {
                        ContentSurface::FeedPost {
                            ring,
                            group_id,
                            is_local_island,
                            ..
                        } => (
                            ring,
                            group_id,
                            is_local_island || f.scope_id == local_board_bytes,
                            Some(f.author_root),
                        ),
                        ContentSurface::Comment { root_post_id, .. } => {
                            let (parent_ring, parent_gid, parent_local) =
                                get_content_anchor(&guard.rel, &root_post_id).map_or(
                                    (SCOPE_RING_FRIENDS, None, f.scope_id == local_board_bytes),
                                    |(pf, pa)| match pa.surface {
                                        ContentSurface::FeedPost {
                                            ring,
                                            group_id,
                                            is_local_island,
                                            ..
                                        } => (
                                            ring,
                                            group_id,
                                            is_local_island || pf.scope_id == local_board_bytes,
                                        ),
                                        _ => (
                                            SCOPE_RING_FRIENDS,
                                            None,
                                            pf.scope_id == local_board_bytes,
                                        ),
                                    },
                                );
                            (parent_ring, parent_gid, parent_local, Some(f.author_root))
                        }
                        _ => (
                            SCOPE_RING_FRIENDS,
                            None,
                            f.scope_id == local_board_bytes,
                            Some(f.author_root),
                        ),
                    })
                    .unwrap_or((SCOPE_RING_FRIENDS, None, false, None));
            let (scope_id, policy, custody, extra_direct) = if let Some(gid) = target_gid {
                if get_group_anchor(&guard.rel, &gid).is_none()
                    || !is_active_group_member(&guard.rel, &gid, &lrid)
                {
                    return Err(UiError::InvalidIpcRequest(
                        "You must be an active member of this group to react".into(),
                    ));
                }
                let grp_members: Vec<RootId> = get_active_group_members(&guard.rel, &gid)
                    .into_iter()
                    .map(|m| m.member_root)
                    .filter(|&r| r != lrid)
                    .map(RootId::from_raw_bytes)
                    .collect();
                (
                    SpacetimeScope::group(&gid, 0),
                    ScopePolicy::ExplicitRatchetMembers,
                    grp_members.clone(),
                    grp_members,
                )
            } else if target_local {
                if !get_self_prefs(&guard.rel).local_board_opted_in {
                    return Err(UiError::InvalidIpcRequest(
                        "Turn on the Local board before reacting nearby".into(),
                    ));
                }
                (
                    local_board_bytes,
                    ScopePolicy::ProximityIsland,
                    Vec::new(),
                    Vec::new(),
                )
            } else {
                let mut c = Vec::new();
                let mut e = Vec::new();
                if let Some(pa) = post_author {
                    push_unique_remote_root(&mut c, lrid, pa);
                }
                if let Some(wo) = wall_owner_for_content_target(&guard.rel, &target_eid) {
                    push_unique_remote_root(&mut c, lrid, wo);
                    push_unique_remote_root(&mut e, lrid, wo);
                }
                (
                    SpacetimeScope::feed(&lrid, ring),
                    ring_to_scope_policy(ring),
                    c,
                    e,
                )
            };
            let eid = derive_reaction_record_id(&target_eid, &lrid, &emoji);
            let wf = build_reaction_fact(
                target_eid,
                lrid,
                &ReactionFacet {
                    emoji,
                    is_chat: false,
                    channel_scope: None,
                    active,
                },
            )?;
            (
                target_eid,
                scope_id,
                eid,
                policy,
                custody,
                extra_direct,
                encode_rel_wire_fact(&wf)?,
            )
        };
        let _ = self
            .commit_record(
                PutRecordRequest {
                    scope_id: ScopeId::from_raw_bytes(scope_id),
                    entity_id: EntityId::from_raw_bytes(eid),
                    parent_fold: ParentFold::zero(),
                    edit_kind: RecordEditKind::Edit,
                    policy,
                    payload: OpaqueRecordPayload::from_vec(encoded),
                    custody_targets,
                    extra_direct_peers,
                    custody_ack: CustodyAckTracking::Untracked,
                },
                PersistMode::Immediate,
                false,
            )
            .await?;
        let reactions_json = {
            let guard = self.social.lock().await;
            let lhex = hex::encode(guard.identity.local_root_id.as_bytes());
            let (summary, _, _, _) = compute_reaction_summary(
                &reaction_actors_for_target(&guard, &target_eid, false),
                &lhex,
            );
            json!(summary)
        };
        Ok(json!({ "ok": true, "postId": post_id, "reactions": reactions_json }))
    }

    pub(super) async fn cmd_post_link_mint(&self, payload: Value) -> Result<Value, UiError> {
        self.sync_backend_caches().await;
        let post_id = payload
            .get("postId")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| UiError::InvalidIpcRequest("missing `postId`".into()))?;
        let guard = self.social.lock().await;
        let now_s = spacetime_now_s(&guard);
        let fp = project_single_feed_post_dto_by_id(
            &guard,
            self.backend.blob_streamer(),
            post_id,
            now_s,
        )
        .ok_or_else(|| UiError::InvalidIpcRequest(format!("post `{post_id}` not found")))?;
        let uri = encode_post_capsule_uri(&fp)?;
        Ok(json!({ "ok": true, "uri": uri, "qrSvg": render_qr_svg(uri.as_bytes(), 4)? }))
    }

    pub(super) async fn cmd_post_link_open(&self, payload: Value) -> Result<Value, UiError> {
        let uri = payload
            .get("uri")
            .and_then(Value::as_str)
            .ok_or_else(|| UiError::InvalidIpcRequest("missing `uri`".into()))?;
        let cap: PostLinkCapsule = decode_post_capsule_uri(uri)?;
        Ok(json!({
            "ok": true,
            "post": {
                "id": cap.id,
                "peerId": cap.peer_id,
                "handle": cap.handle,
                "displayName": cap.display_name,
                "timestampUnixS": cap.ts,
                "body": cap.body,
            }
        }))
    }

    pub(super) async fn cmd_wall_post_publish(&self, payload: Value) -> Result<Value, UiError> {
        self.sync_backend_caches().await;
        let target_str = payload
            .get("targetRootId")
            .or_else(|| payload.get("targetPeerId"))
            .or_else(|| payload.get("peerId"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| UiError::InvalidIpcRequest("missing `targetPeerId`".into()))?;
        let body = payload
            .get("body")
            .or_else(|| payload.get("text"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let raw_id = parse_bao_root_hex(target_str)?;
        let (local_rid, now_s, target_root) = {
            let g = self.social.lock().await;
            (
                g.identity.local_root_id.into_bytes(),
                spacetime_now_s(&g),
                resolve_id_to_root(&g, &raw_id),
            )
        };
        let media = decode_media_payload(
            self.backend.blob_streamer(),
            &payload,
            false,
            local_rid,
            now_s,
        )?;
        let comp_len = media
            .as_ref()
            .map(|m| compressed_wire_size_ok(&m.bytes))
            .transpose()?
            .unwrap_or(0);
        let media_code = media
            .as_ref()
            .map_or(MEDIA_KIND_NONE, PreparedAttachment::kind_code);
        if !admit_attachment_payload(body.len(), comp_len, false, false, media_code, false) {
            return Err(UiError::InvalidIpcRequest(
                if body.is_empty() && media.is_none() {
                    "wall note body empty".into()
                } else {
                    "Compressed attachment exceeds 12 MB network limit".into()
                },
            ));
        }
        let eid = random_bytes::<32>()?;
        let wall_id = hex::encode(eid);
        let scope_id = derive_wall_pair_scope(&local_rid, &target_root);
        let typed_scope = ScopeId::from_raw_bytes(scope_id);
        self.ensure_det_scope(
            typed_scope,
            vec![
                RootId::from_raw_bytes(local_rid),
                RootId::from_raw_bytes(target_root),
            ],
        )
        .await;
        let custody_targets = if target_root != local_rid {
            vec![RootId::from_raw_bytes(target_root)]
        } else {
            Vec::new()
        };
        let media_ref = if let Some(ref att) = media {
            Some(
                self.publish_media_cas_if_needed(
                    scope_id,
                    ScopePolicy::AuthorContacts1Hop,
                    custody_targets.clone(),
                    custody_targets.clone(),
                    att,
                )
                .await?,
            )
        } else {
            None
        };
        let encoded = {
            let guard = self.social.lock().await;
            let mentions =
                pin_mentions_with_payload(&guard, self.backend.blob_streamer(), &payload, &body);
            let anchor = ContentAnchor {
                surface: ContentSurface::WallNote {
                    wall_owner: target_root,
                },
                body,
                repost_of: None,
                quote_of: None,
                media: media_ref,
                mentions,
                external_id: None,
                pseudonym_seal_cbor: None,
                pseudonym_label: None,
            };
            let wf = build_content_anchor_fact(eid, local_rid, &anchor)?;
            encode_rel_wire_fact(&wf)?
        };
        let _ = self
            .commit_record(
                PutRecordRequest {
                    scope_id: typed_scope,
                    entity_id: EntityId::from_raw_bytes(eid),
                    parent_fold: ParentFold::from_raw_bytes(target_root[..16].try_into().unwrap()),
                    edit_kind: RecordEditKind::Genesis,
                    policy: ScopePolicy::AuthorContacts1Hop,
                    payload: OpaqueRecordPayload::from_vec(encoded),
                    custody_targets: custody_targets.clone(),
                    extra_direct_peers: custody_targets,
                    custody_ack: CustodyAckTracking::Untracked,
                },
                PersistMode::Immediate,
                false,
            )
            .await?;
        let wall_dto = {
            let guard = self.social.lock().await;
            project_single_wall_post_by_id(
                &guard,
                self.backend.blob_streamer(),
                &target_root,
                &wall_id,
            )
            .ok_or_else(|| UiError::InvalidIpcRequest("wall post missing".into()))?
        };
        emit_wrapped(&self.events_tx, "wall_post_edited", json!(wall_dto));
        Ok(json!({ "ok": true, "wallPost": wall_dto }))
    }

    pub(super) async fn cmd_wall_post_edit(&self, payload: Value) -> Result<Value, UiError> {
        let wall_id = payload
            .get("wallPostId")
            .or_else(|| payload.get("id"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| UiError::InvalidIpcRequest("missing `wallPostId`".into()))?;
        let new_body = payload
            .get("body")
            .and_then(Value::as_str)
            .map(str::trim)
            .ok_or_else(|| UiError::InvalidIpcRequest("wall note body empty".into()))?;
        let eid = derive_entity_id(wall_id);
        let (scope_id, local_rid, target_root, pfold, encoded) = {
            let guard = self.social.lock().await;
            let lrid = guard.identity.local_root_id.into_bytes();
            let (fact, mut anchor) = get_content_anchor(&guard.rel, &eid)
                .filter(|(_, a)| matches!(a.surface, ContentSurface::WallNote { .. }))
                .ok_or_else(|| UiError::InvalidIpcRequest(format!("wall post `{wall_id}` not found")))?;
            if fact.author_root != lrid {
                return Err(UiError::InvalidIpcRequest(
                    "only author can edit wall note".into(),
                ));
            }
            if new_body.is_empty() && anchor.media.is_none() && anchor.quote_of.is_none() {
                return Err(UiError::InvalidIpcRequest(
                    "wall note body empty".into(),
                ));
            }
            let ContentSurface::WallNote { wall_owner } = anchor.surface else {
                unreachable!()
            };
            let env = guard
                .record_envelopes
                .get(&(fact.scope_id, eid))
                .cloned()
                .ok_or_else(|| UiError::InvalidIpcRequest(format!("wall post `{wall_id}` not found")))?;
            anchor.body = new_body.to_string();
            anchor.mentions =
                pin_mentions_with_payload(&guard, self.backend.blob_streamer(), &payload, new_body);
            let wf = build_content_anchor_fact(eid, lrid, &anchor)?;
            (
                fact.scope_id,
                lrid,
                wall_owner,
                env.parent_fold,
                encode_rel_wire_fact(&wf)?,
            )
        };
        let custody_targets = if target_root != local_rid {
            vec![RootId::from_raw_bytes(target_root)]
        } else {
            Vec::new()
        };
        let _ = self
            .commit_record(
                PutRecordRequest {
                    scope_id: ScopeId::from_raw_bytes(scope_id),
                    entity_id: EntityId::from_raw_bytes(eid),
                    parent_fold: pfold,
                    edit_kind: RecordEditKind::Edit,
                    policy: ScopePolicy::AuthorContacts1Hop,
                    payload: OpaqueRecordPayload::from_vec(encoded),
                    custody_targets: custody_targets.clone(),
                    extra_direct_peers: custody_targets,
                    custody_ack: CustodyAckTracking::Untracked,
                },
                PersistMode::Immediate,
                false,
            )
            .await?;
        let wall_dto = {
            let guard = self.social.lock().await;
            project_single_wall_post_by_id(
                &guard,
                self.backend.blob_streamer(),
                &target_root,
                wall_id,
            )
            .ok_or_else(|| UiError::InvalidIpcRequest("wall post missing".into()))?
        };
        emit_wrapped(&self.events_tx, "wall_post_edited", json!(wall_dto));
        Ok(json!({ "ok": true, "wallPost": wall_dto }))
    }

    pub(super) async fn cmd_wall_post_delete(&self, payload: Value) -> Result<Value, UiError> {
        self.sync_backend_caches().await;
        let wall_id = payload
            .get("wallPostId")
            .or_else(|| payload.get("postId"))
            .or_else(|| payload.get("id"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| UiError::InvalidIpcRequest("missing `wallPostId`".into()))?;
        let eid = derive_entity_id(wall_id);
        let (scope_id, policy, pfold, custody_targets) = {
            let guard = self.social.lock().await;
            let lrid = guard.identity.local_root_id.into_bytes();
            let (fact, anchor) = get_content_anchor(&guard.rel, &eid)
                .filter(|(_, a)| matches!(a.surface, ContentSurface::WallNote { .. }))
                .ok_or_else(|| {
                    UiError::InvalidIpcRequest(format!("wall post `{wall_id}` not found"))
                })?;
            let ContentSurface::WallNote { wall_owner } = anchor.surface else {
                unreachable!()
            };
            let authorized = authorize_content_tombstone_kernel(
                CONTENT_SURFACE_WALL_NOTE,
                u8::from(fact.author_root == lrid),
                u8::from(wall_owner == lrid),
            ) == 1;
            if !authorized {
                return Err(UiError::InvalidIpcRequest(
                    "not authorized to delete wall note".into(),
                ));
            }
            let env = guard
                .record_envelopes
                .get(&(fact.scope_id, eid))
                .cloned()
                .ok_or_else(|| {
                    UiError::InvalidIpcRequest(format!("wall post `{wall_id}` not found"))
                })?;
            let mut custody = Vec::new();
            push_unique_remote_root(&mut custody, lrid, wall_owner);
            push_unique_remote_root(&mut custody, lrid, fact.author_root);
            (fact.scope_id, env.policy, env.parent_fold, custody)
        };
        self.delete_and_apply(
            ScopeId::from_raw_bytes(scope_id),
            EntityId::from_raw_bytes(eid),
            pfold,
            policy,
            custody_targets,
        )
        .await?;
        emit_wrapped(&self.events_tx, "feed_deleted", json!({ "postId": wall_id }));
        emit_wrapped(
            &self.events_tx,
            "wall_post_deleted",
            json!({ "wallPostId": wall_id }),
        );
        Ok(json!({ "ok": true, "postId": wall_id, "wallPostId": wall_id }))
    }


    pub(super) async fn cmd_media_upload_scrub(&self, payload: Value) -> Result<Value, UiError> {
        let (bytes, durl_mime) = if let Some(b64) = payload
            .get("dataBase64")
            .or_else(|| payload.get("mediaBase64"))
            .and_then(Value::as_str)
        {
            (
                BASE64_STANDARD
                    .decode(b64.trim())
                    .map_err(|e| UiError::InvalidIpcRequest(format!("base64: {e}")))?,
                None,
            )
        } else if let Some(durl) = payload
            .get("dataUrl")
            .or_else(|| payload.get("mediaDataUrl"))
            .and_then(Value::as_str)
        {
            extract_data_url_bytes(durl)
                .ok_or_else(|| UiError::InvalidIpcRequest("invalid dataUrl".into()))?
        } else {
            return Err(UiError::InvalidIpcRequest("missing media payload".into()));
        };
        let allow_any = payload
            .get("allowAnyFile")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let mime_hint = payload
            .get("mime")
            .or_else(|| payload.get("mediaMime"))
            .or_else(|| payload.get("mimeType"))
            .and_then(Value::as_str)
            .or(durl_mime.as_deref());
        let fname_hint = payload
            .get("filename")
            .or_else(|| payload.get("mediaFilename"))
            .and_then(Value::as_str);
        let (lrid, now_s) = {
            let g = self.social.lock().await;
            (g.identity.local_root_id.into_bytes(), spacetime_now_s(&g))
        };
        check_no_prohibited_audio(&bytes, fname_hint, mime_hint)?;
        let att = prepare_uploaded_attachment(&bytes, fname_hint, mime_hint, allow_any, lrid, now_s)?;
        let fname_typed = AssetFilename::try_from_str(&att.filename)?;
        let mime_typed = MimeType::try_from_str(&att.mime)?;
        let plain_blob = BlobPlaintext::from_slice(&att.bytes);
        let _ = self.backend.put_cas_blob(&mime_typed, &plain_blob);
        let uri = self.backend.put_blob(&fname_typed, &mime_typed, &plain_blob)?;
        Ok(json!({
            "ok": true,
            "mediaUri": uri.as_str(),
            "mediaMime": att.mime,
            "mime": att.mime,
            "mediaKind": att.kind,
            "mediaFilename": att.filename,
            "mediaSizeBytes": att.bytes.len(),
            "animated": att.animated,
            "scrubbedExifCount": att.scrubbed_exif_count,
            "mediaDataUrl": hydrate_data_url_opt(Some(&att.bytes), Some(&att.mime)),
        }))
    }

    pub(super) async fn cmd_mycblob_range_read(&self, payload: Value) -> Result<Value, UiError> {
        let raw_uri = payload
            .get("uri")
            .and_then(Value::as_str)
            .ok_or_else(|| UiError::InvalidIpcRequest("missing `uri`".into()))?;
        let uri = if let Some(rest) = raw_uri.strip_prefix("/mycblob/") {
            format!("mycblob://{rest}")
        } else {
            raw_uri.to_string()
        };
        let resp = self
            .backend
            .blob_streamer()
            .serve_uri(&uri, payload.get("range").and_then(Value::as_str))?;
        Ok(json!({
            "ok": true,
            "status": resp.status.as_u16(),
            "contentType": resp.content_type,
            "contentRange": resp.content_range,
            "dataBase64": BASE64_STANDARD.encode(&resp.body),
        }))
    }


    pub(super) async fn cmd_friend_remove(&self, payload: Value) -> Result<Value, UiError> {
        self.sync_backend_caches().await;
        let raw_id = parse_bao_root_hex(
            payload
                .get("peerId")
                .or_else(|| payload.get("rootId"))
                .and_then(Value::as_str)
                .ok_or_else(|| UiError::InvalidIpcRequest("missing `peerId`".into()))?,
        )?;
        let (lrid, rid, pids, new_edge) = {
            let guard = self.social.lock().await;
            let lrid = guard.identity.local_root_id.into_bytes();
            let rid = resolve_id_to_root(&guard, &raw_id);
            if rid == lrid {
                return Err(UiError::InvalidIpcRequest(
                    "cannot remove local root".into(),
                ));
            }
            let typed_rid = RootId::from_raw_bytes(rid);
            let mut pid_set: BTreeSet<[u8; 32]> = BTreeSet::from([raw_id, rid]);
            if let Some(p) = guard.presence.get(&typed_rid) {
                pid_set.insert(p.primary_device_id.into_bytes());
                pid_set.extend(p.device_ids.iter().map(|d| d.into_bytes()));
            }
            let pids: Vec<[u8; 32]> = pid_set.into_iter().collect();
            let mut edge = get_self_peer_edge(&guard.rel, &rid);
            edge.transition_to_dissolved(pids.iter().copied());
            (lrid, rid, pids, edge)
        };
        self.publish_friendship_state_record(lrid, rid, true, PersistMode::Batched)
            .await?;
        let new_edge = {
            let guard = self.social.lock().await;
            let mut refreshed = new_edge;
            if let Some(wm) = get_self_peer_edge(&guard.rel, &rid).friendship_watermark {
                refreshed.friendship_watermark = Some(wm);
            }
            refreshed
        };
        let wf = build_self_peer_edge_fact(rid, &new_edge)?;
        self.put_self_fact(derive_self_peer_edge_record_id(&rid), wf, false)
            .await?;
        {
            let mut guard = self.social.lock().await;
            let typed_rid = RootId::from_raw_bytes(rid);
            guard.presence.remove(&typed_rid);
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
        emit_wrapped(
            &self.events_tx,
            "contacts_changed",
            json!({ "removedRootId": hex::encode(rid) }),
        );
        Ok(json!({ "ok": true, "removedRootId": hex::encode(rid) }))
    }

    pub(super) async fn cmd_friend_introduce(&self, payload: Value) -> Result<Value, UiError> {
        self.sync_backend_caches().await;
        let a_raw = parse_bao_root_hex(
            payload
                .get("friendAId")
                .or_else(|| payload.get("peerAId"))
                .or_else(|| payload.get("partyAPeerId"))
                .or_else(|| payload.get("peerA"))
                .and_then(Value::as_str)
                .ok_or_else(|| UiError::InvalidIpcRequest("missing `peerAId`".into()))?,
        )?;
        let b_raw = parse_bao_root_hex(
            payload
                .get("friendBId")
                .or_else(|| payload.get("peerBId"))
                .or_else(|| payload.get("partyBPeerId"))
                .or_else(|| payload.get("peerB"))
                .and_then(Value::as_str)
                .ok_or_else(|| UiError::InvalidIpcRequest("missing `peerBId`".into()))?,
        )?;
        let note = payload
            .get("note")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let friend_tickets = self.backend.export_friend_ticket_uris().await;

        let eid = random_bytes::<32>()?;
        let intro_id = hex::encode(eid);
        let (_, intro_scope) = derive_intro_scope(&intro_id);
        let (lrid, a_root, b_root, encoded) = {
            let guard = self.social.lock().await;
            super::tribunal::enforce_social_growth_unrestricted(&guard)?;
            let mycblob = self.backend.blob_streamer();
            let lrid = guard.identity.local_root_id.into_bytes();
            let rows = join_state_contacts_6nf(&guard);
            let find_party = |raw: [u8; 32]| -> Result<([u8; 32], [u8; 32], String, String, String, String), UiError> {
                let row = rows
                    .iter()
                    .find(|r| {
                        r.root_id == raw || r.primary_device_id == raw || r.device_ids.contains(&raw)
                    })
                    .ok_or_else(|| UiError::InvalidIpcRequest("intro party peer not found".into()))?;
                let cpid = row.primary_device_id;
                let crid = row.root_id;
                let proj = resolve_identity_projection(&guard, mycblob, &crid);
                let uri = friend_tickets
                    .iter()
                    .find(|u| {
                        LivePairTicket::decode_uri(u.as_str()).is_ok_and(|t| {
                            let tp = t.peer_id_array();
                            tp == cpid || row.device_ids.contains(&tp)
                        })
                    })
                    .map(|u| u.as_str().to_string())
                    .or_else(|| row.standing_ticket_hint.clone())
                    .unwrap_or_default();
                Ok((crid, cpid, uri, proj.handle, proj.display_name, proj.bio))
            };
            let (a_root, a_peer, a_uri, a_hdl, a_disp, a_bio) = find_party(a_raw)?;
            let (b_root, b_peer, b_uri, b_hdl, b_disp, b_bio) = find_party(b_raw)?;
            if is_peer_blocked(&guard.rel, &a_root) || is_peer_blocked(&guard.rel, &b_root) {
                return Err(UiError::InvalidIpcRequest(
                    "This account is blocked. Unblock in Settings first.".into(),
                ));
            }
            if a_root == b_root || a_root == lrid || b_root == lrid {
                return Err(UiError::InvalidIpcRequest(
                    "introduction requires two distinct non-self friends".into(),
                ));
            }
            let intro = IntroductionFacet {
                introducer_root: lrid,
                party_a_root: a_root,
                party_a_peer: a_peer,
                party_a_ticket_uri: a_uri,
                party_a_handle_hint: a_hdl,
                party_a_display_hint: a_disp,
                party_a_bio_hint: a_bio,
                party_b_root: b_root,
                party_b_peer: b_peer,
                party_b_ticket_uri: b_uri,
                party_b_handle_hint: b_hdl,
                party_b_display_hint: b_disp,
                party_b_bio_hint: b_bio,
                note,
                status_code: INTRO_STATUS_PENDING,
                external_id: None,
            };
            let wf = build_introduction_fact(eid, &intro)?;
            (lrid, a_root, b_root, encode_rel_wire_fact(&wf)?)
        };

        let members = vec![lrid, a_root, b_root];
        let typed_scope = ScopeId::from_raw_bytes(intro_scope);
        let typed_members: Vec<RootId> = members
            .iter()
            .copied()
            .map(RootId::from_raw_bytes)
            .collect();
        self.ensure_det_scope(typed_scope, typed_members).await;
        let custody = vec![
            RootId::from_raw_bytes(a_root),
            RootId::from_raw_bytes(b_root),
        ];
        let _ = self
            .commit_record(
                PutRecordRequest {
                    scope_id: typed_scope,
                    entity_id: EntityId::from_raw_bytes(eid),
                    parent_fold: ParentFold::zero(),
                    edit_kind: RecordEditKind::Genesis,
                    policy: ScopePolicy::ExplicitRoots(members),
                    payload: OpaqueRecordPayload::from_vec(encoded),
                    custody_targets: custody.clone(),
                    extra_direct_peers: custody,
                    custody_ack: CustodyAckTracking::Untracked,
                },
                PersistMode::Immediate,
                false,
            )
            .await?;
        Ok(json!({ "ok": true, "introId": intro_id }))
    }

    pub(super) async fn cmd_introduction_accept(&self, payload: Value) -> Result<Value, UiError> {
        let intro_id = payload
            .get("introId")
            .or_else(|| payload.get("id"))
            .and_then(Value::as_str)
            .ok_or_else(|| UiError::InvalidIpcRequest("missing `introId`".into()))?;
        let (eid, (_, intro_scope)) = (derive_entity_id(intro_id), derive_intro_scope(intro_id));
        let (lrid, introducer_root_id, other_root, uri, encoded, was_dissolved, updated_edge) = {
            let guard = self.social.lock().await;
            let lrid = guard.identity.local_root_id.into_bytes();
            let existing = guard
                .rel
                .get_record(&intro_scope, &eid)
                .filter(|f| !f.is_tombstone && f.attr == ATTR_INTRODUCTION)
                .and_then(|f| f.decode_value::<IntroductionFacet>().ok())
                .ok_or_else(|| {
                    UiError::InvalidIpcRequest(format!("introduction `{intro_id}` not found"))
                })?;
            let (other_root, _other_peer, other_uri, other_handle, other_display, other_bio) =
                if existing.party_a_root == lrid {
                    (
                        existing.party_b_root,
                        existing.party_b_peer,
                        existing.party_b_ticket_uri.clone(),
                        existing.party_b_handle_hint.clone(),
                        existing.party_b_display_hint.clone(),
                        existing.party_b_bio_hint.clone(),
                    )
                } else if existing.party_b_root == lrid {
                    (
                        existing.party_a_root,
                        existing.party_a_peer,
                        existing.party_a_ticket_uri.clone(),
                        existing.party_a_handle_hint.clone(),
                        existing.party_a_display_hint.clone(),
                        existing.party_a_bio_hint.clone(),
                    )
                } else {
                    return Err(UiError::InvalidIpcRequest(
                        "only an introduced party may accept this introduction".into(),
                    ));
                };
            let mut edge = get_self_peer_edge(&guard.rel, &other_root);
            if edge.is_blocked()
                || is_peer_blocked(&guard.rel, &other_root)
                || has_active_inbound_pair_no_contact(&guard.rel, &lrid, &other_root)
            {
                return Err(UiError::InvalidIpcRequest(
                    "This account is blocked. Unblock in Settings first.".into(),
                ));
            }
            let was_dissolved = edge.is_dissolved();
            let _ = edge.transition_to_standing(sanitize_standing_ticket_uri(&other_uri));
            edge.introduced_by_root = Some(existing.introducer_root);
            if edge.handle_hint.is_none() && !other_handle.trim().is_empty() {
                edge.handle_hint = Some(other_handle);
            }
            if edge.display_name_hint.is_none() && !other_display.trim().is_empty() {
                edge.display_name_hint = Some(other_display);
            }
            if edge.bio_hint.is_none() && !other_bio.trim().is_empty() {
                edge.bio_hint = Some(other_bio);
            }

            let mut updated = existing.clone();
            updated.status_code =
                merge_introduction_status(existing.status_code, INTRO_STATUS_ACCEPTED);
            let wf = build_introduction_fact(eid, &updated)?;
            (
                lrid,
                existing.introducer_root,
                other_root,
                other_uri,
                encode_rel_wire_fact(&wf)?,
                was_dissolved,
                edge,
            )
        };
        let edge_wf = build_self_peer_edge_fact(other_root, &updated_edge)?;
        self.put_self_fact(
            derive_self_peer_edge_record_id(&other_root),
            edge_wf,
            false,
        )
        .await?;
        self.push_contact_policy(PersistMode::Immediate).await;
        self.backend
            .promote_peer_to_standing(RootId::from_raw_bytes(other_root))
            .await;

        let mut connect_error: Option<String> = None;
        if !uri.is_empty() {
            match LivePairTicket::decode_uri(&uri) {
                Ok(ticket) => {
                    if let Err(e) = self
                        .backend
                        .connect_pair_ticket(&ticket, PairModeKind::StandingContact)
                        .await
                    {
                        connect_error = Some(e.to_string());
                    }
                }
                Err(e) => {
                    connect_error = Some(e.to_string());
                }
            }
        }
        let pair_scope = SpacetimeScope::pair(&lrid, &other_root);
        let typed_pair_scope = ScopeId::from_raw_bytes(pair_scope);
        self.ensure_det_scope(
            typed_pair_scope,
            vec![
                RootId::from_raw_bytes(lrid),
                RootId::from_raw_bytes(other_root),
            ],
        )
        .await;

        let custody = vec![
            RootId::from_raw_bytes(introducer_root_id),
            RootId::from_raw_bytes(other_root),
        ];
        let _ = self
            .commit_record(
                PutRecordRequest {
                    scope_id: ScopeId::from_raw_bytes(intro_scope),
                    entity_id: EntityId::from_raw_bytes(eid),
                    parent_fold: ParentFold::zero(),
                    edit_kind: RecordEditKind::Edit,
                    policy: ScopePolicy::ExplicitRoots(vec![introducer_root_id, lrid, other_root]),
                    payload: OpaqueRecordPayload::from_vec(encoded),
                    custody_targets: custody.clone(),
                    extra_direct_peers: custody,
                    custody_ack: CustodyAckTracking::Untracked,
                },
                PersistMode::Immediate,
                false,
            )
            .await?;
        if was_dissolved && other_root != lrid {
            let _ = self
                .publish_friendship_state_record(lrid, other_root, false, PersistMode::Batched)
                .await;
        }
        self.sync_backend_caches().await;
        if self.social.lock().await.identity.backup_presence.is_present() {
            let _ = self
                .backend
                .publish_identity_backup(RecoveryRotationPolicy::PreserveExisting)
                .await;
        }
        self.backend.flush_pending_persistence().await;
        emit_wrapped(
            &self.events_tx,
            "feed_updated",
            json!({ "scopeId": hex::encode(intro_scope) }),
        );
        Ok(json!({
            "ok": true,
            "id": intro_id,
            "introId": intro_id,
            "status": "accepted",
            "connected": connect_error.is_none(),
            "connectError": connect_error,
        }))
    }

    pub(super) async fn cmd_introduction_reject(&self, payload: Value) -> Result<Value, UiError> {
        let intro_id = payload
            .get("introId")
            .or_else(|| payload.get("id"))
            .and_then(Value::as_str)
            .ok_or_else(|| UiError::InvalidIpcRequest("missing `introId`".into()))?;
        let (eid, (_, intro_scope)) = (derive_entity_id(intro_id), derive_intro_scope(intro_id));
        let (lrid, introducer_root_id, other_root, other_peer_id, was_soft, updated_edge, encoded) =
        {
            let guard = self.social.lock().await;
            let lrid = guard.identity.local_root_id.into_bytes();
            let existing = guard
                .rel
                .get_record(&intro_scope, &eid)
                .filter(|f| !f.is_tombstone && f.attr == ATTR_INTRODUCTION)
                .and_then(|f| f.decode_value::<IntroductionFacet>().ok())
                .ok_or_else(|| {
                    UiError::InvalidIpcRequest(format!("introduction `{intro_id}` not found"))
                })?;
            let (other_root, other_peer) = if existing.party_a_root == lrid {
                (existing.party_b_root, existing.party_b_peer)
            } else if existing.party_b_root == lrid {
                (existing.party_a_root, existing.party_a_peer)
            } else {
                return Err(UiError::InvalidIpcRequest(
                    "only an introduced party may reject this introduction".into(),
                ));
            };
            let mut updated = existing.clone();
            updated.status_code =
                merge_introduction_status(existing.status_code, INTRO_STATUS_REJECTED);
            let mut edge = get_self_peer_edge(&guard.rel, &other_root);
            let was_soft = edge.is_soft_followed();
            let edge_upd = edge.clear_soft_followed().then_some(edge);
            let wf = build_introduction_fact(eid, &updated)?;
            (
                lrid,
                existing.introducer_root,
                other_root,
                other_peer,
                was_soft,
                edge_upd,
                encode_rel_wire_fact(&wf)?,
            )
        };
        if let Some(edge) = updated_edge {
            let wf = build_self_peer_edge_fact(other_root, &edge)?;
            self.put_self_fact(derive_self_peer_edge_record_id(&other_root), wf, false)
                .await?;
        }
        let custody = vec![
            RootId::from_raw_bytes(introducer_root_id),
            RootId::from_raw_bytes(other_root),
        ];
        let _ = self
            .commit_record(
                PutRecordRequest {
                    scope_id: ScopeId::from_raw_bytes(intro_scope),
                    entity_id: EntityId::from_raw_bytes(eid),
                    parent_fold: ParentFold::zero(),
                    edit_kind: RecordEditKind::Edit,
                    policy: ScopePolicy::ExplicitRoots(vec![introducer_root_id, lrid, other_root]),
                    payload: OpaqueRecordPayload::from_vec(encoded),
                    custody_targets: custody.clone(),
                    extra_direct_peers: custody,
                    custody_ack: CustodyAckTracking::Untracked,
                },
                PersistMode::Immediate,
                false,
            )
            .await?;
        self.sync_backend_caches().await;
        let is_live_soft = self
            .backend
            .presence_snapshot()
            .await
            .get(&RootId::from_raw_bytes(other_root))
            .is_some_and(|p| p.mode.is_soft_bridge());
        if was_soft || is_live_soft {
            let mut to_disconnect = vec![DeviceId::from_raw_bytes(other_peer_id)];
            if other_root != other_peer_id {
                to_disconnect.push(DeviceId::from_raw_bytes(other_root));
            }
            self.backend
                .disconnect_or_purge_peers_with_persist(
                    &to_disconnect,
                    PurgeDisposition::DisconnectOnly,
                    PersistMode::Immediate,
                )
                .await;
        }
        self.push_contact_policy(PersistMode::Immediate).await;
        self.sync_backend_caches().await;
        if self.social.lock().await.identity.backup_presence.is_present() {
            let _ = self
                .backend
                .publish_identity_backup(RecoveryRotationPolicy::PreserveExisting)
                .await;
        }
        self.backend.flush_pending_persistence().await;
        emit_wrapped(
            &self.events_tx,
            "feed_updated",
            json!({ "scopeId": hex::encode(intro_scope) }),
        );
        Ok(json!({ "ok": true, "id": intro_id, "introId": intro_id, "status": "rejected" }))
    }

    pub(super) async fn cmd_author_follow(&self, payload: Value, follow: bool) -> Result<Value, UiError> {
        self.sync_backend_caches().await;
        let key = payload
            .get("rootId")
            .or_else(|| payload.get("peerId"))
            .or_else(|| payload.get("handle"))
            .and_then(Value::as_str)
            .ok_or_else(|| UiError::InvalidIpcRequest("missing author identifier".into()))?;
        let rid_opt = parse_bao_root_hex(key).ok();
        let norm = normalize_handle_key(key);
        let local_live_rid = {
            let guard = self.social.lock().await;
            let rows = join_state_contacts_6nf(&guard);
            rid_opt
                .and_then(|r| {
                    rows.iter()
                        .find(|row| {
                            row.root_id == r
                                || row.primary_device_id == r
                                || row.device_ids.contains(&r)
                        })
                        .map(|row| row.root_id)
                })
                .or_else(|| {
                    (!norm.is_empty()).then(|| {
                        rows.iter()
                            .find(|row| normalize_handle_key(&row.handle) == norm)
                            .map(|row| row.root_id)
                    })?
                })
        };
        let dht_rec_opt = if follow {
            if let Ok(Some(dir_q)) = AuthorDirectoryQuery::parse(key) {
                self.backend
                    .dht_lookup_author_record(&dir_q)
                    .await
                    .ok()
                    .flatten()
            } else {
                None
            }
        } else {
            None
        };
        let dht_avatar_ref = dht_rec_opt.as_ref().and_then(|rec| {
            let (ab, am) = (rec.avatar_bytes.as_deref()?, rec.avatar_mime.as_deref()?);
            let am_typed = MimeType::try_from_str(am).ok()?;
            let (cid_typed, _) = self
                .backend
                .put_cas_blob(&am_typed, &BlobPlaintext::from_slice(ab))
                .ok()?;
            Some(MediaRef {
                cid: Cid(cid_typed.into_bytes()),
                mime: am.to_string(),
                filename: None,
                width: None,
                height: None,
                animated: false,
            })
        });
        let (target_rid, updated_edge) = {
            let guard = self.social.lock().await;
            let mycblob = self.backend.blob_streamer();
            let resolved = local_live_rid
                .or_else(|| rid_opt.map(|r| resolve_id_to_root(&guard, &r)))
                .or_else(|| dht_rec_opt.as_ref().map(|r| r.root_id))
                .or_else(|| {
                    (!norm.is_empty())
                        .then(|| {
                            collect_followed_authors_list(&guard, mycblob)
                                .into_iter()
                                .find(|(_, fa)| normalize_handle_key(&fa.handle) == norm)
                                .map(|(rid, _)| rid)
                        })
                        .flatten()
                })
                .ok_or_else(|| UiError::InvalidIpcRequest(format!("author `{key}` not found")))?;
            let mut edge = get_self_peer_edge(&guard.rel, &resolved);
            if follow {
                edge.follow_state = FOLLOW_STATE_FOLLOWED;
                if let Some(ref rec) = dht_rec_opt {
                    edge.handle_hint = Some(rec.handle.clone());
                    edge.display_name_hint = Some(rec.display_name.clone());
                    edge.bio_hint = Some(rec.bio.clone());
                    if dht_avatar_ref.is_some() {
                        edge.avatar_cid_hint = dht_avatar_ref;
                    }
                } else if edge.handle_hint.is_none()
                    && !guard.presence.contains_key(&RootId::from_raw_bytes(resolved))
                {
                    edge.handle_hint = Some(key.to_string());
                }
            } else {
                edge.follow_state = FOLLOW_STATE_UNFOLLOWED;
            }
            (resolved, edge)
        };
        let wf = build_self_peer_edge_fact(target_rid, &updated_edge)?;
        self.put_self_fact(derive_self_peer_edge_record_id(&target_rid), wf, false)
            .await?;
        if let Some(rec) = dht_rec_opt {
            for cap in rec.public_capsules {
                if let Ok(Some(frec)) = self.backend.ingest_external_capsule(cap).await {
                    let _ = apply_fabric_record_locked(
                        &mut *self.social.lock().await,
                        frec,
                        self.backend.blob_streamer(),
                        false,
                    );
                }
            }
        }
        self.backend.flush_pending_persistence().await;
        Ok(json!({ "ok": true, "rootId": hex::encode(target_rid), "following": follow }))
    }

    pub(super) async fn cmd_account_mute(&self, payload: Value, force: Option<bool>) -> Result<Value, UiError> {
        let id_opt = payload
            .get("rootId")
            .or_else(|| payload.get("peerId"))
            .and_then(Value::as_str)
            .and_then(|s| parse_bao_root_hex(s.trim()).ok());
        if let Some(raw_id) = id_opt {
            let (target_rid, next, edge, prefs_opt) = {
                let guard = self.social.lock().await;
                let target_rid = resolve_id_to_root(&guard, &raw_id);
                let mut edge = get_self_peer_edge(&guard.rel, &target_rid);
                let next = force.unwrap_or(!edge.muted);
                edge.muted = next;
                let proj = resolve_identity_projection(&guard, self.backend.blob_streamer(), &target_rid);
                let h = normalize_handle_key(&proj.handle);
                let prefs_opt = if !next && !h.is_empty() {
                    let mut prefs = get_self_prefs(&guard.rel);
                    if prefs.muted_handles.iter().any(|x| x == &h) {
                        prefs.muted_handles.retain(|x| x != &h);
                        Some(prefs)
                    } else {
                        None
                    }
                } else {
                    None
                };
                (target_rid, next, edge, prefs_opt)
            };
            let wf = build_self_peer_edge_fact(target_rid, &edge)?;
            self.put_self_fact(derive_self_peer_edge_record_id(&target_rid), wf, false)
                .await?;
            if let Some(prefs) = prefs_opt {
                let pwf = build_self_prefs_fact(&prefs)?;
                self.put_self_fact(derive_self_prefs_record_id(), pwf, false)
                    .await?;
            }
            self.backend.flush_pending_persistence().await;
            let root_hex = hex::encode(target_rid);
            emit_wrapped(
                &self.events_tx,
                "account_muted",
                json!({ "rootId": root_hex, "muted": next }),
            );
            return Ok(json!({ "ok": true, "muted": next, "rootId": root_hex }));
        }
        let handle = payload
            .get("handle")
            .or_else(|| payload.get("peerId"))
            .and_then(Value::as_str)
            .ok_or_else(|| UiError::InvalidIpcRequest("missing `rootId` or `handle`".into()))?;
        let norm = normalize_handle_key(handle);
        let (next, prefs, resolved_edge_opt) = {
            let guard = self.social.lock().await;
            let mycblob = self.backend.blob_streamer();
            let mut prefs = get_self_prefs(&guard.rel);
            let currently_muted = prefs.muted_handles.iter().any(|h| h == &norm);
            let next = force.unwrap_or(!currently_muted);
            if next {
                if !currently_muted && !norm.is_empty() {
                    prefs.muted_handles.push(norm.clone());
                }
            } else {
                prefs.muted_handles.retain(|h| h != &norm);
            }
            let matched_rid = (!norm.is_empty()).then(|| {
                join_state_contacts_6nf(&guard)
                    .into_iter()
                    .find(|r| normalize_handle_key(&r.handle) == norm)
                    .map(|r| r.root_id)
                    .or_else(|| {
                        guard
                            .lookup_roots_by_handle_key(&norm)
                            .and_then(|roots| roots.iter().copied().next())
                    })
                    .or_else(|| {
                        all_self_peer_edges(&guard.rel).into_iter().find_map(|(r, _)| {
                            let p = resolve_identity_projection(&guard, mycblob, &r);
                            (normalize_handle_key(&p.handle) == norm).then_some(r)
                        })
                    })
            }).flatten();
            let edge_upd = matched_rid.map(|rid| {
                let mut e = get_self_peer_edge(&guard.rel, &rid);
                e.muted = next;
                (rid, e)
            });
            (next, prefs, edge_upd)
        };
        if let Some((rid, edge)) = resolved_edge_opt {
            let ewf = build_self_peer_edge_fact(rid, &edge)?;
            self.put_self_fact(derive_self_peer_edge_record_id(&rid), ewf, false)
                .await?;
        }
        let pwf = build_self_prefs_fact(&prefs)?;
        self.put_self_fact(derive_self_prefs_record_id(), pwf, true)
            .await?;
        emit_wrapped(
            &self.events_tx,
            "account_muted",
            json!({ "handle": handle, "muted": next }),
        );
        Ok(json!({ "ok": true, "muted": next }))
    }


    pub(super) async fn cmd_exodus_import(&self, payload: Value) -> Result<Value, UiError> {
        let p = match payload
            .get("platform")
            .and_then(Value::as_str)
            .unwrap_or("instagram")
            .to_ascii_lowercase()
            .as_str()
        {
            "instagram" => ExodusPlatform::Instagram,
            "whatsapp" => ExodusPlatform::WhatsApp,
            "facebook" => ExodusPlatform::Facebook,
            "threads" => ExodusPlatform::Threads,
            "mastodon" => ExodusPlatform::Mastodon,
            other => {
                return Err(UiError::InvalidIpcRequest(format!(
                    "unsupported platform `{other}`"
                )));
            }
        };
        let raw = payload
            .get("exportJson")
            .or_else(|| payload.get("data"))
            .and_then(Value::as_str)
            .ok_or_else(|| UiError::InvalidIpcRequest("missing `exportJson`".into()))?;
        let mut importer = ExodusImporter::new();
        match p {
            ExodusPlatform::WhatsApp => {
                let _ = importer.import_whatsapp_txt(raw)?;
            }
            ExodusPlatform::Mastodon => {
                let _ = importer.import_mastodon_outbox_json(raw)?;
            }
            _ => {
                let _ = importer.import_meta_json(raw, p)?;
            }
        }
        let contacts: Vec<String> = importer
            .contacts()
            .iter()
            .map(|c| c.handle.clone())
            .collect();
        let count = contacts.len();
        let prefs = {
            let guard = self.social.lock().await;
            let mut prefs = get_self_prefs(&guard.rel);
            let mut merged: BTreeSet<String> = prefs.exodus_contacts.iter().cloned().collect();
            merged.extend(contacts.iter().map(|h| normalize_social_handle(h)));
            prefs.exodus_contacts = merged.into_iter().collect();
            prefs
        };
        let wf = build_self_prefs_fact(&prefs)?;
        self.put_self_fact(derive_self_prefs_record_id(), wf, true)
            .await?;
        Ok(json!({ "ok": true, "importedContacts": count }))
    }

    pub(super) async fn publish_friendship_state_record(
        &self,
        lrid: [u8; 32],
        other_root: [u8; 32],
        dissolved: bool,
        mode: PersistMode,
    ) -> Result<(), UiError> {
        let typed_lrid = RootId::from_raw_bytes(lrid);
        let typed_other = RootId::from_raw_bytes(other_root);
        let pair_scope = ScopeId::pair(typed_lrid, typed_other);
        self.ensure_det_scope(pair_scope, vec![typed_lrid, typed_other])
            .await;
        let eid = EntityId::from_raw_bytes(derive_friendship_state_record_id(&lrid, &other_root));
        let (min_r, max_r) = sorted_root_pair(lrid, other_root);
        let wf = build_friendship_dissolution_fact(&FriendshipDissolutionFacet {
            initiator_root: lrid,
            target_root: other_root,
            dissolved,
            request_pending: false,
            initiator_display_name: None,
            initiator_handle: None,
            initiator_ticket_uri: None,
        })?;
        let payload = encode_rel_wire_fact(&wf)?;
        let req = PutRecordRequest {
            scope_id: pair_scope,
            entity_id: eid,
            parent_fold: ParentFold::zero(),
            edit_kind: RecordEditKind::Edit,
            policy: ScopePolicy::Pair(min_r, max_r),
            payload: OpaqueRecordPayload::from_vec(payload),
            custody_targets: vec![typed_other],
            extra_direct_peers: vec![typed_other],
            custody_ack: CustodyAckTracking::Tracked,
        };
        let _ = self.commit_record(req, mode, false).await?;
        Ok(())
    }
}
