// SPDX-License-Identifier: AGPL-3.0-or-later
//! PQ TreeKEM Groups & Ambient Local Proximity Board IPC handlers.
//!
//! Strictly acyclic: `ipc::groups -> runtime -> (domain, fabric)`.

#![allow(clippy::too_many_arguments, clippy::type_complexity)]

use std::collections::{BTreeSet, HashSet, VecDeque};
use std::sync::atomic::Ordering;

use mycelium_crypto::composite_sig::{
    mldsa87_ed25519_extract_ed25519_keypair, mldsa87_ed25519_extract_ed25519_vk,
};
use mycelium_crypto::pseudonym::{
    EpochDay, LocalPseudonymSeal, PSEUDONYM_RING_MAX, PseudonymPrincipalId,
    RLN_DEFAULT_BURST_THRESHOLD, RlnBurstWindow, seal_local_pseudonym,
};
use mycelium_data::relational::EDGE_LOCAL_WINDOW;
use mycelium_data::{
    GROUP_INDUCTION_STATUS_ACCEPTED, GROUP_INDUCTION_STATUS_PENDING,
    GROUP_INDUCTION_STATUS_REJECTED, ScopePolicy, authorize_group_induction_transition_kernel,
};
use serde_json::{Value, json};

use crate::domain::contacts_view::is_active_standing_edge;
use crate::domain::conversations::normalize_handle_key;
use crate::domain::social_schema::*;
use crate::domain::visibility::SCOPE_RING_FRIENDS;
use crate::error::UiError;
use crate::fabric::port::PutRecordRequest;
use crate::fabric::types::{
    CasCid, CustodyAckTracking, EntityId, EpochNum, GroupId, KeyImage32, LocalBoardOptIn,
    OpaqueRecordPayload, ParentFold, PersistMode, RecordEditKind, RootId, ScopeId, ScopeTier,
    StewardCosignerCount, StewardCount,
};
use crate::media_webp::{PreparedAttachment, compressed_wire_size_ok};
use crate::mycblob::{MycblobStreamer, parse_bao_root_hex};
use crate::runtime::*;
use crate::verified_client_fsm::within_ipc_tree_walk_bound;
use crate::verified_kernels::{MEDIA_KIND_NONE, admit_attachment_payload};

use super::projections::*;

fn is_standing_friend_for_induction(guard: &SocialState, lrid: &[u8; 32], cand: &[u8; 32]) -> bool {
    if cand == lrid || is_peer_blocked(&guard.rel, cand) {
        return false;
    }
    let edge = get_self_peer_edge(&guard.rel, cand);
    if edge.is_dissolved()
        || edge.is_blocked()
        || edge.is_pending_outbound_invite()
        || edge.is_pending_inbound_invite()
    {
        return false;
    }
    let typed = RootId::from_raw_bytes(*cand);
    let presence_standing = guard
        .presence
        .get(&typed)
        .is_some_and(|p| p.online.is_online() && !p.revocation.is_revoked() && !p.mode.is_soft_bridge());
    is_active_standing_edge(&edge) || presence_standing
}

fn resolve_induction_candidate_root(guard: &SocialState, raw: &str) -> Result<[u8; 32], UiError> {
    let trimmed = raw.trim();
    if let Ok(id) = parse_bao_root_hex(trimmed) {
        return Ok(resolve_id_to_root(guard, &id));
    }
    let norm = normalize_handle_key(trimmed);
    if !norm.is_empty()
        && let Some(row) = join_state_contacts_6nf(guard)
            .into_iter()
            .find(|r| normalize_handle_key(&r.handle) == norm)
    {
        return Ok(row.root_id);
    }
    Err(UiError::InvalidIpcRequest(format!(
        "invalid or unknown member identifier `{trimmed}`"
    )))
}

fn parse_join_policy(val: Option<&Value>, payload: &Value) -> Result<GroupJoinPolicy, UiError> {
    let default_depth = payload
        .get("maxDelegationDepth")
        .and_then(Value::as_u64)
        .map_or(2u8, |d| d.min(8) as u8);
    let Some(v) = val else {
        return Ok(GroupJoinPolicy::StewardInviteOnly);
    };
    if v.is_null() {
        return Ok(GroupJoinPolicy::StewardInviteOnly);
    }
    if let Some(s) = v.as_str() {
        return match s.trim().to_ascii_lowercase().as_str() {
            "" | "steward_invite_only" | "stewardinviteonly" | "invite_only" => {
                Ok(GroupJoinPolicy::StewardInviteOnly)
            }
            "member_vouched" | "membervouched" | "vouched" => Ok(GroupJoinPolicy::MemberVouched {
                max_delegation_depth: default_depth,
            }),
            "local_proximity_open" | "localproximityopen" | "local_open" | "open" => {
                Ok(GroupJoinPolicy::LocalProximityOpen)
            }
            other => Err(UiError::InvalidIpcRequest(format!(
                "unsupported joinPolicy `{other}`"
            ))),
        };
    }
    if let Some(obj) = v.as_object() {
        let kind = obj
            .get("kind")
            .or_else(|| obj.get("type"))
            .and_then(Value::as_str)
            .unwrap_or("steward_invite_only")
            .trim()
            .to_ascii_lowercase();
        let depth = obj
            .get("maxDelegationDepth")
            .or_else(|| obj.get("max_delegation_depth"))
            .and_then(Value::as_u64)
            .map_or(default_depth, |d| d.min(8) as u8);
        return match kind.as_str() {
            "steward_invite_only" | "stewardinviteonly" | "invite_only" => {
                Ok(GroupJoinPolicy::StewardInviteOnly)
            }
            "member_vouched" | "membervouched" | "vouched" => Ok(GroupJoinPolicy::MemberVouched {
                max_delegation_depth: depth,
            }),
            "local_proximity_open" | "localproximityopen" | "local_open" | "open" => {
                Ok(GroupJoinPolicy::LocalProximityOpen)
            }
            other => Err(UiError::InvalidIpcRequest(format!(
                "unsupported joinPolicy `{other}`"
            ))),
        };
    }
    Err(UiError::InvalidIpcRequest("invalid `joinPolicy` format".into()))
}

pub(crate) fn join_policy_to_json(policy: &GroupJoinPolicy) -> Value {
    match policy {
        GroupJoinPolicy::StewardInviteOnly => json!({ "kind": "steward_invite_only" }),
        GroupJoinPolicy::MemberVouched { max_delegation_depth } => json!({
            "kind": "member_vouched",
            "maxDelegationDepth": max_delegation_depth,
        }),
        GroupJoinPolicy::LocalProximityOpen => json!({ "kind": "local_proximity_open" }),
        GroupJoinPolicy::Unknown { .. } => json!({ "kind": "unknown" }),
    }
}

fn collect_vouched_subtree(
    members: &[GroupMemberFacet],
    founder_root: [u8; 32],
    caller_root: [u8; 32],
    seed_root: [u8; 32],
) -> Vec<[u8; 32]> {
    let mut evicted = Vec::new();
    let mut seen = HashSet::new();
    let mut queue = VecDeque::new();
    seen.insert(seed_root);
    queue.push_back(seed_root);
    let mut steps = 0usize;
    while let Some(cur) = queue.pop_front() {
        if !within_ipc_tree_walk_bound(steps, seen.len()) {
            break;
        }
        steps += 1;
        evicted.push(cur);
        for m in members {
            if !within_ipc_tree_walk_bound(steps, seen.len()) {
                break;
            }
            if m.active
                && m.vouched_by_root == cur
                && m.member_root != founder_root
                && m.member_root != caller_root
                && seen.insert(m.member_root)
            {
                queue.push_back(m.member_root);
            }
        }
    }
    evicted
}

pub(crate) fn project_group_summary_dto(
    guard: &SocialState,
    mycblob: &MycblobStreamer,
    group_id: [u8; 32],
    anchor: &GroupAnchor,
) -> Option<Value> {
    let lrid = guard.identity.local_root_id.into_bytes();
    let mut members = get_active_group_members(&guard.rel, &group_id);
    // Ensure founder is represented if the anchor exists and founder wasn't explicitly deactivated.
    let founder_eid = group_member_entity_id(group_id, anchor.founder_root);
    let founder_explicitly_inactive = guard
        .rel
        .first_entity_attr_fact(&founder_eid, ATTR_GROUP_MEMBER)
        .and_then(|f| f.decode_value::<GroupMemberFacet>().ok())
        .is_some_and(|gm| !gm.active);
    if !founder_explicitly_inactive && !members.iter().any(|m| m.member_root == anchor.founder_root) {
        members.push(GroupMemberFacet {
            group_id,
            member_root: anchor.founder_root,
            role: GroupRole::Founder,
            vouched_by_root: anchor.founder_root,
            active: true,
            cap_grant_cbor: Vec::new(),
        });
    }
    let my_role = members
        .iter()
        .find(|m| m.member_root == lrid && m.active)
        .map(|m| m.role.clone())?;
    members.sort_by(|a, b| a.role.cmp(&b.role).then_with(|| a.member_root.cmp(&b.member_root)));

    let member_dtos: Vec<Value> = members
        .iter()
        .map(|m| {
            let proj = resolve_identity_projection(guard, mycblob, &m.member_root);
            let canon = canonical_handle_or_empty(&proj.handle);
            json!({
                "rootId": proj.root_hex,
                "displayName": proj.display_name,
                "handle": proj.handle,
                "canonicalHandle": canon,
                "role": m.role.as_str(),
                "vouchedByRootId": hex::encode(m.vouched_by_root),
            })
        })
        .collect();
    let group_hex = hex::encode(group_id);
    let channel_id = anchor.chat_enabled.then(|| format!("grp:{group_hex}"));
    Some(json!({
        "id": group_hex,
        "title": anchor.title,
        "description": anchor.description,
        "founderRootId": hex::encode(anchor.founder_root),
        "joinPolicy": join_policy_to_json(&anchor.join_policy),
        "chatEnabled": anchor.chat_enabled,
        "myRole": my_role.as_str(),
        "memberCount": member_dtos.len(),
        "members": member_dtos,
        "channelId": channel_id,
    }))
}

pub(crate) fn build_groups_json_list(
    guard: &SocialState,
    mycblob: &MycblobStreamer,
) -> Vec<Value> {
    let mut rows: Vec<(String, Value)> = guard
        .rel
        .attr_facts(ATTR_GROUP_ANCHOR)
        .into_iter()
        .filter_map(|fact| {
            let anchor = fact.decode_value::<GroupAnchor>().ok()?;
            let dto = project_group_summary_dto(guard, mycblob, fact.primary_entity, &anchor)?;
            Some((anchor.title.to_ascii_lowercase(), dto))
        })
        .collect();
    rows.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1["id"].as_str().cmp(&b.1["id"].as_str())));
    rows.into_iter().map(|(_, v)| v).collect()
}

fn parse_group_id_field(payload: &Value) -> Result<[u8; 32], UiError> {
    let raw = payload
        .get("groupId")
        .or_else(|| payload.get("id"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| UiError::InvalidIpcRequest("missing `groupId`".into()))?;
    parse_bao_root_hex(raw)
}

fn parse_member_root_field(payload: &Value) -> Result<[u8; 32], UiError> {
    let raw = payload
        .get("memberRootId")
        .or_else(|| payload.get("memberPeerId"))
        .or_else(|| payload.get("rootId"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| UiError::InvalidIpcRequest("missing `memberRootId`".into()))?;
    parse_bao_root_hex(raw)
}

impl SovereignUiRuntime {
    async fn persist_group_governance_epoch(
        &self,
        group_id: [u8; 32],
        epoch: u64,
        immediate: bool,
    ) -> Result<(), UiError> {
        let prefs_wf_opt = {
            let mut guard = self.social.lock().await;
            let entry = guard.group_governance_epochs.entry(group_id).or_insert(1);
            let merged = (*entry).max(epoch).max(1);
            *entry = merged;
            let mut prefs = get_self_prefs(&guard.rel);
            if prefs.set_governance_epoch_for_group(group_id, merged) {
                Some(build_self_prefs_fact(&prefs)?)
            } else {
                None
            }
        };
        if let Some(prefs_wf) = prefs_wf_opt {
            self.put_self_fact(derive_self_prefs_record_id(), prefs_wf, immediate)
                .await?;
        }
        Ok(())
    }

    async fn project_single_group_json(&self, group_id: [u8; 32]) -> Value {
        let guard = self.social.lock().await;
        get_group_anchor(&guard.rel, &group_id)
            .and_then(|(_, anchor)| {
                project_group_summary_dto(&guard, self.backend.blob_streamer(), group_id, &anchor)
            })
            .unwrap_or_else(|| json!({ "id": hex::encode(group_id) }))
    }

    async fn sync_group_channel_meta(
        &self,
        group_id: [u8; 32],
        title: String,
        member_roots: Vec<[u8; 32]>,
        custody_targets: Vec<RootId>,
    ) -> Result<(), UiError> {
        let group_scope = ScopeId::from_group_id(GroupId(group_id), ScopeTier::ZERO).into_bytes();
        let ch_id = format!("grp:{}", hex::encode(group_id));
        let meta = ChannelMetaFacet {
            channel_id: ch_id,
            kind: ChannelKind::Group(group_id),
            title: Some(title),
            member_roots,
        };
        let wf = build_channel_meta_fact(group_scope, &meta)?;
        let encoded = encode_rel_wire_fact(&wf)?;
        let _ = self
            .commit_record(
                PutRecordRequest {
                    scope_id: ScopeId::from_raw_bytes(group_scope),
                    entity_id: EntityId::from_raw_bytes(derive_channel_meta_record_id(&group_scope)),
                    parent_fold: ParentFold::zero(),
                    edit_kind: RecordEditKind::Edit,
                    policy: ScopePolicy::ExplicitRatchetMembers,
                    payload: OpaqueRecordPayload::from_vec(encoded),
                    custody_targets,
                    extra_direct_peers: Vec::new(),
                    custody_ack: CustodyAckTracking::Untracked,
                },
                PersistMode::Batched,
                false,
            )
            .await?;
        Ok(())
    }

    pub(super) async fn cmd_group_create(&self, payload: Value) -> Result<Value, UiError> {
        self.sync_backend_caches().await;
        let title = payload
            .get("title")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| UiError::InvalidIpcRequest("missing `title`".into()))?
            .to_string();
        let description = payload
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let join_policy = parse_join_policy(payload.get("joinPolicy"), &payload)?;
        let chat_enabled = payload
            .get("chatEnabled")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let raw_members: Vec<[u8; 32]> = payload
            .get("memberRoots")
            .or_else(|| payload.get("memberPeerIds"))
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .filter_map(|s| parse_bao_root_hex(s).ok())
                    .collect()
            })
            .unwrap_or_default();

        let group_id = random_bytes::<32>()?;
        let group_scope = ScopeId::from_group_id(GroupId(group_id), ScopeTier::ZERO);
        let max_depth = match join_policy {
            GroupJoinPolicy::MemberVouched {
                max_delegation_depth,
            } => max_delegation_depth,
            _ => 0,
        };

        let (lrid, now_s, initial_invitees, rvk, sk_bytes) = {
            let guard = self.social.lock().await;
            let lrid = guard.identity.local_root_id.into_bytes();
            let now_s = spacetime_now_s(&guard);
            let mut invitees = BTreeSet::new();
            for raw in raw_members {
                let res = resolve_id_to_root(&guard, &raw);
                if res != lrid && is_standing_friend_for_induction(&guard, &lrid, &res) {
                    invitees.insert(res);
                }
            }
            (
                lrid,
                now_s,
                invitees.into_iter().collect::<Vec<_>>(),
                guard.identity.suite03_vk.as_bytes().to_vec(),
                guard.identity.suite03_sk.as_bytes().to_vec(),
            )
        };

        let typed_founder = RootId::from_raw_bytes(lrid);
        self.backend
            .ensure_explicit_ratchet_scope(group_scope, vec![typed_founder], Vec::new())
            .await?;

        let founder_grant_cbor = issue_group_cap_grant_cbor(
            lrid,
            group_id,
            lrid,
            lrid,
            max_depth,
            now_s + 365 * 86_400,
            &sk_bytes,
        )?;
        let self_auth = SelfScopeAuth {
            local_cap_proof_cbor: None,
            cap_grants_cbor: vec![founder_grant_cbor.clone()],
            signer_certs: vec![(lrid, rvk)],
            tier1_secret: None,
            is_group: true,
            checkin_seed: None,
        };
        let self_auth_wf = build_self_scope_auth_fact(group_id, &self_auth)?;
        self.put_self_fact(derive_self_scope_auth_record_id(&group_id), self_auth_wf, false)
            .await?;

        let anchor = GroupAnchor {
            founder_root: lrid,
            title: title.clone(),
            description: description.clone(),
            avatar: None,
            banner: None,
            join_policy,
            chat_enabled,
        };
        let anchor_wf = build_group_anchor_fact(group_id, &anchor)?;
        let anchor_enc = encode_rel_wire_fact(&anchor_wf)?;
        let _ = self
            .commit_record(
                PutRecordRequest {
                    scope_id: group_scope,
                    entity_id: EntityId::from_raw_bytes(group_id),
                    parent_fold: ParentFold::zero(),
                    edit_kind: RecordEditKind::Genesis,
                    policy: ScopePolicy::ExplicitRatchetMembers,
                    payload: OpaqueRecordPayload::from_vec(anchor_enc),
                    custody_targets: Vec::new(),
                    extra_direct_peers: Vec::new(),
                    custody_ack: CustodyAckTracking::Untracked,
                },
                PersistMode::Batched,
                false,
            )
            .await?;

        let founder_facet = GroupMemberFacet {
            group_id,
            member_root: lrid,
            role: GroupRole::Founder,
            vouched_by_root: lrid,
            active: true,
            cap_grant_cbor: founder_grant_cbor,
        };
        let gm_wf = build_group_member_fact(&founder_facet)?;
        let gm_enc = encode_rel_wire_fact(&gm_wf)?;
        let _ = self
            .commit_record(
                PutRecordRequest {
                    scope_id: group_scope,
                    entity_id: EntityId::from_raw_bytes(group_member_entity_id(group_id, lrid)),
                    parent_fold: ParentFold::zero(),
                    edit_kind: RecordEditKind::Genesis,
                    policy: ScopePolicy::ExplicitRatchetMembers,
                    payload: OpaqueRecordPayload::from_vec(gm_enc),
                    custody_targets: Vec::new(),
                    extra_direct_peers: Vec::new(),
                    custody_ack: CustodyAckTracking::Untracked,
                },
                PersistMode::Batched,
                false,
            )
            .await?;

        if chat_enabled {
            self.sync_group_channel_meta(group_id, title.clone(), vec![lrid], Vec::new())
                .await?;
        }
        let create_ep = self.backend.current_scope_epoch(group_scope).await.get().max(1);
        self.persist_group_governance_epoch(group_id, create_ep, false)
            .await?;

        // Zero grace period: emit pairwise GroupInductionFacet offers for each valid standing friend.
        let mut pending_induction_ids: Vec<String> = Vec::new();
        for cand_root in initial_invitees {
            let induction_id = random_bytes::<32>()?;
            let typed_cand = RootId::from_raw_bytes(cand_root);
            let pair_scope = ScopeId::pair(typed_founder, typed_cand);
            self.ensure_det_scope(pair_scope, vec![typed_founder, typed_cand])
                .await;
            let (min_r, max_r) = sorted_root_pair(lrid, cand_root);
            let ind_facet = GroupInductionFacet {
                induction_id,
                group_id,
                group_title_hint: title.clone(),
                group_description_hint: description.clone(),
                inductor_root: lrid,
                candidate_root: cand_root,
                role: GroupRole::Member,
                note: String::new(),
                status_code: GROUP_INDUCTION_STATUS_PENDING,
            };
            let ind_wf = build_group_induction_fact(&ind_facet)?;
            let ind_enc = encode_rel_wire_fact(&ind_wf)?;
            let _ = self
                .commit_record(
                    PutRecordRequest {
                        scope_id: pair_scope,
                        entity_id: EntityId::from_raw_bytes(derive_group_induction_record_id(
                            &induction_id,
                        )),
                        parent_fold: ParentFold::zero(),
                        edit_kind: RecordEditKind::Genesis,
                        policy: ScopePolicy::Pair(min_r, max_r),
                        payload: OpaqueRecordPayload::from_vec(ind_enc),
                        custody_targets: vec![typed_cand],
                        extra_direct_peers: vec![typed_cand],
                        custody_ack: CustodyAckTracking::Tracked,
                    },
                    PersistMode::Batched,
                    false,
                )
                .await?;
            pending_induction_ids.push(hex::encode(induction_id));
        }

        self.backend.flush_pending_persistence().await;

        let group_dto = self.project_single_group_json(group_id).await;
        emit_wrapped(&self.events_tx, "groups_updated", json!({ "group": group_dto }));
        emit_wrapped(&self.events_tx, "feed_updated", json!({ "source": "group_create" }));
        Ok(json!({
            "ok": true,
            "group": group_dto,
            "pendingInductionIds": pending_induction_ids,
        }))
    }

    pub(super) async fn cmd_group_update(&self, payload: Value) -> Result<Value, UiError> {
        self.sync_backend_caches().await;
        let group_id = parse_group_id_field(&payload)?;
        let group_scope = ScopeId::from_group_id(GroupId(group_id), ScopeTier::ZERO);

        let (mut anchor, active_roots, lrid) = {
            let guard = self.social.lock().await;
            let lrid = guard.identity.local_root_id.into_bytes();
            let (_, anchor) = get_group_anchor(&guard.rel, &group_id)
                .ok_or_else(|| UiError::InvalidIpcRequest("Group not found".into()))?;
            let role = get_group_member_role(&guard.rel, &group_id, &lrid)
                .ok_or_else(|| UiError::InvalidIpcRequest("Not a member of this group".into()))?;
            if !role.is_steward_or_founder() {
                return Err(UiError::InvalidIpcRequest(
                    "Only a group founder or admin can update group settings".into(),
                ));
            }
            let active_roots: Vec<[u8; 32]> = get_active_group_members(&guard.rel, &group_id)
                .into_iter()
                .map(|m| m.member_root)
                .collect();
            (anchor, active_roots, lrid)
        };

        if let Some(t) = payload.get("title").and_then(Value::as_str) {
            let trimmed = t.trim();
            if trimmed.is_empty() {
                return Err(UiError::InvalidIpcRequest("Group title cannot be empty".into()));
            }
            anchor.title = trimmed.to_string();
        }
        if let Some(d) = payload.get("description").and_then(Value::as_str) {
            anchor.description = d.trim().to_string();
        }
        if payload.get("joinPolicy").is_some() {
            anchor.join_policy = parse_join_policy(payload.get("joinPolicy"), &payload)?;
        }
        if let Some(ce) = payload.get("chatEnabled").and_then(Value::as_bool) {
            anchor.chat_enabled = ce;
        }

        let custody_targets: Vec<RootId> = active_roots
            .iter()
            .copied()
            .filter(|&r| r != lrid)
            .map(RootId::from_raw_bytes)
            .collect();
        let wf = build_group_anchor_fact(group_id, &anchor)?;
        let enc = encode_rel_wire_fact(&wf)?;
        let _ = self
            .commit_record(
                PutRecordRequest {
                    scope_id: group_scope,
                    entity_id: EntityId::from_raw_bytes(group_id),
                    parent_fold: ParentFold::zero(),
                    edit_kind: RecordEditKind::Edit,
                    policy: ScopePolicy::ExplicitRatchetMembers,
                    payload: OpaqueRecordPayload::from_vec(enc),
                    custody_targets: custody_targets.clone(),
                    extra_direct_peers: custody_targets.clone(),
                    custody_ack: CustodyAckTracking::Untracked,
                },
                PersistMode::Immediate,
                false,
            )
            .await?;

        if anchor.chat_enabled {
            self.sync_group_channel_meta(
                group_id,
                anchor.title.clone(),
                active_roots,
                custody_targets,
            )
            .await?;
            self.backend.flush_pending_persistence().await;
        }
        let group_dto = self.project_single_group_json(group_id).await;
        emit_wrapped(&self.events_tx, "groups_updated", json!({ "group": group_dto }));
        Ok(json!({ "ok": true, "group": group_dto }))
    }

    pub(super) async fn cmd_group_member_induct(&self, payload: Value) -> Result<Value, UiError> {
        self.sync_backend_caches().await;
        let group_id = parse_group_id_field(&payload)?;
        let raw_target_str = req_str(
            &payload,
            &["memberRootId", "targetRootId", "peerId", "memberPeerId", "rootId"],
            "missing `memberRootId`",
        )?;
        let requested_role = match payload.get("role").and_then(Value::as_str) {
            Some(r) => GroupRole::parse(r)?,
            None => GroupRole::Member,
        };
        if matches!(requested_role, GroupRole::Founder | GroupRole::Unknown { .. }) {
            return Err(UiError::InvalidIpcRequest(
                "Cannot assign Founder role via invite".into(),
            ));
        }
        let note = payload
            .get("note")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();

        let (lrid, candidate_root, anchor) = {
            let guard = self.social.lock().await;
            super::tribunal::enforce_social_growth_unrestricted(&guard)?;
            let lrid = guard.identity.local_root_id.into_bytes();
            let candidate_root = resolve_induction_candidate_root(&guard, raw_target_str)?;
            let (_, anchor) = get_group_anchor(&guard.rel, &group_id)
                .ok_or_else(|| UiError::InvalidIpcRequest("Group not found".into()))?;
            if matches!(anchor.join_policy, GroupJoinPolicy::MemberVouched { .. })
                && active_reach_restriction_for_root(&guard, &candidate_root).0 >= 2
            {
                return Err(UiError::InvalidIpcRequest(
                    "Group invitations are restricted for this account.".into(),
                ));
            }
            let members = get_active_group_members(&guard.rel, &group_id);
            let caller_role = get_group_member_role(&guard.rel, &group_id, &lrid)
                .ok_or_else(|| UiError::InvalidIpcRequest("Not a member of this group".into()))?;
            let inductor_authorized = if requested_role == GroupRole::Steward {
                caller_role.is_steward_or_founder()
            } else {
                can_member_invite_or_vouch(&anchor, &members, lrid, caller_role)
            };
            let is_standing_friend =
                is_standing_friend_for_induction(&guard, &lrid, &candidate_root);
            let not_blocked = !is_peer_blocked(&guard.rel, &candidate_root)
                && !has_active_inbound_pair_no_contact(&guard.rel, &lrid, &candidate_root)
                && !guard
                    .presence
                    .get(&RootId::from_raw_bytes(candidate_root))
                    .is_some_and(|p| p.revocation.is_revoked());
            let already_active = is_active_group_member(&guard.rel, &group_id, &candidate_root);
            let (allowed, _admit_now) = authorize_group_induction_transition_kernel(
                false,
                0,
                GROUP_INDUCTION_STATUS_PENDING,
                true,
                false,
                inductor_authorized,
                is_standing_friend,
                not_blocked,
                already_active,
            );
            if !allowed {
                let msg = if already_active {
                    "User is already an active member of this group"
                } else if !not_blocked {
                    "This account is blocked. Unblock in Settings first."
                } else if !is_standing_friend {
                    "You can only invite friends into a group"
                } else {
                    "You do not have permission to invite members into this group"
                };
                return Err(UiError::InvalidIpcRequest(msg.into()));
            }
            (lrid, candidate_root, anchor)
        };

        let induction_id = random_bytes::<32>()?;
        let typed_lrid = RootId::from_raw_bytes(lrid);
        let typed_cand = RootId::from_raw_bytes(candidate_root);
        let pair_scope = ScopeId::pair(typed_lrid, typed_cand);
        self.ensure_det_scope(pair_scope, vec![typed_lrid, typed_cand])
            .await;
        let (min_r, max_r) = sorted_root_pair(lrid, candidate_root);
        let facet = GroupInductionFacet {
            induction_id,
            group_id,
            group_title_hint: anchor.title,
            group_description_hint: anchor.description,
            inductor_root: lrid,
            candidate_root,
            role: requested_role,
            note,
            status_code: GROUP_INDUCTION_STATUS_PENDING,
        };
        let wf = build_group_induction_fact(&facet)?;
        let enc = encode_rel_wire_fact(&wf)?;
        let _ = self
            .commit_record(
                PutRecordRequest {
                    scope_id: pair_scope,
                    entity_id: EntityId::from_raw_bytes(derive_group_induction_record_id(
                        &induction_id,
                    )),
                    parent_fold: ParentFold::zero(),
                    edit_kind: RecordEditKind::Genesis,
                    policy: ScopePolicy::Pair(min_r, max_r),
                    payload: OpaqueRecordPayload::from_vec(enc),
                    custody_targets: vec![typed_cand],
                    extra_direct_peers: vec![typed_cand],
                    custody_ack: CustodyAckTracking::Tracked,
                },
                PersistMode::Immediate,
                false,
            )
            .await?;
        self.backend.flush_pending_persistence().await;
        let ind_hex = hex::encode(induction_id);
        let group_hex = hex::encode(group_id);
        let cand_hex = hex::encode(candidate_root);
        emit_wrapped(
            &self.events_tx,
            "groups_updated",
            json!({
                "inductionId": ind_hex,
                "groupId": group_hex,
                "candidateRootId": cand_hex,
            }),
        );
        Ok(json!({
            "ok": true,
            "status": "induction_sent",
            "inductionId": ind_hex,
            "groupId": group_hex,
            "candidateRootId": cand_hex,
        }))
    }

    async fn respond_to_group_induction(
        &self,
        payload: Value,
        accept: bool,
    ) -> Result<Value, UiError> {
        self.sync_backend_caches().await;
        let req_ind_id = opt_hex32(&payload, &["inductionId", "id"])?;
        let req_group_id = opt_hex32(&payload, &["groupId"])?;
        if req_ind_id.is_none() && req_group_id.is_none() {
            return Err(UiError::InvalidIpcRequest(
                "missing `inductionId` or `groupId`".into(),
            ));
        }
        let next_status = if accept {
            GROUP_INDUCTION_STATUS_ACCEPTED
        } else {
            GROUP_INDUCTION_STATUS_REJECTED
        };

        let (lrid, updated_facet) = {
            let guard = self.social.lock().await;
            let lrid = guard.identity.local_root_id.into_bytes();
            let mut matched: Option<((u64, u32), GroupInductionFacet)> = None;
            for fact in guard.rel.attr_facts(ATTR_GROUP_INDUCTION) {
                if fact.is_tombstone {
                    continue;
                }
                let Ok(ind) = fact.decode_value::<GroupInductionFacet>() else {
                    continue;
                };
                let is_match = if let Some(iid) = req_ind_id {
                    ind.induction_id == iid
                        || fact.record_id == derive_group_induction_record_id(&iid)
                } else if let Some(gid) = req_group_id {
                    ind.group_id == gid
                        && ind.candidate_root == lrid
                        && ind.status_code == GROUP_INDUCTION_STATUS_PENDING
                } else {
                    false
                };
                if is_match {
                    let h = (fact.hlc_ms, fact.hlc_logical);
                    if matched.as_ref().is_none_or(|(prev, _)| h >= *prev) {
                        matched = Some((h, ind));
                    }
                }
            }
            let (_, mut cur) = matched.ok_or_else(|| {
                UiError::InvalidIpcRequest("Pending group invite not found".into())
            })?;
            let not_blocked = !is_peer_blocked(&guard.rel, &cur.inductor_root)
                && !has_active_inbound_pair_no_contact(&guard.rel, &lrid, &cur.inductor_root);
            let (allowed, _admit_now) = authorize_group_induction_transition_kernel(
                true,
                cur.status_code,
                next_status,
                cur.inductor_root == lrid,
                cur.candidate_root == lrid,
                false,
                false,
                not_blocked,
                false,
            );
            if !allowed {
                return Err(UiError::InvalidIpcRequest(
                    if cur.candidate_root != lrid {
                        "Only the invited person can respond to a group invite".into()
                    } else if !not_blocked {
                        "This account is blocked. Unblock in Settings first.".into()
                    } else {
                        "This group invite is no longer pending".into()
                    },
                ));
            }
            cur.status_code = next_status;
            (lrid, cur)
        };

        let typed_lrid = RootId::from_raw_bytes(lrid);
        let typed_inductor = RootId::from_raw_bytes(updated_facet.inductor_root);
        let pair_scope = ScopeId::pair(typed_inductor, typed_lrid);
        self.ensure_det_scope(pair_scope, vec![typed_inductor, typed_lrid])
            .await;
        let (min_r, max_r) = sorted_root_pair(updated_facet.inductor_root, lrid);
        let wf = build_group_induction_fact(&updated_facet)?;
        let enc = encode_rel_wire_fact(&wf)?;
        let _ = self
            .commit_record(
                PutRecordRequest {
                    scope_id: pair_scope,
                    entity_id: EntityId::from_raw_bytes(derive_group_induction_record_id(
                        &updated_facet.induction_id,
                    )),
                    parent_fold: ParentFold::zero(),
                    edit_kind: RecordEditKind::Edit,
                    policy: ScopePolicy::Pair(min_r, max_r),
                    payload: OpaqueRecordPayload::from_vec(enc),
                    custody_targets: vec![typed_inductor],
                    extra_direct_peers: vec![typed_inductor],
                    custody_ack: CustodyAckTracking::Tracked,
                },
                PersistMode::Immediate,
                false,
            )
            .await?;
        self.backend.flush_pending_persistence().await;
        let status_str = if accept { "accepted" } else { "declined" };
        let ind_hex = hex::encode(updated_facet.induction_id);
        let group_hex = hex::encode(updated_facet.group_id);
        emit_wrapped(
            &self.events_tx,
            "feed_updated",
            json!({
                "source": if accept { "group_induction_accept" } else { "group_induction_decline" },
                "groupId": group_hex,
            }),
        );
        emit_wrapped(
            &self.events_tx,
            "groups_updated",
            json!({
                "inductionId": ind_hex,
                "groupId": group_hex,
                "status": status_str,
            }),
        );
        Ok(json!({
            "ok": true,
            "status": status_str,
            "inductionId": ind_hex,
            "groupId": group_hex,
        }))
    }

    pub(super) async fn cmd_group_induction_accept(&self, payload: Value) -> Result<Value, UiError> {
        self.respond_to_group_induction(payload, true).await
    }

    pub(super) async fn cmd_group_induction_decline(&self, payload: Value) -> Result<Value, UiError> {
        self.respond_to_group_induction(payload, false).await
    }

    pub(super) async fn cmd_group_member_remove(&self, payload: Value) -> Result<Value, UiError> {
        self.sync_backend_caches().await;
        let group_id = parse_group_id_field(&payload)?;
        let raw_target = parse_member_root_field(&payload)?;
        let evict_subtree = payload
            .get("evictSubtree")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        let (lrid, anchor, members, evicted_roots, remaining_roots) = {
            let guard = self.social.lock().await;
            let lrid = guard.identity.local_root_id.into_bytes();
            let target_root = resolve_id_to_root(&guard, &raw_target);
            let (_, anchor) = get_group_anchor(&guard.rel, &group_id)
                .ok_or_else(|| UiError::InvalidIpcRequest("Group not found".into()))?;
            let caller_role = get_group_member_role(&guard.rel, &group_id, &lrid)
                .ok_or_else(|| UiError::InvalidIpcRequest("Not a member of this group".into()))?;
            if !caller_role.is_steward_or_founder() {
                return Err(UiError::InvalidIpcRequest(
                    "Only founders or admins can remove members".into(),
                ));
            }
            if target_root == anchor.founder_root {
                return Err(UiError::InvalidIpcRequest(
                    "The group founder cannot be removed".into(),
                ));
            }
            let members = get_active_group_members(&guard.rel, &group_id);
            let evicted = if evict_subtree {
                collect_vouched_subtree(&members, anchor.founder_root, lrid, target_root)
            } else {
                vec![target_root]
            };
            let ev_set: HashSet<[u8; 32]> = evicted.iter().copied().collect();
            let remaining: Vec<[u8; 32]> = members
                .iter()
                .map(|m| m.member_root)
                .filter(|r| !ev_set.contains(r))
                .collect();
            (lrid, anchor, members, evicted, remaining)
        };

        let group_scope = ScopeId::from_group_id(GroupId(group_id), ScopeTier::ZERO);
        let typed_evicted: Vec<RootId> =
            evicted_roots.iter().copied().map(RootId::from_raw_bytes).collect();
        let typed_remaining: Vec<RootId> =
            remaining_roots.iter().copied().map(RootId::from_raw_bytes).collect();
        let next_epoch_opt = if evict_subtree {
            let commit = self
                .backend
                .evict_group_voucher_branch(group_scope, typed_evicted)
                .await?;
            Some(commit.epoch_num)
        } else {
            let _ = self
                .backend
                .ensure_explicit_ratchet_scope(group_scope, typed_remaining, typed_evicted)
                .await?;
            None
        };
        let ratchet_ep = self.backend.current_scope_epoch(group_scope).await.get();
        let next_ep = {
            let guard = self.social.lock().await;
            let prefs = get_self_prefs(&guard.rel);
            let floor = guard
                .group_governance_epochs
                .get(&group_id)
                .copied()
                .max(prefs.governance_epoch_for_group(&group_id))
                .unwrap_or(1)
                .max(ratchet_ep);
            match next_epoch_opt {
                Some(ep_num) => ep_num.max(floor),
                None => floor.saturating_add(1),
            }
        };
        self.persist_group_governance_epoch(group_id, next_ep, false)
            .await?;

        let custody_targets: Vec<RootId> = remaining_roots
            .iter()
            .copied()
            .filter(|&r| r != lrid)
            .map(RootId::from_raw_bytes)
            .collect();
        for &ev_root in &evicted_roots {
            let prev = members.iter().find(|m| m.member_root == ev_root);
            let facet = GroupMemberFacet {
                group_id,
                member_root: ev_root,
                role: prev.map_or(GroupRole::Member, |p| p.role.clone()),
                vouched_by_root: prev.map_or(lrid, |p| p.vouched_by_root),
                active: false,
                cap_grant_cbor: Vec::new(),
            };
            let wf = build_group_member_fact(&facet)?;
            let enc = encode_rel_wire_fact(&wf)?;
            let _ = self
                .commit_record(
                    PutRecordRequest {
                        scope_id: group_scope,
                        entity_id: EntityId::from_raw_bytes(group_member_entity_id(
                            group_id, ev_root,
                        )),
                        parent_fold: ParentFold::zero(),
                        edit_kind: RecordEditKind::Edit,
                        policy: ScopePolicy::ExplicitRatchetMembers,
                        payload: OpaqueRecordPayload::from_vec(enc),
                        custody_targets: custody_targets.clone(),
                        extra_direct_peers: custody_targets.clone(),
                        custody_ack: CustodyAckTracking::Untracked,
                    },
                    PersistMode::Batched,
                    false,
                )
                .await?;
        }
        if anchor.chat_enabled {
            self.sync_group_channel_meta(
                group_id,
                anchor.title,
                remaining_roots,
                custody_targets,
            )
            .await?;
        }
        self.backend.flush_pending_persistence().await;

        let group_dto = self.project_single_group_json(group_id).await;
        emit_wrapped(&self.events_tx, "groups_updated", json!({ "group": group_dto }));
        Ok(json!({
            "ok": true,
            "evictedRoots": evicted_roots.iter().map(hex::encode).collect::<Vec<_>>(),
            "group": group_dto,
        }))
    }

    pub(super) async fn cmd_group_role_update(&self, payload: Value) -> Result<Value, UiError> {
        self.sync_backend_caches().await;
        let group_id = parse_group_id_field(&payload)?;
        let raw_target = parse_member_root_field(&payload)?;
        let new_role_raw = payload
            .get("role")
            .and_then(Value::as_str)
            .ok_or_else(|| UiError::InvalidIpcRequest("missing `role`".into()))?;
        let new_role = GroupRole::parse(new_role_raw)?;
        if matches!(new_role, GroupRole::Founder | GroupRole::Unknown { .. }) {
            return Err(UiError::InvalidIpcRequest(
                "Founder role cannot be reassigned".into(),
            ));
        }
        let cosigner_roots_raw: Vec<[u8; 32]> = payload
            .get("cosignerRoots")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .filter_map(|s| parse_bao_root_hex(s).ok())
                    .collect()
            })
            .unwrap_or_default();
        let explicit_epoch = payload.get("proposedEpoch").and_then(Value::as_u64);

        let (lrid, target_root, prev_member, active_roots, valid_cosigners, total_stewards, cur_ep) = {
            let guard = self.social.lock().await;
            let lrid = guard.identity.local_root_id.into_bytes();
            let target_root = resolve_id_to_root(&guard, &raw_target);
            let (_, anchor) = get_group_anchor(&guard.rel, &group_id)
                .ok_or_else(|| UiError::InvalidIpcRequest("Group not found".into()))?;
            let caller_role = get_group_member_role(&guard.rel, &group_id, &lrid)
                .ok_or_else(|| UiError::InvalidIpcRequest("Not a member of this group".into()))?;
            if !caller_role.is_steward_or_founder() {
                return Err(UiError::InvalidIpcRequest(
                    "Only founders or admins can update member roles".into(),
                ));
            }
            if target_root == anchor.founder_root {
                return Err(UiError::InvalidIpcRequest(
                    "Cannot change the group founder's role".into(),
                ));
            }
            let members = get_active_group_members(&guard.rel, &group_id);
            let prev_member = members
                .iter()
                .find(|m| m.member_root == target_root && m.active)
                .cloned()
                .ok_or_else(|| UiError::InvalidIpcRequest("Target user is not an active member".into()))?;
            let steward_set: BTreeSet<[u8; 32]> = members
                .iter()
                .filter(|m| m.active && m.role.is_steward_or_founder())
                .map(|m| m.member_root)
                .collect();
            let total_stewards = steward_set.len().max(1);
            let mut cosigners = BTreeSet::from([lrid]);
            for raw_cs in cosigner_roots_raw {
                let r = resolve_id_to_root(&guard, &raw_cs);
                if steward_set.contains(&r) {
                    cosigners.insert(r);
                }
            }
            let prefs = get_self_prefs(&guard.rel);
            let cur_ep = guard
                .group_governance_epochs
                .get(&group_id)
                .copied()
                .max(prefs.governance_epoch_for_group(&group_id))
                .unwrap_or(1);
            let active_roots: Vec<[u8; 32]> = members.iter().map(|m| m.member_root).collect();
            (
                lrid,
                target_root,
                prev_member,
                active_roots,
                cosigners.len(),
                total_stewards,
                cur_ep,
            )
        };

        let group_scope = ScopeId::from_group_id(GroupId(group_id), ScopeTier::ZERO);
        let ratchet_ep = self.backend.current_scope_epoch(group_scope).await.get();
        let proposed_epoch = explicit_epoch.unwrap_or_else(|| cur_ep.max(ratchet_ep).saturating_add(1));
        self.backend
            .authorize_group_steward_quorum(
                group_scope,
                StewardCosignerCount::new(valid_cosigners),
                StewardCount::new(total_stewards),
                EpochNum::new(proposed_epoch),
            )
            .await?;

        let updated = GroupMemberFacet {
            group_id,
            member_root: target_root,
            role: new_role,
            vouched_by_root: prev_member.vouched_by_root,
            active: true,
            cap_grant_cbor: prev_member.cap_grant_cbor,
        };
        let wf = build_group_member_fact(&updated)?;
        let enc = encode_rel_wire_fact(&wf)?;
        let custody_targets: Vec<RootId> = active_roots
            .iter()
            .copied()
            .filter(|&r| r != lrid)
            .map(RootId::from_raw_bytes)
            .collect();
        let _ = self
            .commit_record(
                PutRecordRequest {
                    scope_id: group_scope,
                    entity_id: EntityId::from_raw_bytes(group_member_entity_id(
                        group_id,
                        target_root,
                    )),
                    parent_fold: ParentFold::zero(),
                    edit_kind: RecordEditKind::Edit,
                    policy: ScopePolicy::ExplicitRatchetMembers,
                    payload: OpaqueRecordPayload::from_vec(enc),
                    custody_targets: custody_targets.clone(),
                    extra_direct_peers: custody_targets,
                    custody_ack: CustodyAckTracking::Untracked,
                },
                PersistMode::Immediate,
                false,
            )
            .await?;
        self.persist_group_governance_epoch(group_id, proposed_epoch, true)
            .await?;

        let group_dto = self.project_single_group_json(group_id).await;
        emit_wrapped(&self.events_tx, "groups_updated", json!({ "group": group_dto }));
        Ok(json!({ "ok": true, "group": group_dto }))
    }

    pub(super) async fn cmd_group_leave(&self, payload: Value) -> Result<Value, UiError> {
        self.sync_backend_caches().await;
        let group_id = parse_group_id_field(&payload)?;
        let group_scope = ScopeId::from_group_id(GroupId(group_id), ScopeTier::ZERO);
        let group_scope_bytes = group_scope.into_bytes();
        let (lrid, my_prev, remaining_roots, updated_meta_opt) = {
            let guard = self.social.lock().await;
            let lrid = guard.identity.local_root_id.into_bytes();
            let (_, anchor) = get_group_anchor(&guard.rel, &group_id)
                .ok_or_else(|| UiError::InvalidIpcRequest("Group not found".into()))?;
            let members = get_active_group_members(&guard.rel, &group_id);
            let my_prev = members
                .iter()
                .find(|m| m.member_root == lrid && m.active)
                .cloned()
                .ok_or_else(|| UiError::InvalidIpcRequest("Not a member of this group".into()))?;
            let remaining: Vec<[u8; 32]> = members
                .iter()
                .map(|m| m.member_root)
                .filter(|&r| r != lrid)
                .collect();
            let updated_meta_opt = if let Some((_, mut cm)) =
                get_channel_meta(&guard.rel, &group_scope_bytes)
            {
                cm.member_roots = remaining.clone();
                Some(cm)
            } else if anchor.chat_enabled && !remaining.is_empty() {
                Some(ChannelMetaFacet {
                    channel_id: format!("grp:{}", hex::encode(group_id)),
                    kind: ChannelKind::Group(group_id),
                    title: Some(anchor.title),
                    member_roots: remaining.clone(),
                })
            } else {
                None
            };
            (lrid, my_prev, remaining, updated_meta_opt)
        };

        let custody_targets: Vec<RootId> =
            remaining_roots.iter().copied().map(RootId::from_raw_bytes).collect();
        let left_facet = GroupMemberFacet {
            group_id,
            member_root: lrid,
            role: my_prev.role,
            vouched_by_root: my_prev.vouched_by_root,
            active: false,
            cap_grant_cbor: Vec::new(),
        };
        let wf = build_group_member_fact(&left_facet)?;
        let enc = encode_rel_wire_fact(&wf)?;
        let _ = self
            .commit_record(
                PutRecordRequest {
                    scope_id: group_scope,
                    entity_id: EntityId::from_raw_bytes(group_member_entity_id(group_id, lrid)),
                    parent_fold: ParentFold::zero(),
                    edit_kind: RecordEditKind::Edit,
                    policy: ScopePolicy::ExplicitRatchetMembers,
                    payload: OpaqueRecordPayload::from_vec(enc),
                    custody_targets: custody_targets.clone(),
                    extra_direct_peers: custody_targets.clone(),
                    custody_ack: CustodyAckTracking::Untracked,
                },
                PersistMode::Immediate,
                false,
            )
            .await?;
        if let Some(cm) = updated_meta_opt {
            let meta_eid = derive_channel_meta_record_id(&group_scope_bytes);
            if let Ok(meta_wf) = build_channel_meta_fact(group_scope_bytes, &cm)
                && let Ok(meta_enc) = encode_rel_wire_fact(&meta_wf)
            {
                let _ = self
                    .commit_record(
                        PutRecordRequest {
                            scope_id: group_scope,
                            entity_id: EntityId::from_raw_bytes(meta_eid),
                            parent_fold: ParentFold::zero(),
                            edit_kind: RecordEditKind::Edit,
                            policy: ScopePolicy::ExplicitRatchetMembers,
                            payload: OpaqueRecordPayload::from_vec(meta_enc),
                            custody_targets: custody_targets.clone(),
                            extra_direct_peers: custody_targets.clone(),
                            custody_ack: CustodyAckTracking::Untracked,
                        },
                        PersistMode::Batched,
                        true,
                    )
                    .await;
            }
        }
        if !custody_targets.is_empty() {
            let _ = self
                .backend
                .ensure_explicit_ratchet_scope(
                    group_scope,
                    custody_targets,
                    vec![RootId::from_raw_bytes(lrid)],
                )
                .await;
        }
        let group_hex = hex::encode(group_id);
        emit_wrapped(&self.events_tx, "groups_updated", json!({ "leftGroupId": group_hex }));
        Ok(json!({ "ok": true, "groupId": group_hex }))
    }

    // -----------------------------------------------------------------------
    // Ambient Local Proximity Board & Accountable Pseudonymity
    // -----------------------------------------------------------------------

    pub(super) async fn cmd_local_board_prefs_update(
        &self,
        payload: Value,
    ) -> Result<Value, UiError> {
        self.sync_backend_caches().await;
        let next_prefs = {
            let guard = self.social.lock().await;
            let mut prefs = get_self_prefs(&guard.rel);
            if let Some(opt_in) = payload.get("localBoardOptedIn").and_then(Value::as_bool) {
                prefs.local_board_opted_in = opt_in;
            }
            if let Some(def_pseudo) = payload
                .get("localDefaultPseudonymous")
                .and_then(Value::as_bool)
            {
                prefs.local_default_pseudonymous = def_pseudo;
            }
            prefs
        };

        self.put_self_fact(
            derive_self_prefs_record_id(),
            build_self_prefs_fact(&next_prefs)?,
            false,
        )
        .await?;
        self.backend
            .set_local_board_opted_in(LocalBoardOptIn::new(next_prefs.local_board_opted_in))
            .await;

        let cas_to_purge = {
            let mut guard = self.social.lock().await;
            guard
                .local_board_opted_in_flag
                .store(next_prefs.local_board_opted_in, Ordering::Release);
            if !next_prefs.local_board_opted_in {
                let mut local_keys: BTreeSet<([u8; 32], [u8; 32])> = guard
                    .rel
                    .reverse_fk_facts(&LOCAL_BOARD_WINDOW_TARGET, EDGE_LOCAL_WINDOW, None)
                    .into_iter()
                    .map(|f| (f.scope_id, f.record_id))
                    .collect();
                for (&k, env) in &guard.record_envelopes {
                    if env.policy.is_proximity_only() {
                        local_keys.insert(k);
                    }
                }
                let mut orphaned = Vec::new();
                for (sc, eid) in local_keys {
                    let out = guard.rel.purge_record(&sc, &eid);
                    orphaned.extend(out.orphaned_cids);
                    guard.record_envelopes.remove(&(sc, eid));
                }
                gc_orphaned_cids(&mut guard, self.backend.blob_streamer(), &orphaned)
            } else {
                Vec::new()
            }
        };
        if !cas_to_purge.is_empty() {
            self.backend.purge_local_records(cas_to_purge, Vec::new()).await;
        }
        emit_wrapped(&self.events_tx, 
            "local_board_updated",
            json!({
                "localBoardOptedIn": next_prefs.local_board_opted_in,
                "localDefaultPseudonymous": next_prefs.local_default_pseudonymous,
            }),
        );
        emit_wrapped(&self.events_tx, "feed_updated", json!({ "source": "local_board_prefs" }));
        Ok(json!({
            "ok": true,
            "localBoardOptedIn": next_prefs.local_board_opted_in,
            "localDefaultPseudonymous": next_prefs.local_default_pseudonymous,
        }))
    }

    pub(super) async fn cmd_local_post_publish(&self, payload: Value) -> Result<Value, UiError> {
        self.sync_backend_caches().await;
        let body = payload
            .get("body")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();

        let (local_rid, now_s, opted_in, pseudonymous, sk_bytes, decoy_vks) = {
            let guard = self.social.lock().await;
            let prefs = get_self_prefs(&guard.rel);
            let pseudonymous = payload
                .get("pseudonymous")
                .and_then(Value::as_bool)
                .unwrap_or(prefs.local_default_pseudonymous);
            let requested_decoys: Vec<[u8; 32]> = payload
                .get("ringDecoyRoots")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .filter_map(|s| parse_bao_root_hex(s).ok())
                        .collect()
                })
                .unwrap_or_default();
            let mut decoys: Vec<[u8; 32]> = Vec::new();
            let mut push_decoy = |vk_bytes: &[u8]| {
                if decoys.len() < PSEUDONYM_RING_MAX.saturating_sub(1)
                    && let Ok(ed_vk) = mldsa87_ed25519_extract_ed25519_vk(vk_bytes)
                    && !decoys.contains(&ed_vk)
                {
                    decoys.push(ed_vk);
                }
            };
            if !requested_decoys.is_empty() {
                for r in requested_decoys {
                    if let Some(p) = guard.presence.get(&RootId::from_raw_bytes(r)) {
                        push_decoy(p.sig_vk.as_bytes());
                    }
                }
            } else {
                for p in guard.presence.values() {
                    if !p.revocation.is_revoked() {
                        push_decoy(p.sig_vk.as_bytes());
                    }
                }
            }
            (
                guard.identity.local_root_id.into_bytes(),
                spacetime_now_s(&guard),
                prefs.local_board_opted_in,
                pseudonymous,
                guard.identity.suite03_sk.as_bytes().to_vec(),
                decoys,
            )
        };

        if !opted_in {
            return Err(UiError::InvalidIpcRequest(
                "Turn on the Local board before posting nearby".into(),
            ));
        }
        {
            let guard = self.social.lock().await;
            super::tribunal::enforce_commons_reach_unrestricted(&guard)?;
        }

        // Resolve optional media from `mediaIds` (CAS CID hex or `/mycblob/<baoRoot>/...`) or standard inline media payload.
        let local_scope = ScopeId::local_board();
        let mut media_ref_from_cid: Option<MediaRef> = None;
        if let Some(first_cid_raw) = payload
            .get("mediaIds")
            .and_then(Value::as_array)
            .and_then(|a| a.first())
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let cleaned_hex = first_cid_raw
                .strip_prefix("mycblob://")
                .or_else(|| first_cid_raw.strip_prefix("/mycblob/"))
                .map(|rest| rest.split('/').next().unwrap_or(rest))
                .unwrap_or(first_cid_raw);
            let cid_bytes = parse_bao_root_hex(cleaned_hex)?;
            if let Some((mime, bytes, _bao)) =
                self.backend.get_cas_blob(CasCid::from_raw_bytes(cid_bytes))?
            {
                let cas_cid = self
                    .publish_cas_blob_to_scope_if_needed(
                        local_scope.into_bytes(),
                        ScopePolicy::ProximityIsland,
                        Vec::new(),
                        Vec::new(),
                        mime.as_str(),
                        &bytes,
                    )
                    .await?;
                media_ref_from_cid = Some(MediaRef {
                    cid: cas_cid,
                    mime: mime.as_str().to_string(),
                    filename: None,
                    width: None,
                    height: None,
                    animated: false,
                });
            } else if let Some((asset_mime, asset_bytes, _)) = self
                .backend
                .blob_streamer()
                .get_asset_by_bao_root(&cid_bytes)?
            {
                let cas_cid = self
                    .publish_cas_blob_to_scope_if_needed(
                        local_scope.into_bytes(),
                        ScopePolicy::ProximityIsland,
                        Vec::new(),
                        Vec::new(),
                        &asset_mime,
                        asset_bytes.as_ref(),
                    )
                    .await?;
                media_ref_from_cid = Some(MediaRef {
                    cid: cas_cid,
                    mime: asset_mime,
                    filename: None,
                    width: None,
                    height: None,
                    animated: false,
                });
            }
        }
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
            media_ref_from_cid.is_some(),
            false,
            media_code,
            false,
        ) {
            return Err(UiError::InvalidIpcRequest(
                if body.is_empty() && media.is_none() && media_ref_from_cid.is_none() {
                    "post body empty".into()
                } else {
                    "Compressed attachment exceeds 12 MB network limit".into()
                },
            ));
        }

        let media_ref = if let Some(ref att) = media {
            Some(
                self.publish_media_cas_if_needed(
                    local_scope.into_bytes(),
                    ScopePolicy::ProximityIsland,
                    Vec::new(),
                    Vec::new(),
                    att,
                )
                .await?,
            )
        } else {
            media_ref_from_cid
        };

        let eid = random_bytes::<32>()?;
        let post_id = hex::encode(eid);
        let (pseudonym_seal_cbor, pseudonym_label, principal_hex) = if pseudonymous {
            let (ed_sk, ed_vk) = mldsa87_ed25519_extract_ed25519_keypair(&sk_bytes)
                .map_err(|_| UiError::InvalidIpcRequest("Unable to post to Local board".into()))?;
            let mut ring_pks: Vec<[u8; 32]> = decoy_vks
                .into_iter()
                .filter(|pk| pk != &ed_vk)
                .take(PSEUDONYM_RING_MAX.saturating_sub(1))
                .collect();
            let rand_byte = random_bytes::<1>()?[0] as usize;
            let signer_index = rand_byte % (ring_pks.len() + 1);
            ring_pks.insert(signer_index, ed_vk);
            let epoch_day = EpochDay::from_unix_secs(now_s);
            let burst_window = RlnBurstWindow::from_unix_secs(now_s);
            let digest = compute_local_post_seal_digest(eid, &body, media_ref.as_ref());
            let seal = seal_local_pseudonym(
                &ed_sk,
                ring_pks,
                signer_index,
                epoch_day,
                burst_window,
                RLN_DEFAULT_BURST_THRESHOLD,
                &eid,
                &digest,
            )
            .map_err(|_| UiError::InvalidIpcRequest("Unable to post to Local board".into()))?;
            let principal = seal.principal_id();
            if self.backend.is_pseudonym_blocked(principal).await {
                return Err(UiError::InvalidIpcRequest(
                    "Posting is temporarily restricted on the Local board".into(),
                ));
            }
            if self
                .backend
                .record_rln_share_and_check_slash(
                    KeyImage32::from_raw_bytes(seal.key_image),
                    seal.rln_share.clone(),
                )
                .await
                .is_some()
            {
                return Err(UiError::InvalidIpcRequest(
                    "You're posting too quickly on the Local board — please wait a few minutes".into(),
                ));
            }
            let label = format_pseudonym_neighbor_label(&principal.0);
            let mut cbor = Vec::with_capacity(512);
            ciborium::into_writer(&seal, &mut cbor)
                .map_err(|_| UiError::InvalidIpcRequest("Unable to post to Local board".into()))?;
            (Some(cbor), Some(label), Some(principal.to_hex()))
        } else {
            (None, None, None)
        };

        let mentions = {
            let guard = self.social.lock().await;
            pin_mentions_with_payload(&guard, self.backend.blob_streamer(), &payload, &body)
        };
        let anchor = ContentAnchor {
            surface: ContentSurface::FeedPost {
                ring: SCOPE_RING_FRIENDS,
                reply_to: None,
                group_id: None,
                is_local_island: true,
            },
            body,
            repost_of: None,
            quote_of: None,
            media: media_ref,
            mentions,
            external_id: None,
            pseudonym_seal_cbor,
            pseudonym_label,
        };
        let wf = build_content_anchor_fact(eid, local_rid, &anchor)?;
        let encoded = encode_rel_wire_fact(&wf)?;
        let _ = self
            .commit_record(
                PutRecordRequest {
                    scope_id: local_scope,
                    entity_id: EntityId::from_raw_bytes(eid),
                    parent_fold: ParentFold::zero(),
                    edit_kind: RecordEditKind::Genesis,
                    policy: ScopePolicy::ProximityIsland,
                    payload: OpaqueRecordPayload::from_vec(encoded),
                    custody_targets: Vec::new(),
                    extra_direct_peers: Vec::new(),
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
        emit_wrapped(&self.events_tx, "feed_updated", json!({ "post": post_card, "scope": "local" }));
        Ok(json!({
            "ok": true,
            "post": post_card,
            "isPseudonymous": pseudonymous,
            "pseudonymPrincipalId": principal_hex,
        }))
    }

    pub(super) async fn cmd_local_actor_block_purge(
        &self,
        payload: Value,
    ) -> Result<Value, UiError> {
        self.sync_backend_caches().await;
        let principal_bytes: [u8; 32] = if let Some(raw_pid) = payload
            .get("principalId")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            parse_bao_root_hex(raw_pid)?
        } else if let Some(post_id) = payload
            .get("postId")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let eid = derive_entity_id(post_id);
            let guard = self.social.lock().await;
            let (fact, anchor) = get_content_anchor(&guard.rel, &eid)
                .ok_or_else(|| UiError::InvalidIpcRequest("Local post not found".into()))?;
            if let Some(ref seal_cbor) = anchor.pseudonym_seal_cbor {
                let seal: LocalPseudonymSeal = ciborium::from_reader(seal_cbor.as_slice())
                    .map_err(|_| {
                        UiError::InvalidIpcRequest("Unable to block that Local board author".into())
                    })?;
                seal.principal_id().0
            } else {
                fact.author_root
            }
        } else {
            return Err(UiError::InvalidIpcRequest(
                "missing `principalId` or `postId`".into(),
            ));
        };

        let principal = PseudonymPrincipalId(principal_bytes);
        self.backend.block_pseudonym_principal(principal).await;

        let (purged_keys, cas_to_purge) = {
            let mut guard = self.social.lock().await;
            let mut to_purge: BTreeSet<([u8; 32], [u8; 32])> = BTreeSet::new();
            for fact in guard.rel.attr_facts(ATTR_CONTENT_ANCHOR) {
                if fact.author_root == principal_bytes {
                    if let Ok(a) = fact.decode_value::<ContentAnchor>()
                        && matches!(a.surface, ContentSurface::FeedPost { is_local_island: true, .. })
                    {
                        to_purge.insert((fact.scope_id, fact.record_id));
                    }
                    continue;
                }
                if let Ok(a) = fact.decode_value::<ContentAnchor>()
                    && let Some(ref seal_cbor) = a.pseudonym_seal_cbor
                    && let Ok(seal) = ciborium::from_reader::<LocalPseudonymSeal, _>(seal_cbor.as_slice())
                    && seal.principal_id() == principal
                {
                    to_purge.insert((fact.scope_id, fact.record_id));
                }
            }
            for fact in guard
                .rel
                .reverse_fk_facts(&LOCAL_BOARD_WINDOW_TARGET, EDGE_LOCAL_WINDOW, Some(ATTR_EVENT_ANCHOR))
            {
                if fact.author_root == principal_bytes {
                    to_purge.insert((fact.scope_id, fact.record_id));
                }
            }
            let mut orphaned = Vec::new();
            let mut typed_keys = Vec::with_capacity(to_purge.len());
            for (sc, eid) in to_purge {
                let out = guard.rel.purge_record(&sc, &eid);
                orphaned.extend(out.orphaned_cids);
                guard.record_envelopes.remove(&(sc, eid));
                typed_keys.push((ScopeId::from_raw_bytes(sc), EntityId::from_raw_bytes(eid)));
            }
            let cas = gc_orphaned_cids(&mut guard, self.backend.blob_streamer(), &orphaned);
            (typed_keys, cas)
        };

        let purged_count = purged_keys.len();
        let mut all_purge = purged_keys;
        all_purge.extend(cas_to_purge);
        if !all_purge.is_empty() {
            self.backend.purge_local_records(all_purge, Vec::new()).await;
        }
        emit_wrapped(&self.events_tx, 
            "local_board_updated",
            json!({ "blockedPrincipalId": principal.to_hex(), "purgedCount": purged_count }),
        );
        emit_wrapped(&self.events_tx, "feed_updated", json!({ "source": "local_actor_block_purge" }));
        Ok(json!({
            "ok": true,
            "principalId": principal.to_hex(),
            "purgedCount": purged_count,
        }))
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::cap_isolation::WindowLabel;

    async fn wait_for<F, Fut>(timeout_ms: u64, mut pred: F)
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = bool>,
    {
        let start = std::time::Instant::now();
        while !pred().await {
            assert!(
                start.elapsed().as_millis() < u128::from(timeout_ms),
                "timed out after {timeout_ms}ms waiting for group test condition"
            );
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
    }

    async fn pair_standing_friends(a: &SovereignUiRuntime, b: &SovereignUiRuntime) {
        let a_hex = hex::encode(a.local_root_id().await);
        let minted = b
            .dispatch_ipc(WindowLabel::MainShell, "pair_ticket_mint", json!({}))
            .await
            .unwrap();
        let uri = minted["uri"].as_str().unwrap().to_string();
        let conn = a
            .dispatch_ipc(
                WindowLabel::MainShell,
                "pair_ticket_connect",
                json!({ "uri": uri }),
            )
            .await
            .unwrap();
        assert_eq!(conn["status"], json!("invite_sent"));
        wait_for(8_000, || async {
            let st = b
                .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
                .await
                .unwrap();
            st["pendingFriendInvites"]
                .as_array()
                .is_some_and(|arr| {
                    arr.iter()
                        .any(|i| i["rootId"] == a_hex && i["direction"] == "inbound")
                })
        })
        .await;
        let acc = b
            .dispatch_ipc(
                WindowLabel::MainShell,
                "friend_invite_accept",
                json!({ "rootId": a_hex }),
            )
            .await
            .unwrap();
        assert_eq!(acc["status"], json!("accepted"));
        let b_hex = hex::encode(b.local_root_id().await);
        wait_for(8_000, || async {
            let _ = a.backend.trigger_reconciliation_pulse().await;
            let _ = b.backend.trigger_reconciliation_pulse().await;
            let st = a
                .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
                .await
                .unwrap();
            st["peers"]
                .as_object()
                .is_some_and(|m| m.values().any(|p| p["rootId"] == b_hex && p["isFriend"] == json!(true)))
        })
        .await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn group_lifecycle_zero_grace_induction_late_joiner_event_and_steward_quorum() {
        let alice = SovereignUiRuntime::new_temp("grp-alice").await.unwrap();
        let bob = SovereignUiRuntime::new_temp("grp-bob").await.unwrap();
        let carol = SovereignUiRuntime::new_temp("grp-carol").await.unwrap();
        let bob_hex = hex::encode(bob.local_root_id().await);
        let carol_hex = hex::encode(carol.local_root_id().await);

        pair_standing_friends(&alice, &bob).await;
        pair_standing_friends(&alice, &carol).await;

        // 1. VaultAdmin is strictly denied group IPCs
        assert!(
            alice
                .dispatch_ipc(WindowLabel::VaultAdmin, "group_create", json!({ "title": "Denied" }))
                .await
                .is_err()
        );

        // 2. Create a group with initial `memberRoots: [bob_hex]`: ZERO grace period!
        //    Founder starts alone (`memberCount == 1`) and Bob receives a pending induction.
        let created = alice
            .dispatch_ipc(
                WindowLabel::MainShell,
                "group_create",
                json!({
                    "title": "Neighborhood Tool Library",
                    "description": "Borrow ladders & drills",
                    "joinPolicy": "member_vouched",
                    "maxDelegationDepth": 2,
                    "chatEnabled": true,
                    "memberRoots": [bob_hex]
                }),
            )
            .await
            .unwrap();
        assert_eq!(created["ok"], json!(true));
        let gid = created["group"]["id"].as_str().unwrap().to_string();
        assert_eq!(created["group"]["myRole"], json!("founder"));
        assert_eq!(created["group"]["memberCount"], json!(1));
        assert_eq!(created["pendingInductionIds"].as_array().unwrap().len(), 1);
        let ch_id = created["group"]["channelId"].as_str().unwrap().to_string();
        assert!(ch_id.starts_with("grp:"));

        // 3. Bob sees the pending induction and accepts -> Alice reconciles and admits Bob
        wait_for(8_000, || async {
            let _ = alice.backend.trigger_reconciliation_pulse().await;
            let st = bob
                .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
                .await
                .unwrap();
            st["pendingGroupInductions"]
                .as_array()
                .is_some_and(|arr| arr.iter().any(|i| i["groupId"] == gid && i["isInbound"] == json!(true)))
        })
        .await;
        let bob_accept = bob
            .dispatch_ipc(
                WindowLabel::MainShell,
                "group_induction_accept",
                json!({ "groupId": gid }),
            )
            .await
            .unwrap();
        assert_eq!(bob_accept["status"], json!("accepted"));
        wait_for(8_000, || async {
            let _ = bob.backend.trigger_reconciliation_pulse().await;
            let _ = alice.backend.trigger_reconciliation_pulse().await;
            let st = alice
                .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
                .await
                .unwrap();
            st["groups"]
                .as_array()
                .and_then(|arr| arr.iter().find(|g| g["id"] == gid))
                .is_some_and(|g| g["memberCount"] == json!(2))
        })
        .await;

        // 4. Update title & create a Group Event BEFORE Carol joins
        let updated = alice
            .dispatch_ipc(
                WindowLabel::MainShell,
                "group_update",
                json!({ "groupId": gid, "title": "Oak Street Tool Library" }),
            )
            .await
            .unwrap();
        assert_eq!(updated["group"]["title"], json!("Oak Street Tool Library"));

        let gev = alice
            .dispatch_ipc(
                WindowLabel::MainShell,
                "gathering_create",
                json!({
                    "title": "Saturday Repair Cafe",
                    "publicAreaHint": "Oak St Courtyard",
                    "exactVenueAddress": "42 Oak St Garage",
                    "parentGroupId": gid
                }),
            )
            .await
            .unwrap();
        let gev_id = gev["gathering"]["eventId"].as_str().unwrap().to_string();
        assert_eq!(gev["gathering"]["parentGroupId"], json!(gid));
        assert_eq!(gev["gathering"]["parentGroupTitle"], json!("Oak Street Tool Library"));
        assert_eq!(gev["gathering"]["canInvite"], json!(false));

        // 5. Induct Carol -> Carol declines -> Carol is NOT admitted
        let ind1 = alice
            .dispatch_ipc(
                WindowLabel::MainShell,
                "group_member_induct",
                json!({ "groupId": gid, "memberRootId": carol_hex, "note": "First invite" }),
            )
            .await
            .unwrap();
        assert_eq!(ind1["status"], json!("induction_sent"));
        let ind1_id = ind1["inductionId"].as_str().unwrap().to_string();
        wait_for(8_000, || async {
            let _ = alice.backend.trigger_reconciliation_pulse().await;
            let st = carol
                .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
                .await
                .unwrap();
            st["pendingGroupInductions"]
                .as_array()
                .is_some_and(|arr| arr.iter().any(|i| i["inductionId"] == ind1_id))
        })
        .await;
        let dec = carol
            .dispatch_ipc(
                WindowLabel::MainShell,
                "group_induction_decline",
                json!({ "inductionId": ind1_id }),
            )
            .await
            .unwrap();
        assert_eq!(dec["status"], json!("declined"));

        // 6. Induct Carol again -> Carol accepts -> Carol enters group AND auto-receives the pre-existing Group Event!
        let ind2 = alice
            .dispatch_ipc(
                WindowLabel::MainShell,
                "group_member_induct",
                json!({ "groupId": gid, "memberRootId": carol_hex, "note": "Welcome!" }),
            )
            .await
            .unwrap();
        let ind2_id = ind2["inductionId"].as_str().unwrap().to_string();
        wait_for(8_000, || async {
            let _ = alice.backend.trigger_reconciliation_pulse().await;
            let st = carol
                .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
                .await
                .unwrap();
            st["pendingGroupInductions"]
                .as_array()
                .is_some_and(|arr| arr.iter().any(|i| i["inductionId"] == ind2_id))
        })
        .await;
        carol
            .dispatch_ipc(
                WindowLabel::MainShell,
                "group_induction_accept",
                json!({ "inductionId": ind2_id }),
            )
            .await
            .unwrap();
        wait_for(10_000, || async {
            let _ = carol.backend.trigger_reconciliation_pulse().await;
            let _ = alice.backend.trigger_reconciliation_pulse().await;
            let st_a = alice
                .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
                .await
                .unwrap();
            let st_c = carol
                .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
                .await
                .unwrap();
            let admitted = st_a["groups"]
                .as_array()
                .and_then(|arr| arr.iter().find(|g| g["id"] == gid))
                .is_some_and(|g| g["memberCount"] == json!(3));
            let carol_got_event = st_c["gatherings"]
                .as_array()
                .is_some_and(|arr| arr.iter().any(|e| e["eventId"] == gev_id));
            admitted && carol_got_event
        })
        .await;

        // 7. Promote Bob to Steward via BFT quorum, post, group chat, subtree evict, leave
        let promoted = alice
            .dispatch_ipc(
                WindowLabel::MainShell,
                "group_role_update",
                json!({ "groupId": gid, "memberRootId": bob_hex, "role": "steward" }),
            )
            .await
            .unwrap();
        assert!(promoted["group"]["members"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["rootId"] == bob_hex && m["role"] == "steward"));

        let gp = alice
            .dispatch_ipc(
                WindowLabel::MainShell,
                "feed_publish",
                json!({ "body": "Torque wrench is back!", "groupId": gid }),
            )
            .await
            .unwrap();
        assert_eq!(gp["post"]["groupId"], json!(gid));
        assert_eq!(gp["post"]["groupTitle"], json!("Oak Street Tool Library"));
        let grp_feed = alice
            .dispatch_ipc(
                WindowLabel::MainShell,
                "feed_list",
                json!({ "scope": "group", "groupId": gid }),
            )
            .await
            .unwrap();
        assert_eq!(grp_feed["posts"].as_array().unwrap().len(), 1);
        let friends_feed = alice
            .dispatch_ipc(
                WindowLabel::MainShell,
                "feed_list",
                json!({ "scope": "friends" }),
            )
            .await
            .unwrap();
        assert!(friends_feed["posts"].as_array().unwrap().iter().any(|p| p["groupId"] == gid));

        let chat = alice
            .dispatch_ipc(
                WindowLabel::MainShell,
                "chat_send",
                json!({ "conversationId": ch_id, "body": "Welcome everyone!" }),
            )
            .await
            .unwrap();
        assert_eq!(chat["ok"], json!(true));

        let removed = alice
            .dispatch_ipc(
                WindowLabel::MainShell,
                "group_member_remove",
                json!({ "groupId": gid, "memberRootId": carol_hex, "evictSubtree": true }),
            )
            .await
            .unwrap();
        assert_eq!(removed["evictedRoots"], json!([carol_hex]));
        assert_eq!(removed["group"]["memberCount"], json!(2));

        let left = bob
            .dispatch_ipc(WindowLabel::MainShell, "group_leave", json!({ "groupId": gid }))
            .await
            .unwrap();
        assert_eq!(left["ok"], json!(true));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn local_board_opt_in_pseudonym_post_block_purge_and_opt_out_purge() {
        let alice = SovereignUiRuntime::new_temp("local-alice").await.unwrap();

        // 1. Default opted-in: `initial_state` reports true / true; opting out rejects `local_post_publish`!
        let init = alice
            .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
            .await
            .unwrap();
        assert_eq!(init["localBoardOptedIn"], json!(true));
        assert_eq!(init["localDefaultPseudonymous"], json!(true));
        let local_empty = alice
            .dispatch_ipc(WindowLabel::MainShell, "feed_list", json!({ "scope": "local" }))
            .await
            .unwrap();
        assert_eq!(local_empty["posts"].as_array().unwrap().len(), 0);
        let prefs_off = alice
            .dispatch_ipc(
                WindowLabel::MainShell,
                "local_board_prefs_update",
                json!({ "localBoardOptedIn": false }),
            )
            .await
            .unwrap();
        assert_eq!(prefs_off["localBoardOptedIn"], json!(false));
        assert!(
            alice
                .dispatch_ipc(
                    WindowLabel::MainShell,
                    "local_post_publish",
                    json!({ "body": "Should fail while opted out" })
                )
                .await
                .is_err()
        );

        // 2. Opt IN & publish pseudonymous local post (M=1 cold-start ring)
        let prefs = alice
            .dispatch_ipc(
                WindowLabel::MainShell,
                "local_board_prefs_update",
                json!({ "localBoardOptedIn": true }),
            )
            .await
            .unwrap();
        assert_eq!(prefs["localBoardOptedIn"], json!(true));
        assert_eq!(prefs["localDefaultPseudonymous"], json!(true));

        let lp = alice
            .dispatch_ipc(
                WindowLabel::MainShell,
                "local_post_publish",
                json!({ "body": "Fresh figs on Elm St!" }),
            )
            .await
            .unwrap();
        assert_eq!(lp["ok"], json!(true));
        assert_eq!(lp["isPseudonymous"], json!(true));
        let principal_id = lp["pseudonymPrincipalId"].as_str().unwrap().to_string();
        assert_eq!(lp["post"]["isLocal"], json!(true));
        assert_eq!(lp["post"]["isPseudonymous"], json!(true));
        assert!(lp["post"]["authorName"]
            .as_str()
            .unwrap()
            .starts_with("Nearby neighbor · "));

        // Local posts appear ONLY in `scope: "local"`, NOT in `friends` or `following`!
        let local_feed = alice
            .dispatch_ipc(WindowLabel::MainShell, "feed_list", json!({ "scope": "local" }))
            .await
            .unwrap();
        assert_eq!(local_feed["posts"].as_array().unwrap().len(), 1);
        let friends_feed = alice
            .dispatch_ipc(WindowLabel::MainShell, "feed_list", json!({ "scope": "friends" }))
            .await
            .unwrap();
        assert!(friends_feed["posts"].as_array().unwrap().is_empty());

        // 3. 1-tap GPCSSP block & purge removes all posts by that pseudonym principal
        let purged = alice
            .dispatch_ipc(
                WindowLabel::MainShell,
                "local_actor_block_purge",
                json!({ "principalId": principal_id }),
            )
            .await
            .unwrap();
        assert_eq!(purged["ok"], json!(true));
        assert_eq!(purged["purgedCount"], json!(1));
        let local_after_block = alice
            .dispatch_ipc(WindowLabel::MainShell, "feed_list", json!({ "scope": "local" }))
            .await
            .unwrap();
        assert!(local_after_block["posts"].as_array().unwrap().is_empty());

        // 4. Non-pseudonymous local post + local event are purged completely on opt-out!
        alice
            .dispatch_ipc(
                WindowLabel::MainShell,
                "local_post_publish",
                json!({ "body": "Signed neighborhood alert", "pseudonymous": false }),
            )
            .await
            .unwrap();
        alice
            .dispatch_ipc(
                WindowLabel::MainShell,
                "gathering_create",
                json!({
                    "title": "Block Party",
                    "publicAreaHint": "Main Plaza",
                    "isLocal": true
                }),
            )
            .await
            .unwrap();
        let before_opt_out = alice
            .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
            .await
            .unwrap();
        assert!(before_opt_out["gatherings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["isLocal"] == json!(true)));

        alice
            .dispatch_ipc(
                WindowLabel::MainShell,
                "local_board_prefs_update",
                json!({ "localBoardOptedIn": false }),
            )
            .await
            .unwrap();
        let after_opt_out = alice
            .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
            .await
            .unwrap();
        assert_eq!(after_opt_out["localBoardOptedIn"], json!(false));
        assert!(!after_opt_out["gatherings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["isLocal"] == json!(true)));
        let local_after_off = alice
            .dispatch_ipc(WindowLabel::MainShell, "feed_list", json!({ "scope": "local" }))
            .await
            .unwrap();
        assert!(local_after_off["posts"].as_array().unwrap().is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn retired_group_invite_commands_and_stranger_induction_are_rejected() {
        let alice = SovereignUiRuntime::new_temp("grp-reject-alice").await.unwrap();
        let stranger = SovereignUiRuntime::new_temp("grp-reject-stranger").await.unwrap();
        let stranger_hex = hex::encode(stranger.local_root_id().await);
        let created = alice
            .dispatch_ipc(
                WindowLabel::MainShell,
                "group_create",
                json!({ "title": "Closed Guild", "chatEnabled": true }),
            )
            .await
            .unwrap();
        let gid = created["group"]["id"].as_str().unwrap().to_string();

        // Retired commands must fail cleanly
        assert!(
            alice
                .dispatch_ipc(WindowLabel::MainShell, "group_invite_mint", json!({ "groupId": gid }))
                .await
                .is_err()
        );
        assert!(
            alice
                .dispatch_ipc(WindowLabel::MainShell, "group_invite_redeem", json!({ "inviteUri": "myc://group/v1/abc" }))
                .await
                .is_err()
        );
        assert!(
            alice
                .dispatch_ipc(
                    WindowLabel::MainShell,
                    "group_member_vouch",
                    json!({ "groupId": gid, "memberRootId": stranger_hex })
                )
                .await
                .is_err()
        );
        // Non-friend induction is strictly denied by Verus-proven kernel
        assert!(
            alice
                .dispatch_ipc(
                    WindowLabel::MainShell,
                    "group_member_induct",
                    json!({ "groupId": gid, "memberRootId": stranger_hex })
                )
                .await
                .is_err()
        );
    }
}
