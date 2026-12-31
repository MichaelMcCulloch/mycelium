// SPDX-License-Identifier: AGPL-3.0-or-later
//! Profile, recovery backup, vault lock/unlock, and device revocation IPC handlers.

#![allow(clippy::too_many_arguments, clippy::type_complexity)]


use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use mycelium_data::{
    ScopePolicy, SpacetimeScope,
};
use serde_json::{Value, json};

use crate::domain::conversations::{
    avatar_color_hex_for_seed,
    short_tag_for_root,
};
use crate::domain::posts::{extract_data_url_bytes, initials_for_name};
use crate::domain::social_graph::scrub_and_encode_profile_image;
use crate::domain::social_schema::*;
use crate::error::UiError;
use crate::fabric::port::{LocalProfileMetadata, PutRecordRequest, SpacetimeBackend};
use crate::fabric::types::{
    BackupPassphrase, CustodyAckTracking, DeviceId, DeviceLabel, DisplayName, EndpointSpec,
    EntityId, FabricHandle, MimeType, OpaqueRecordPayload, ParentFold, PersistMode, ProfileBio,
    ProfileImageBytes, RecordEditKind, RecoveryCode, RecoveryRotationPolicy, RelayClearPolicy,
    RootId, ScopeId, VaultPassphrase,
};
use crate::mycblob::parse_bao_root_hex;
use crate::runtime::*;

use super::projections::*;

struct RelayRollbackGuard {
    pending: Option<(std::sync::Arc<dyn SpacetimeBackend>, Vec<EndpointSpec>)>,
}

impl RelayRollbackGuard {
    fn arm(backend: std::sync::Arc<dyn SpacetimeBackend>, prev_relays: Vec<EndpointSpec>) -> Self {
        Self {
            pending: Some((backend, prev_relays)),
        }
    }

    fn disarm(&mut self) {
        self.pending = None;
    }

    async fn rollback_now(&mut self) {
        if let Some((backend, prev_relays)) = self.pending.take() {
            let _ = backend
                .update_endpoints(None, Some(prev_relays), RelayClearPolicy::PreserveOrReplace)
                .await;
        }
    }
}

impl Drop for RelayRollbackGuard {
    fn drop(&mut self) {
        if let Some((backend, prev_relays)) = self.pending.take()
            && let Ok(handle) = tokio::runtime::Handle::try_current()
        {
            handle.spawn(async move {
                let _ = backend
                    .update_endpoints(None, Some(prev_relays), RelayClearPolicy::PreserveOrReplace)
                    .await;
            });
        }
    }
}

impl SovereignUiRuntime {
    pub(super) async fn cmd_profile_update(&self, payload: Value) -> Result<Value, UiError> {
        let cur = self.backend.identity_snapshot().await;
        let handle = match payload
            .get("handle")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => FabricHandle::try_from_social_str(raw)?,
            None => cur.handle.clone(),
        };
        let display_name = match payload
            .get("displayName")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => DisplayName::try_from_str(raw)?,
            None => cur.display_name.clone(),
        };
        let bio = match payload.get("bio").and_then(Value::as_str) {
            Some(raw) => ProfileBio::try_from_str(raw)?,
            None => cur.bio.clone(),
        };
        let decode_profile_img = |durl_key: &str, b64_key: &str| -> Option<Vec<u8>> {
            payload
                .get(durl_key)
                .and_then(Value::as_str)
                .and_then(|s| extract_data_url_bytes(s).map(|(b, _)| b))
                .or_else(|| {
                    payload
                        .get(b64_key)
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .and_then(|s| {
                            extract_data_url_bytes(s)
                                .map(|(b, _)| b)
                                .or_else(|| BASE64_STANDARD.decode(s).ok())
                        })
                })
        };
        let avatar_raw_opt = decode_profile_img("avatarDataUrl", "avatarBase64");
        let banner_raw_opt = decode_profile_img("bannerDataUrl", "bannerBase64");
        let media_changed = avatar_raw_opt.is_some() || banner_raw_opt.is_some();

        let (avatar_bytes, avatar_mime) = if let Some(raw) = avatar_raw_opt {
            let (clean, mime, _, _) = scrub_and_encode_profile_image(&raw)?;
            (
                Some(ProfileImageBytes::try_from_vec(clean)?),
                Some(MimeType::try_from_str(&mime)?),
            )
        } else {
            (cur.avatar_bytes, cur.avatar_mime)
        };
        let (banner_bytes, banner_mime) = if let Some(raw) = banner_raw_opt {
            let (clean, mime, _, _) = scrub_and_encode_profile_image(&raw)?;
            (
                Some(ProfileImageBytes::try_from_vec(clean)?),
                Some(MimeType::try_from_str(&mime)?),
            )
        } else {
            (cur.banner_bytes, cur.banner_mime)
        };

        let rev = self
            .backend
            .update_local_profile_metadata(LocalProfileMetadata {
                handle: Some(handle.clone()),
                display_name: display_name.clone(),
                bio: bio.clone(),
                avatar_bytes: avatar_bytes.clone(),
                avatar_mime: avatar_mime.clone(),
                banner_bytes: banner_bytes.clone(),
                banner_mime: banner_mime.clone(),
            })
            .await?;

        let lrid = cur.local_root_id.into_bytes();
        let prof_scope = SpacetimeScope::feed(&lrid, SCOPE_SUBKEY_PROFILE);

        // 6NF Facet 1: `ATTR_PROFILE_META` (handle, display_name, bio, revision) — zero image bytes!
        let meta_eid = derive_profile_meta_record_id(&lrid);
        let meta_wf = {
            let guard = self.social.lock().await;
            build_profile_meta_fact_in_rel(
                &guard.rel,
                lrid,
                &ProfileMetaFacet {
                    handle: handle.as_str().to_string(),
                    display_name: display_name.as_str().to_string(),
                    bio: bio.as_str().to_string(),
                    profile_revision: rev.get(),
                },
            )?
        };
        if let Ok(encoded) = encode_rel_wire_fact(&meta_wf) {
            let _ = self
                .commit_record(
                    PutRecordRequest {
                        scope_id: ScopeId::from_raw_bytes(prof_scope),
                        entity_id: EntityId::from_raw_bytes(meta_eid),
                        parent_fold: ParentFold::zero(),
                        edit_kind: RecordEditKind::Edit,
                        policy: ScopePolicy::ContactsOrSoftBridge,
                        payload: OpaqueRecordPayload::from_vec(encoded),
                        custody_targets: Vec::new(),
                        extra_direct_peers: Vec::new(),
                        custody_ack: CustodyAckTracking::Untracked,
                    },
                    PersistMode::Immediate,
                    false,
                )
                .await;
        }

        // 6NF Facet 2: `ATTR_PROFILE_MEDIA` (CAS `Cid` FKs only) — published ONLY when avatar/banner changed!
        let media_eid = derive_profile_media_record_id(&lrid);
        let media_facet_exists = {
            let guard = self.social.lock().await;
            guard.rel.get_record(&prof_scope, &media_eid).is_some()
        };
        if media_changed || (!media_facet_exists && (avatar_bytes.is_some() || banner_bytes.is_some()))
        {
            let avatar_ref = if let (Some(ab), Some(am)) = (avatar_bytes.as_ref(), avatar_mime.as_ref()) {
                let cid = self
                    .publish_cas_blob_to_scope_if_needed(
                        prof_scope,
                        ScopePolicy::ContactsOrSoftBridge,
                        Vec::new(),
                        Vec::new(),
                        am.as_str(),
                        ab.as_bytes(),
                    )
                    .await?;
                Some(MediaRef {
                    cid,
                    mime: am.as_str().to_string(),
                    filename: None,
                    width: None,
                    height: None,
                    animated: false,
                })
            } else {
                None
            };
            let banner_ref = if let (Some(bb), Some(bm)) = (banner_bytes.as_ref(), banner_mime.as_ref()) {
                let cid = self
                    .publish_cas_blob_to_scope_if_needed(
                        prof_scope,
                        ScopePolicy::ContactsOrSoftBridge,
                        Vec::new(),
                        Vec::new(),
                        bm.as_str(),
                        bb.as_bytes(),
                    )
                    .await?;
                Some(MediaRef {
                    cid,
                    mime: bm.as_str().to_string(),
                    filename: None,
                    width: None,
                    height: None,
                    animated: false,
                })
            } else {
                None
            };
            let pmedia_wf = build_profile_media_fact(
                lrid,
                &ProfileMediaFacet {
                    avatar: avatar_ref,
                    banner: banner_ref,
                },
            )?;
            if let Ok(encoded) = encode_rel_wire_fact(&pmedia_wf) {
                let _ = self
                    .commit_record(
                        PutRecordRequest {
                            scope_id: ScopeId::from_raw_bytes(prof_scope),
                            entity_id: EntityId::from_raw_bytes(media_eid),
                            parent_fold: ParentFold::zero(),
                            edit_kind: RecordEditKind::Edit,
                            policy: ScopePolicy::ContactsOrSoftBridge,
                            payload: OpaqueRecordPayload::from_vec(encoded),
                            custody_targets: Vec::new(),
                            extra_direct_peers: Vec::new(),
                            custody_ack: CustodyAckTracking::Untracked,
                        },
                        PersistMode::Immediate,
                        false,
                    )
                    .await;
            }
        }

        self.sync_backend_caches().await;
        self.sync_local_display_name_to_backend().await;
        self.publish_self_dht_author_record().await;

        let canon_handle = canonical_handle_or_empty(handle.as_str());
        let profile_json = json!({
            "handle": handle,
            "canonicalHandle": canon_handle,
            "shortTag": short_tag_for_root(&lrid),
            "displayName": display_name,
            "initials": initials_for_name(display_name.as_str(), handle.as_str()),
            "bio": bio,
            "avatarDataUrl": hydrate_data_url_opt(
                avatar_bytes.as_ref().map(ProfileImageBytes::as_bytes),
                avatar_mime.as_ref().map(MimeType::as_str),
            ),
            "avatarColorHex": avatar_color_hex_for_seed(&hex::encode(lrid)),
            "bannerDataUrl": hydrate_data_url_opt(
                banner_bytes.as_ref().map(ProfileImageBytes::as_bytes),
                banner_mime.as_ref().map(MimeType::as_str),
            ),
            "revision": rev.get(),
        });
        emit_wrapped(&self.events_tx, "profile_updated", profile_json.clone());
        emit_wrapped(
            &self.events_tx,
            "feed_updated",
            json!({ "source": "profile_update" }),
        );
        Ok(json!({ "ok": true, "profile": profile_json }))
    }

    pub(super) async fn cmd_profile_recovery_code_get(&self, payload: Value) -> Result<Value, UiError> {
        let rotate = payload
            .get("rotateCode")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let policy = if rotate {
            RecoveryRotationPolicy::RotateSecret
        } else {
            RecoveryRotationPolicy::PreserveExisting
        };
        let (code, slot_id, rev) = self.backend.get_recovery_code_info(policy).await?;
        Ok(json!({
            "ok": true,
            "recoveryCode": code.as_str(),
            "slotIdHex": hex::encode(slot_id.as_bytes()),
            "revision": rev.get(),
        }))
    }

    pub(super) async fn cmd_profile_backup_publish(&self, payload: Value) -> Result<Value, UiError> {
        let rotate = payload
            .get("rotateCode")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let policy = if rotate {
            RecoveryRotationPolicy::RotateSecret
        } else {
            RecoveryRotationPolicy::PreserveExisting
        };
        let (code, slot_id, rev, _cnt) = self.backend.publish_identity_backup(policy).await?;
        self.sync_backend_caches().await;
        Ok(json!({
            "ok": true,
            "recoveryCode": code.as_str(),
            "slotIdHex": hex::encode(slot_id.as_bytes()),
            "revision": rev.get(),
        }))
    }

    pub(super) async fn cmd_profile_backup_restore(&self, payload: Value) -> Result<Value, UiError> {
        let code_str = payload
            .get("recoveryCode")
            .and_then(Value::as_str)
            .ok_or_else(|| UiError::InvalidIpcRequest("missing `recoveryCode`".into()))?;
        let recovery_code = RecoveryCode::try_from_str(code_str)?;
        let device_label = payload
            .get("deviceLabel")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(DeviceLabel::try_from_str)
            .transpose()?;
        let candidate_relays_opt: Option<Vec<EndpointSpec>> = match payload
            .get("relayAddrs")
            .or_else(|| payload.get("relays"))
        {
            Some(Value::Array(arr)) => {
                let mut specs = Vec::with_capacity(arr.len());
                for item in arr {
                    if let Some(s) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                        specs.push(EndpointSpec::try_from_str(s)?);
                    }
                }
                (!specs.is_empty()).then_some(specs)
            }
            Some(Value::String(raw)) => {
                let mut specs = Vec::new();
                for part in raw.split(',') {
                    let s = part.trim();
                    if !s.is_empty() {
                        specs.push(EndpointSpec::try_from_str(s)?);
                    }
                }
                (!specs.is_empty()).then_some(specs)
            }
            _ => None,
        };
        let mut relay_rollback = if let Some(candidate_relays) = candidate_relays_opt {
            let prev = self.backend.identity_snapshot().await.relay_addrs;
            let mut guard = RelayRollbackGuard::arm(std::sync::Arc::clone(&self.backend), prev);
            if let Err(err) = self
                .backend
                .update_endpoints(
                    None,
                    Some(candidate_relays),
                    RelayClearPolicy::PreserveOrReplace,
                )
                .await
            {
                guard.rollback_now().await;
                return Err(err);
            }
            Some(guard)
        } else {
            None
        };
        let (root_id, handle, rev) = match self
            .backend
            .restore_identity_backup(&recovery_code, device_label)
            .await
        {
            Ok(res) => {
                if let Some(ref mut guard) = relay_rollback {
                    guard.disarm();
                }
                res
            }
            Err(err) => {
                if let Some(ref mut guard) = relay_rollback {
                    guard.rollback_now().await;
                }
                return Err(err);
            }
        };
        self.sync_backend_caches().await;
        Ok(json!({
            "ok": true,
            "rootId": hex::encode(root_id.as_bytes()),
            "handle": handle,
            "revision": rev.get(),
        }))
    }

    pub(super) async fn cmd_account_backup_export(&self, payload: Value) -> Result<Value, UiError> {
        let pass_raw = payload
            .get("passphrase")
            .and_then(Value::as_str)
            .ok_or_else(|| UiError::InvalidIpcRequest("missing `passphrase`".into()))?;
        let typed_pass = BackupPassphrase::try_from_str(pass_raw)?;
        self.backend.flush_pending_persistence().await;
        let sealed = self.backend.export_portable_backup(&typed_pass).await?;
        let snap = self.backend.identity_snapshot().await;
        let handle = snap.handle.as_str().to_string();
        let display_name = snap.display_name.as_str().to_string();
        let root_hex = hex::encode(snap.local_root_id.as_bytes());
        let raw_slug = handle
            .trim_start_matches('@')
            .strip_suffix(".myc")
            .unwrap_or_else(|| handle.trim_start_matches('@'));
        let cleaned: String = raw_slug
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c.to_ascii_lowercase()
                } else {
                    '-'
                }
            })
            .collect();
        let trimmed_slug = cleaned.trim_matches('-');
        let clean_handle_slug = if trimmed_slug.is_empty() {
            &root_hex[..12]
        } else {
            trimmed_slug
        };
        let filename = format!("mycelium-backup-{clean_handle_slug}.mycbak");
        let b64 = BASE64_STANDARD.encode(sealed.as_bytes());
        Ok(json!({
            "ok": true,
            "status": "exported",
            "filename": filename,
            "backupBase64": b64,
            "byteLen": sealed.len_bytes().get(),
            "rootId": root_hex,
            "handle": handle,
            "displayName": display_name,
        }))
    }


    pub(super) async fn cmd_vault_status(&self) -> Result<Value, UiError> {
        let snap = self.backend.identity_snapshot().await;
        Ok(json!({
            "ok": true,
            "vaultUnlocked": snap.vault_status.is_unlocked(),
            "zone3Online": snap.zone3_status.is_online(),
            "spooledInboxCount": snap.spooled_inbox_count,
            "currentEpoch": snap.current_epoch,
        }))
    }

    pub(super) async fn cmd_vault_unlock(&self, payload: Value) -> Result<Value, UiError> {
        let pass_raw = payload
            .get("passphrase")
            .and_then(Value::as_str)
            .unwrap_or("mycelium-default-passphrase");
        let pass = VaultPassphrase::from_str_slice(pass_raw);
        let (drained, _) = self.backend.vault_unlock(&pass).await?;
        Ok(json!({
            "ok": true,
            "vaultUnlocked": true,
            "drainedInboxCount": drained.get()
        }))
    }

    pub(super) async fn cmd_vault_lock(&self) -> Result<Value, UiError> {
        self.backend.vault_lock().await?;
        Ok(json!({ "ok": true, "vaultUnlocked": false, "zone3Online": true }))
    }

    pub(super) async fn cmd_device_revoke(&self, payload: Value) -> Result<Value, UiError> {
        let did_str = payload
            .get("deviceId")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| UiError::InvalidIpcRequest("missing `deviceId`".into()))?;
        let target_did = parse_bao_root_hex(did_str)?;
        let active_explicit_scopes: Vec<(ScopeId, Vec<RootId>)> = {
            let guard = self.social.lock().await;
            guard
                .rel
                .attr_facts(ATTR_CHANNEL_META)
                .into_iter()
                .filter_map(|f| {
                    let cm = f.decode_value::<ChannelMetaFacet>().ok()?;
                    matches!(cm.kind, ChannelKind::Group(_)).then(|| {
                        (
                            ScopeId::from_raw_bytes(f.primary_entity),
                            cm.member_roots
                                .into_iter()
                                .map(RootId::from_raw_bytes)
                                .collect(),
                        )
                    })
                })
                .collect()
        };
        let new_epoch = self
            .backend
            .revoke_device(DeviceId::from_raw_bytes(target_did), active_explicit_scopes)
            .await?;
        self.sync_backend_caches().await;
        let linked_devices = {
            let guard = self.social.lock().await;
            build_linked_devices_json(&guard)
        };
        let res = json!({
            "ok": true,
            "revokedDeviceId": hex::encode(target_did),
            "deviceEpoch": new_epoch.get(),
            "linkedDevices": linked_devices,
        });
        emit_wrapped(&self.events_tx, "device_revoked", res.clone());
        Ok(res)
    }
}
