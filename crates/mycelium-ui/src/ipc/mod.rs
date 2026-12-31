// SPDX-License-Identifier: AGPL-3.0-or-later
//! Exhaustive IPC command router, shared JSON argument helpers, and domain handler modules
//! for [`SovereignUiRuntime`]. Strictly acyclic: `ipc::* -> runtime -> (domain, fabric, transport)`.

pub mod airshare;
pub mod gatherings;
pub mod groups;
pub mod mesh_admin;
pub mod messaging;
pub mod onboarding;
pub(crate) mod projections;
pub mod social;
pub mod tribunal;

use mycelium_data::ScopePolicy;
use serde_json::{Value, json};

use crate::cap_isolation::{
    VerifiedWindowCapPermit, WindowLabel, enforce_window_command_capability,
};
use crate::error::{
    UiError, friendly_pair_error, friendly_recovery_error, sanitize_user_facing_error,
};
use crate::fabric::types::{CasCid, RootId};
use crate::runtime::SovereignUiRuntime;
use projections::ResolvedQuoteCandidate;

/// Format an IPC failure into the canonical consumer-safe `{ "ok": false, "error": ... }` envelope.
#[must_use]
pub fn format_ipc_error_response(cmd: &str, err: &UiError) -> Value {
    let raw = err.to_string();
    let msg = match cmd {
        "account_recover" | "profile_backup_restore" | "account_backup_import" => {
            friendly_recovery_error(&raw)
        }
        "pair_ticket_connect" => friendly_pair_error(&raw),
        _ => err.user_facing_message(),
    };
    json!({
        "ok": false,
        "error": msg,
    })
}

fn sanitize_ipc_response_errors(cmd: &str, mut val: Value) -> Value {
    if val.get("ok") == Some(&Value::Bool(false))
        && let Some(err_str) = val.get("error").and_then(Value::as_str).map(ToString::to_string)
    {
        let clean = match cmd {
            "account_recover" | "profile_backup_restore" | "account_backup_import" => {
                friendly_recovery_error(&err_str)
            }
            "pair_ticket_connect" => friendly_pair_error(&err_str),
            _ => sanitize_user_facing_error(&err_str, ""),
        };
        if let Some(obj) = val.as_object_mut() {
            obj.insert("error".into(), json!(clean));
        }
    }
    val
}

macro_rules! define_runtime_ipc_router {
    (($self_id:ident, $payload_id:ident) { $( $name:literal => $handler:expr, )* }) => {
        pub const DISPATCHED_RUNTIME_IPC_CMDS: &[&str] = &[ $( $name ),* ];

        async fn route_runtime_ipc_command(
            $self_id: &SovereignUiRuntime,
            cap_permit: VerifiedWindowCapPermit,
            cmd: &str,
            $payload_id: Value,
        ) -> Result<Value, UiError> {
            let _consumed_cap = (
                cap_permit.window_code(),
                cap_permit.perm_idx(),
                cap_permit.consume(),
            );
            match cmd {
                $( $name => $handler.await, )*
                other => Err(UiError::InvalidIpcRequest(format!("unknown command `{other}`"))),
            }
        }
    };
}

define_runtime_ipc_router!((rt, p) {
    "initial_state" => rt.cmd_initial_state(),
    "ui_focus_state" => rt.cmd_ui_focus_state(p),
    "privacy_settings_update" => rt.cmd_privacy_settings_update(p),
    "emoji_catalog" => rt.cmd_emoji_catalog(p),
    "emoji_preferences_update" => rt.cmd_emoji_preferences_update(p),
    "peer_inspect" => rt.cmd_peer_inspect(p),
    "feed_list" => rt.cmd_feed_list(p),
    "feed_thread" => rt.cmd_feed_thread(p),
    "feed_search" => rt.cmd_feed_search(p),
    "feed_publish" => rt.cmd_feed_publish(p),
    "feed_edit" => rt.cmd_feed_edit(p),
    "feed_delete" => rt.cmd_feed_delete(p),
    "feed_comment" => rt.cmd_feed_comment(p),
    "feed_repost" => rt.cmd_feed_repost(p),
    "feed_unrepost" => rt.cmd_feed_unrepost(p),
    "feed_react" => rt.cmd_feed_react(p),
    "post_link_mint" => rt.cmd_post_link_mint(p),
    "post_link_open" => rt.cmd_post_link_open(p),
    "wall_post_publish" => rt.cmd_wall_post_publish(p),
    "wall_post_edit" => rt.cmd_wall_post_edit(p),
    "wall_post_delete" => rt.cmd_wall_post_delete(p),
    "profile_update" => rt.cmd_profile_update(p),
    "profile_recovery_code_get" => rt.cmd_profile_recovery_code_get(p),
    "profile_backup_publish" => rt.cmd_profile_backup_publish(p),
    "profile_backup_restore" => rt.cmd_profile_backup_restore(p),
    "account_backup_export" => rt.cmd_account_backup_export(p),
    "pair_ticket_mint" => rt.cmd_pair_ticket_mint(p),
    "pair_ticket_rotate" => rt.cmd_pair_ticket_rotate(p),
    "pair_ticket_connect" => rt.cmd_pair_ticket_connect(p),
    "friend_invite_accept" => rt.cmd_friend_invite_accept(p),
    "friend_invite_decline" => rt.cmd_friend_invite_decline(p),
    "qr_decode_gray" => rt.cmd_qr_decode_gray(p),
    "mesh_update_endpoints" => rt.cmd_mesh_update_endpoints(p),
    "media_upload_scrub" => rt.cmd_media_upload_scrub(p),
    "mycblob_range_read" => rt.cmd_mycblob_range_read(p),
    "chat_send" => rt.cmd_chat_send(p),
    "chat_edit" => rt.cmd_chat_edit(p),
    "chat_delete" => rt.cmd_chat_delete(p),
    "chat_react" => rt.cmd_chat_react(p),
    "conversation_pin_toggle" => rt.cmd_conversation_pin_toggle(p),
    "conversation_archive_toggle" => rt.cmd_conversation_archive_toggle(p),
    "conversation_delete" => rt.cmd_conversation_delete(p),
    "gathering_create" => rt.cmd_gathering_create(p),
    "gathering_invite" => rt.cmd_gathering_invite(p),
    "gathering_edit" => rt.cmd_gathering_edit(p),
    "gathering_delete" => rt.cmd_gathering_delete(p),
    "gathering_rsvp" => rt.cmd_gathering_rsvp(p),
    "gathering_checkin_qr" => rt.cmd_gathering_checkin_qr(p),
    "gathering_checkin_scan" => rt.cmd_gathering_checkin_scan(p),
    "friend_follow" => rt.cmd_author_follow(p, true),
    "friend_unfollow" => rt.cmd_author_follow(p, false),
    "friend_remove" => rt.cmd_friend_remove(p),
    "friend_introduce" => rt.cmd_friend_introduce(p),
    "introduction_accept" => rt.cmd_introduction_accept(p),
    "introduction_reject" => rt.cmd_introduction_reject(p),
    "author_follow" => rt.cmd_author_follow(p, true),
    "author_unfollow" => rt.cmd_author_follow(p, false),
    "account_mute_toggle" => rt.cmd_account_mute(p, None),
    "account_mute" => rt.cmd_account_mute(p, Some(true)),
    "account_unmute" => rt.cmd_account_mute(p, Some(false)),
    "account_block" => rt.cmd_account_block(p),
    "account_unblock" => rt.cmd_account_unblock(p),
    "context_note_add" => rt.cmd_context_note_add(p),
    "context_note_rate" => rt.cmd_context_note_rate(p),
    "content_report_submit" => rt.cmd_content_report_submit(p),
    "review_opt_in_set" => rt.cmd_review_opt_in_set(p),
    "tribunal_inbox_list" => rt.cmd_tribunal_inbox_list(p),
    "tribunal_vote_commit" => rt.cmd_tribunal_vote_commit(p),
    "apk_update_status" => rt.cmd_apk_update_status(),
    "apk_register_installed" => rt.cmd_apk_register_installed(p),
    "apk_seed_release_manifest" => rt.cmd_apk_seed_release_manifest(p),
    "apk_update_prepare_install" => rt.cmd_apk_update_prepare_install(p),
    "exodus_import" => rt.cmd_exodus_import(p),
    "vault_status" => rt.cmd_vault_status(),
    "vault_unlock" => rt.cmd_vault_unlock(p),
    "vault_lock" => rt.cmd_vault_lock(),
    "device_revoke" => rt.cmd_device_revoke(p),
    "group_create" => rt.cmd_group_create(p),
    "group_update" => rt.cmd_group_update(p),
    "group_member_induct" => rt.cmd_group_member_induct(p),
    "group_induction_accept" => rt.cmd_group_induction_accept(p),
    "group_induction_decline" => rt.cmd_group_induction_decline(p),
    "group_member_remove" => rt.cmd_group_member_remove(p),
    "group_role_update" => rt.cmd_group_role_update(p),
    "group_leave" => rt.cmd_group_leave(p),
    "local_board_prefs_update" => rt.cmd_local_board_prefs_update(p),
    "local_post_publish" => rt.cmd_local_post_publish(p),
    "local_actor_block_purge" => rt.cmd_local_actor_block_purge(p),
    "airshare_receive_start" => rt.cmd_airshare_receive_start(p),
    "airshare_receive_stop" => rt.cmd_airshare_receive_stop(p),
    "airshare_offer_create" => rt.cmd_airshare_offer_create(p),
    "airshare_offer_receive" => rt.cmd_airshare_offer_receive(p),
    "airshare_offer_accept" => rt.cmd_airshare_offer_accept(p),
    "airshare_offer_decline" => rt.cmd_airshare_offer_decline(p),
    "airshare_status" => rt.cmd_airshare_status(p),
    "airshare_item_export" => rt.cmd_airshare_item_export(p),
});

impl SovereignUiRuntime {
    pub(super) async fn ensure_quote_fallback_media_in_scope(
        &self,
        scope_id: [u8; 32],
        policy: ScopePolicy,
        custody_targets: Vec<RootId>,
        extra_direct_peers: Vec<RootId>,
        cand: &ResolvedQuoteCandidate,
    ) -> Result<(), UiError> {
        if let Some((ref mime, ref bytes)) = cand.inline_fallback_bytes {
            let _ = self
                .publish_cas_blob_to_scope_if_needed(
                    scope_id,
                    policy,
                    custody_targets,
                    extra_direct_peers,
                    mime,
                    bytes,
                )
                .await?;
        } else if let Some(ref fm) = cand.quote_ref.fallback_media
            && let Ok(Some((mime, bytes, _))) = self
                .backend
                .get_cas_blob(CasCid::from_raw_bytes(fm.cid.0))
        {
            let _ = self
                .publish_cas_blob_to_scope_if_needed(
                    scope_id,
                    policy,
                    custody_targets,
                    extra_direct_peers,
                    mime.as_str(),
                    &bytes,
                )
                .await?;
        }
        Ok(())
    }

    pub async fn dispatch_ipc(
        &self,
        window: WindowLabel,
        cmd: &str,
        payload: Value,
    ) -> Result<Value, UiError> {
        let cap_permit = enforce_window_command_capability(window, cmd)?;
        if matches!(
            cmd,
            "airshare_receive_start" | "airshare_offer_create" | "airshare_offer_accept"
        ) {
            let guard = self.social.lock().await;
            tribunal::enforce_commons_reach_unrestricted(&guard)?;
        }
        route_runtime_ipc_command(self, cap_permit, cmd, payload)
            .await
            .map(|val| sanitize_ipc_response_errors(cmd, val))
    }

    /// Dispatch an IPC command and always return a consumer-safe JSON envelope
    /// (`{ "ok": false, "error": <sanitized> }` on error).
    pub async fn dispatch_ipc_envelope(
        &self,
        window: WindowLabel,
        cmd: &str,
        payload: Value,
    ) -> Value {
        match self.dispatch_ipc(window, cmd, payload).await {
            Ok(val) => val,
            Err(err) => format_ipc_error_response(cmd, &err),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;
    use crate::cap_isolation::{ALL_REGISTERED_IPC_CMDS, required_ipc_permission_for_command};

    #[test]
    fn dispatched_ipc_commands_match_capability_table_bijectively() {
        const LIFECYCLE_PRE_RUNTIME_CMDS: &[&str] = &[
            "node_lifecycle_status",
            "account_create",
            "account_recover",
            "account_backup_import",
        ];
        let registered: BTreeSet<&str> = ALL_REGISTERED_IPC_CMDS.iter().copied().collect();
        assert_eq!(registered.len(), ALL_REGISTERED_IPC_CMDS.len(), "no duplicate registered IPC commands");

        let mut dispatched = BTreeSet::new();
        for &cmd in DISPATCHED_RUNTIME_IPC_CMDS {
            assert!(dispatched.insert(cmd), "duplicate command `{cmd}` in dispatch_ipc");
            assert!(
                registered.contains(cmd),
                "dispatched command `{cmd}` missing from ALL_REGISTERED_IPC_CMDS"
            );
            assert!(
                required_ipc_permission_for_command(cmd).is_some(),
                "dispatched command `{cmd}` missing permission in cap_isolation"
            );
        }

        for &cmd in &registered {
            assert!(
                dispatched.contains(cmd) || LIFECYCLE_PRE_RUNTIME_CMDS.contains(&cmd),
                "registered command `{cmd}` is neither dispatched in dispatch_ipc nor handled by lifecycle router"
            );
        }
        assert_eq!(
            dispatched.len() + LIFECYCLE_PRE_RUNTIME_CMDS.len(),
            ALL_REGISTERED_IPC_CMDS.len()
        );
    }
}
