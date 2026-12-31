//! Tauri v2 Zero-Iframe CSP & Single-Capability-File-Per-Window Verifier. Embeds `tauri/tauri.conf.json`, `tauri/capabilities/main-shell.json`...
use std::collections::BTreeSet;
use serde::{Deserialize, Serialize};
use crate::error::UiError;
pub use crate::verified_client_fsm::{
    IPC_WINDOW_MAIN_SHELL, IPC_WINDOW_VAULT_ADMIN, TAURI_MAIN_SHELL_PERM_COUNT,
    TAURI_TOTAL_PERM_COUNT, VerifiedIpcCapMachine, VerifiedWindowCapPermit,
};
/// Embedded Tauri v2 configuration manifest.
pub const TAURI_CONF_JSON: &str = include_str!("../tauri/tauri.conf.json");
/// Embedded single-capability manifest for `main-shell`.
pub const MAIN_SHELL_CAP_JSON: &str = include_str!("../tauri/capabilities/main-shell.json");
/// Embedded single-capability manifest for `vault-admin`.
pub const VAULT_ADMIN_CAP_JSON: &str = include_str!("../tauri/capabilities/vault-admin.json");
/// Exact zero-iframe Trusted Types CSP string required by README Section 11.2.
pub const EXPECTED_TAURI_CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' mycblob:; media-src 'self' mycblob:; font-src 'self'; connect-src ipc: http://ipc.localhost; frame-src 'none'; child-src 'none'; object-src 'none'; require-trusted-types-for 'script'; trusted-types mycelium-ui-policy";
/// Privileged `vault-admin` permissions strictly forbidden in `main-shell`.
pub const VAULT_ADMIN_ONLY_PERMISSIONS: &[&str] = &[
    "mycelium:allow-vault-status", "mycelium:allow-vault-unlock", "mycelium:allow-vault-lock", "mycelium:allow-vault-sigchain-rotate",
    "mycelium:allow-vault-guardian-recover", "mycelium:allow-cohort-seed-mint", "mycelium:allow-cap-revoke-epoch-rotate",
];
/// Social/Room/Applet `main-shell` permissions strictly forbidden in `vault-admin`.
pub const MAIN_SHELL_ONLY_PERMISSIONS: &[&str] = &[
    "mycelium:allow-room-read", "mycelium:allow-room-theme-write", "mycelium:allow-feed-list", "mycelium:allow-feed-publish", "mycelium:allow-search-trigrams",
    "mycelium:allow-applet-viewmodel-render", "mycelium:allow-cohort-inspect", "mycelium:allow-symbiosis-telemetry", "mycelium:allow-mycblob-range-read",
    "mycelium:allow-pair-mesh", "mycelium:allow-media-upload", "mycelium:allow-feed-react", "mycelium:allow-gathering-story-write", "mycelium:allow-chat-write",
    "mycelium:allow-gathering-write", "mycelium:allow-exodus-import",
];
/// IPC window label backed by [`VerifiedIpcCapMachine`].
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)] pub enum WindowLabel {
    /// Social, Room, feed, search, and sandboxed Wasm applet window (`"main-shell"`).
    #[serde(rename = "main-shell")] MainShell,
    /// Isolated Four-Zone Vault custody & `CapRevoke` window (`"vault-admin"`).
    #[serde(rename = "vault-admin")] VaultAdmin, } impl WindowLabel {
    /// Canonical Tauri window label string.
    #[must_use] pub const fn as_str(self) -> &'static str { match self { Self::MainShell => "main-shell", Self::VaultAdmin => "vault-admin", } }
    /// Parse a window label string (`"main-shell"` or `"vault-admin"`).
    pub fn parse(raw: &str) -> Result<Self, UiError> {
        match raw.trim() {
            "main-shell" => Ok(Self::MainShell), "vault-admin" => Ok(Self::VaultAdmin),
            other => Err(UiError::InvalidIpcRequest(format!("unknown window label `{other}`"))),
        }
    }
}
/// Parsed Tauri v2 capability manifest (`tauri/capabilities/*.json`).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)] pub struct TauriCapabilityManifest {
    /// Capability identifier (must match the single window label).
    pub identifier: String,
    /// Bound window labels (must have length 1).
    pub windows: Vec<String>,
    /// Explicit permission strings granted to the window.
    pub permissions: Vec<String>,
}
#[derive(Deserialize)] struct TauriConfRoot { app: TauriAppConfig, plugins: Option<TauriPluginsConfig>, }
#[derive(Deserialize)] #[serde(rename_all = "camelCase")] struct TauriAppConfig {
    with_global_tauri: Option<bool>, windows: Vec<TauriWindowDef>, security: TauriSecurityConfig,
}
#[derive(Deserialize)] struct TauriWindowDef { label: String, }
#[derive(Deserialize)] #[serde(rename_all = "camelCase")] struct TauriSecurityConfig {
    csp: String, asset_protocol: TauriAssetProtocolConfig, dangerous_disable_asset_csp_modification: Option<bool>, capabilities: Vec<String>,
}
#[derive(Deserialize)] struct TauriAssetProtocolConfig { enable: bool, }
#[derive(Deserialize)] struct TauriPluginsConfig { mycblob: Option<MycblobPluginConfig>, }
#[derive(Deserialize)] #[serde(rename_all = "camelCase")] struct MycblobPluginConfig { scheme: String, range_requests: bool, zero_iframes: bool, }
/// Verified and parsed Tauri v2 configuration and per-window capability manifests.
#[derive(Clone, Debug, PartialEq, Eq)] pub struct VerifiedTauriManifests {
    /// Verified `app.security.csp` string.
    pub csp: String,
    /// Verified `main-shell` capability manifest.
    pub main_shell_cap: TauriCapabilityManifest,
    /// Verified `vault-admin` capability manifest.
    pub vault_admin_cap: TauriCapabilityManifest, } impl VerifiedTauriManifests {
    /// Derive the loopback HTTP Content-Security-Policy from the verified Tauri CSP,
    #[must_use] pub fn loopback_http_csp(&self) -> String {
        self.csp.replace(
                "connect-src ipc: http://ipc.localhost;", "connect-src 'self' ipc: http://ipc.localhost;",
            ).replace("img-src 'self' mycblob:;", "img-src 'self' data: blob: mycblob:;")
            .replace("media-src 'self' mycblob:;", "media-src 'self' data: blob: mycblob:;")
    }
}
/// Parse and strictly verify the embedded `tauri.conf.json`, `capabilities/main-shell.json`,
pub fn verify_embedded_tauri_security_config() -> Result<VerifiedTauriManifests, UiError> {
    let conf: TauriConfRoot = serde_json::from_str(TAURI_CONF_JSON).map_err(|e| { UiError::SecurityManifestInvalid(format!("invalid tauri.conf.json: {e}")) })?;
    let main_cap: TauriCapabilityManifest = serde_json::from_str(MAIN_SHELL_CAP_JSON)
        .map_err(|e| UiError::SecurityManifestInvalid(format!("invalid main-shell.json: {e}")))?;
    let vault_cap: TauriCapabilityManifest = serde_json::from_str(VAULT_ADMIN_CAP_JSON)
        .map_err(|e| UiError::SecurityManifestInvalid(format!("invalid vault-admin.json: {e}")))?;
    if conf.app.security.csp != EXPECTED_TAURI_CSP {
        return Err(UiError::SecurityManifestInvalid(format!("CSP mismatch: expected `{EXPECTED_TAURI_CSP}`, got `{}`", conf.app.security.csp)));
    }
    if conf.app.with_global_tauri != Some(false) { return Err(UiError::SecurityManifestInvalid("app.withGlobalTauri must be false".into())); }
    if conf.app.security.asset_protocol.enable { return Err(UiError::SecurityManifestInvalid("app.security.assetProtocol.enable must be false".into())); }
    if conf.app.security.dangerous_disable_asset_csp_modification != Some(false) {
        return Err(UiError::SecurityManifestInvalid("dangerousDisableAssetCspModification must be false".into()));
    }
    let mycblob_cfg = conf.plugins.and_then(|p| p.mycblob).ok_or_else(|| UiError::SecurityManifestInvalid("missing plugins.mycblob config".into()))?;
    if mycblob_cfg.scheme != "mycblob" || !mycblob_cfg.range_requests || !mycblob_cfg.zero_iframes {
        return Err(UiError::SecurityManifestInvalid("plugins.mycblob must enforce scheme=mycblob, rangeRequests=true, zeroIframes=true".into()));
    }
    let declared_windows: BTreeSet<&str> = conf.app.windows.iter().map(|w| w.label.as_str()).collect();
    if !declared_windows.contains("main-shell") || !declared_windows.contains("vault-admin") {
        return Err(UiError::SecurityManifestInvalid("tauri.conf.json must declare main-shell and vault-admin windows".into()));
    }
    if conf.app.security.capabilities.len() != 2 {
        return Err(UiError::SecurityManifestInvalid(format!(
            "expected exactly 2 capability files (1 per window), found {}", conf.app.security.capabilities.len()
        )));
    }
    let caps = [&main_cap, &vault_cap];
    let mut main_count = 0usize;
    let mut vault_count = 0usize;
    for cap in caps {
        if cap.windows.len() != 1 {
            return Err(UiError::SecurityManifestInvalid(format!("capability `{}` must bind to exactly 1 window, found {}", cap.identifier, cap.windows.len())));
        }
        match cap.windows[0].as_str() {
            "main-shell" => main_count += 1, "vault-admin" => vault_count += 1,
            other => { return Err(UiError::SecurityManifestInvalid(format!("capability `{}` targets unknown window `{other}`", cap.identifier))); }
        }
    }
    if main_count != 1 || vault_count != 1 { return Err(UiError::SecurityManifestInvalid("each window must map to exactly 1 capability file".into())); }
    let main_perms: BTreeSet<&str> = main_cap.permissions.iter().map(String::as_str).collect();
    let vault_perms: BTreeSet<&str> = vault_cap.permissions.iter().map(String::as_str).collect();
    for &priv_perm in VAULT_ADMIN_ONLY_PERMISSIONS {
        if main_perms.contains(priv_perm) {
            return Err(UiError::SecurityManifestInvalid(format!("privilege boundary violation: main-shell contains `{priv_perm}`")));
        }
        if !vault_perms.contains(priv_perm) {
            return Err(UiError::SecurityManifestInvalid(format!("vault-admin missing required permission `{priv_perm}`")));
        }
    }
    for &social_perm in MAIN_SHELL_ONLY_PERMISSIONS {
        if vault_perms.contains(social_perm) {
            return Err(UiError::SecurityManifestInvalid(format!("privilege boundary violation: vault-admin contains `{social_perm}`")));
        }
        if !main_perms.contains(social_perm) {
            return Err(UiError::SecurityManifestInvalid(format!("main-shell missing required permission `{social_perm}`")));
        }
    }
    let cross_boundary_leak = VAULT_ADMIN_ONLY_PERMISSIONS.iter().any(|p| main_perms.contains(p))
        || MAIN_SHELL_ONLY_PERMISSIONS.iter().any(|p| vault_perms.contains(p));
    let missing_required_perm = MAIN_SHELL_ONLY_PERMISSIONS.len() != TAURI_MAIN_SHELL_PERM_COUNT as usize
        || VAULT_ADMIN_ONLY_PERMISSIONS.iter().any(|p| !vault_perms.contains(p))
        || MAIN_SHELL_ONLY_PERMISSIONS.iter().any(|p| !main_perms.contains(p));
    let _cap_fsm = VerifiedIpcCapMachine::new();
    if !VerifiedIpcCapMachine::validate_tauri_csp_and_caps(
        conf.app.security.csp == EXPECTED_TAURI_CSP,
        conf.app.with_global_tauri == Some(false),
        conf.app.security.asset_protocol.enable,
        conf.app.security.dangerous_disable_asset_csp_modification != Some(false),
        mycblob_cfg.zero_iframes,
        main_count,
        vault_count,
        cross_boundary_leak,
        missing_required_perm,
    ) {
        return Err(UiError::SecurityManifestInvalid("Tauri security manifest gate rejected config".into()));
    }
    Ok(VerifiedTauriManifests { csp: conf.app.security.csp, main_shell_cap: main_cap, vault_admin_cap: vault_cap, })
}
/// Typed Tauri v2 IPC permission token partitioning `main-shell` and `vault-admin`.
#[repr(u8)] #[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)] pub enum IpcPermission {
    RoomRead = 0, RoomThemeWrite = 1, FeedList = 2, FeedPublish = 3, SearchTrigrams = 4, AppletViewmodelRender = 5, CohortInspect = 6, SymbiosisTelemetry = 7,
    MycblobRangeRead = 8, PairMesh = 9, MediaUpload = 10, FeedReact = 11, GatheringStoryWrite = 12, ChatWrite = 13, GatheringWrite = 14, ExodusImport = 15,
    VaultStatus = 16, VaultUnlock = 17, VaultLock = 18, VaultSigchainRotate = 19, VaultGuardianRecover = 20, CohortSeedMint = 21, CapRevokeEpochRotate = 22,
}
impl IpcPermission {
    /// Total count of distinct IPC permissions (`16` `main-shell` + `7` `vault-admin` = `23`).
    pub const COUNT: u8 = TAURI_TOTAL_PERM_COUNT;
    /// Construct from ordinal index `0..23`.
    #[must_use] pub const fn from_index(idx: u8) -> Option<Self> {
        match idx {
            0 => Some(Self::RoomRead), 1 => Some(Self::RoomThemeWrite), 2 => Some(Self::FeedList), 3 => Some(Self::FeedPublish),
            4 => Some(Self::SearchTrigrams), 5 => Some(Self::AppletViewmodelRender), 6 => Some(Self::CohortInspect), 7 => Some(Self::SymbiosisTelemetry),
            8 => Some(Self::MycblobRangeRead), 9 => Some(Self::PairMesh), 10 => Some(Self::MediaUpload), 11 => Some(Self::FeedReact),
            12 => Some(Self::GatheringStoryWrite), 13 => Some(Self::ChatWrite), 14 => Some(Self::GatheringWrite), 15 => Some(Self::ExodusImport),
            16 => Some(Self::VaultStatus), 17 => Some(Self::VaultUnlock), 18 => Some(Self::VaultLock), 19 => Some(Self::VaultSigchainRotate),
            20 => Some(Self::VaultGuardianRecover), 21 => Some(Self::CohortSeedMint), 22 => Some(Self::CapRevokeEpochRotate), _ => None,
        }
    }
    /// Canonical Tauri permission identifier string.
    #[must_use] pub const fn as_str(self) -> &'static str {
        match self {
            Self::RoomRead => "mycelium:allow-room-read", Self::RoomThemeWrite => "mycelium:allow-room-theme-write",
            Self::FeedList => "mycelium:allow-feed-list", Self::FeedPublish => "mycelium:allow-feed-publish",
            Self::SearchTrigrams => "mycelium:allow-search-trigrams", Self::AppletViewmodelRender => "mycelium:allow-applet-viewmodel-render",
            Self::CohortInspect => "mycelium:allow-cohort-inspect", Self::SymbiosisTelemetry => "mycelium:allow-symbiosis-telemetry",
            Self::MycblobRangeRead => "mycelium:allow-mycblob-range-read", Self::PairMesh => "mycelium:allow-pair-mesh",
            Self::MediaUpload => "mycelium:allow-media-upload", Self::FeedReact => "mycelium:allow-feed-react",
            Self::GatheringStoryWrite => "mycelium:allow-gathering-story-write", Self::ChatWrite => "mycelium:allow-chat-write",
            Self::GatheringWrite => "mycelium:allow-gathering-write", Self::ExodusImport => "mycelium:allow-exodus-import",
            Self::VaultStatus => "mycelium:allow-vault-status", Self::VaultUnlock => "mycelium:allow-vault-unlock",
            Self::VaultLock => "mycelium:allow-vault-lock", Self::VaultSigchainRotate => "mycelium:allow-vault-sigchain-rotate",
            Self::VaultGuardianRecover => "mycelium:allow-vault-guardian-recover", Self::CohortSeedMint => "mycelium:allow-cohort-seed-mint",
            Self::CapRevokeEpochRotate => "mycelium:allow-cap-revoke-epoch-rotate",
        }
    }
    /// Unique window authorized to hold this permission (`MainShell` vs `VaultAdmin`).
    #[must_use] pub const fn authorized_window(self) -> WindowLabel {
        match self {
            Self::RoomRead
            | Self::RoomThemeWrite
            | Self::FeedList
            | Self::FeedPublish
            | Self::SearchTrigrams
            | Self::AppletViewmodelRender
            | Self::CohortInspect
            | Self::SymbiosisTelemetry
            | Self::MycblobRangeRead
            | Self::PairMesh
            | Self::MediaUpload
            | Self::FeedReact
            | Self::GatheringStoryWrite
            | Self::ChatWrite
            | Self::GatheringWrite
            | Self::ExodusImport => WindowLabel::MainShell, Self::VaultStatus | Self::VaultUnlock | Self::VaultLock | Self::VaultSigchainRotate
            | Self::VaultGuardianRecover
            | Self::CohortSeedMint
            | Self::CapRevokeEpochRotate => WindowLabel::VaultAdmin,
        }
    }
}
/// Pure scalar check testing whether `window` is authorized for `perm`.
#[must_use] pub const fn is_window_permission_authorized(window: WindowLabel, perm: IpcPermission) -> bool {
    VerifiedIpcCapMachine::is_window_permission_authorized(matches!(window, WindowLabel::VaultAdmin), perm as u8)
}
#[inline] const fn str_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() { return false; }
    let mut i = 0;
    while i < ab.len() { if ab[i] != bb[i] { return false; } i += 1; }
    true
}
/// Map an IPC command name to its typed [`IpcPermission`].
#[must_use] pub const fn required_ipc_permission_for_command(cmd: &str) -> Option<IpcPermission> {
    if str_eq(cmd, "apk_update_status") {
        Some(IpcPermission::SymbiosisTelemetry)
    } else if str_eq(cmd, "initial_state") || str_eq(cmd, "peer_inspect") || str_eq(cmd, "ui_focus_state") || str_eq(cmd, "emoji_catalog") || str_eq(cmd, "node_lifecycle_status") || str_eq(cmd, "airshare_status") || str_eq(cmd, "airshare_item_export") || str_eq(cmd, "tribunal_inbox_list") {
        Some(IpcPermission::RoomRead)
    } else if str_eq(cmd, "feed_list") || str_eq(cmd, "feed_thread") || str_eq(cmd, "post_link_mint") || str_eq(cmd, "post_link_open") {
        Some(IpcPermission::FeedList)
    } else if str_eq(cmd, "feed_publish") || str_eq(cmd, "feed_edit") || str_eq(cmd, "feed_delete") || str_eq(cmd, "feed_repost") || str_eq(cmd, "feed_unrepost") || str_eq(cmd, "local_post_publish") {
        Some(IpcPermission::FeedPublish)
    } else if str_eq(cmd, "feed_search") {
        Some(IpcPermission::SearchTrigrams)
    } else if str_eq(cmd, "wall_post_publish") || str_eq(cmd, "wall_post_edit") || str_eq(cmd, "wall_post_delete")
        || str_eq(cmd, "profile_update") || str_eq(cmd, "privacy_settings_update") || str_eq(cmd, "emoji_preferences_update")
        || str_eq(cmd, "account_create") || str_eq(cmd, "local_board_prefs_update") || str_eq(cmd, "local_actor_block_purge")
        || str_eq(cmd, "review_opt_in_set")
    {
        Some(IpcPermission::RoomThemeWrite)
    } else if str_eq(cmd, "mycblob_range_read") {
        Some(IpcPermission::MycblobRangeRead)
    } else if str_eq(cmd, "pair_ticket_mint") || str_eq(cmd, "pair_ticket_connect")
        || str_eq(cmd, "pair_ticket_rotate") || str_eq(cmd, "friend_invite_accept")
        || str_eq(cmd, "friend_invite_decline") || str_eq(cmd, "qr_decode_gray")
        || str_eq(cmd, "mesh_update_endpoints") || str_eq(cmd, "friend_unfollow") || str_eq(cmd, "friend_follow")
        || str_eq(cmd, "friend_remove") || str_eq(cmd, "author_follow") || str_eq(cmd, "author_unfollow")
        || str_eq(cmd, "friend_introduce") || str_eq(cmd, "introduction_accept") || str_eq(cmd, "introduction_reject")
        || str_eq(cmd, "account_mute_toggle") || str_eq(cmd, "account_mute") || str_eq(cmd, "account_unmute")
        || str_eq(cmd, "account_block") || str_eq(cmd, "account_unblock")
        || str_eq(cmd, "airshare_receive_start") || str_eq(cmd, "airshare_receive_stop")
        || str_eq(cmd, "airshare_offer_create") || str_eq(cmd, "airshare_offer_receive")
        || str_eq(cmd, "airshare_offer_accept") || str_eq(cmd, "airshare_offer_decline")
    {
        Some(IpcPermission::PairMesh)
    } else if str_eq(cmd, "media_upload_scrub") {
        Some(IpcPermission::MediaUpload)
    } else if str_eq(cmd, "feed_react") || str_eq(cmd, "feed_comment")
        || str_eq(cmd, "context_note_add") || str_eq(cmd, "context_note_rate")
        || str_eq(cmd, "content_report_submit") || str_eq(cmd, "tribunal_vote_commit")
    {
        Some(IpcPermission::FeedReact)
    } else if str_eq(cmd, "chat_send") || str_eq(cmd, "chat_edit") || str_eq(cmd, "chat_delete") || str_eq(cmd, "chat_react")
        || str_eq(cmd, "conversation_pin_toggle") || str_eq(cmd, "conversation_archive_toggle") || str_eq(cmd, "conversation_delete")
    {
        Some(IpcPermission::ChatWrite)
    } else if str_eq(cmd, "gathering_create") || str_eq(cmd, "gathering_edit") || str_eq(cmd, "gathering_delete")
        || str_eq(cmd, "gathering_rsvp") || str_eq(cmd, "gathering_invite")
        || str_eq(cmd, "gathering_checkin_qr") || str_eq(cmd, "gathering_checkin_scan")
        || str_eq(cmd, "group_create") || str_eq(cmd, "group_update")
        || str_eq(cmd, "group_member_induct") || str_eq(cmd, "group_induction_accept")
        || str_eq(cmd, "group_induction_decline") || str_eq(cmd, "group_member_remove")
        || str_eq(cmd, "group_role_update") || str_eq(cmd, "group_leave")
    {
        Some(IpcPermission::GatheringWrite)
    } else if str_eq(cmd, "exodus_import") {
        Some(IpcPermission::ExodusImport)
    } else if str_eq(cmd, "vault_status") {
        Some(IpcPermission::VaultStatus)
    } else if str_eq(cmd, "vault_unlock") {
        Some(IpcPermission::VaultUnlock)
    } else if str_eq(cmd, "vault_lock") {
        Some(IpcPermission::VaultLock)
    } else if str_eq(cmd, "apk_register_installed") || str_eq(cmd, "apk_seed_release_manifest") || str_eq(cmd, "apk_update_prepare_install") {
        Some(IpcPermission::VaultSigchainRotate)
    } else if str_eq(cmd, "profile_backup_publish") || str_eq(cmd, "profile_backup_restore") || str_eq(cmd, "profile_recovery_code_get") || str_eq(cmd, "account_recover") || str_eq(cmd, "account_backup_export") || str_eq(cmd, "account_backup_import") {
        Some(IpcPermission::VaultGuardianRecover)
    } else if str_eq(cmd, "device_revoke") {
        Some(IpcPermission::CapRevokeEpochRotate)
    } else {
        None
    }
}
/// Map an IPC command name to its required Tauri permission identifier.
#[must_use] pub const fn required_permission_for_command(cmd: &str) -> Option<&'static str> {
    match required_ipc_permission_for_command(cmd) { Some(p) => Some(p.as_str()), None => None, }
}
/// Pure scalar check matching the disjoint capability boundary (zero allocations, `const fn` & Kani-safe).
#[must_use] pub const fn is_window_command_authorized(window: WindowLabel, cmd: &str) -> bool {
    match required_ipc_permission_for_command(cmd) { Some(perm) => is_window_permission_authorized(window, perm), None => false, }
}
/// Exhaustive compile-time table of all 100 registered IPC commands across `MainShell` and `VaultAdmin`.
pub const ALL_REGISTERED_IPC_CMDS: [&str; 100] = [
    "apk_update_status",
    "node_lifecycle_status",
    "account_create",
    "account_recover",
    "account_backup_export",
    "account_backup_import",
    "initial_state",
    "ui_focus_state",
    "emoji_catalog",
    "emoji_preferences_update",
    "peer_inspect",
    "feed_list",
    "feed_thread",
    "feed_publish",
    "feed_edit",
    "feed_delete",
    "feed_react",
    "feed_comment",
    "feed_repost",
    "feed_unrepost",
    "feed_search",
    "post_link_mint",
    "post_link_open",
    "wall_post_publish",
    "wall_post_edit",
    "wall_post_delete",
    "profile_update",
    "privacy_settings_update",
    "mycblob_range_read",
    "pair_ticket_mint",
    "pair_ticket_connect",
    "pair_ticket_rotate",
    "friend_invite_accept",
    "friend_invite_decline",
    "qr_decode_gray",
    "mesh_update_endpoints",
    "media_upload_scrub",
    "chat_send",
    "chat_edit",
    "chat_delete",
    "chat_react",
    "conversation_pin_toggle",
    "conversation_archive_toggle",
    "conversation_delete",
    "gathering_create",
    "gathering_edit",
    "gathering_delete",
    "gathering_rsvp",
    "gathering_invite",
    "gathering_checkin_qr",
    "gathering_checkin_scan",
    "friend_follow",
    "friend_unfollow",
    "friend_remove",
    "friend_introduce",
    "introduction_accept",
    "introduction_reject",
    "author_follow",
    "author_unfollow",
    "exodus_import",
    "account_mute_toggle",
    "account_mute",
    "account_unmute",
    "account_block",
    "account_unblock",
    "context_note_add",
    "context_note_rate",
    "content_report_submit",
    "review_opt_in_set",
    "tribunal_inbox_list",
    "tribunal_vote_commit",
    "group_create",
    "group_update",
    "group_member_induct",
    "group_induction_accept",
    "group_induction_decline",
    "group_member_remove",
    "group_role_update",
    "group_leave",
    "local_board_prefs_update",
    "local_post_publish",
    "local_actor_block_purge",
    "airshare_receive_start",
    "airshare_receive_stop",
    "airshare_offer_create",
    "airshare_offer_receive",
    "airshare_offer_accept",
    "airshare_offer_decline",
    "airshare_status",
    "airshare_item_export",
    "vault_status",
    "vault_unlock",
    "vault_lock",
    "apk_register_installed",
    "apk_seed_release_manifest",
    "apk_update_prepare_install",
    "profile_recovery_code_get",
    "profile_backup_publish",
    "profile_backup_restore",
    "device_revoke",
];

const _: () = {
    let mut i = 0usize;
    while i < ALL_REGISTERED_IPC_CMDS.len() {
        let cmd = ALL_REGISTERED_IPC_CMDS[i];
        let main_ok = is_window_command_authorized(WindowLabel::MainShell, cmd);
        let vault_ok = is_window_command_authorized(WindowLabel::VaultAdmin, cmd);
        assert!(!(main_ok && vault_ok));
        assert!(main_ok || vault_ok);
        i += 1;
    }
};

/// Enforce runtime single-window capability isolation on an incoming IPC command,
/// minting a move-only [`VerifiedWindowCapPermit`] consumed by IPC command dispatch.
pub fn enforce_window_command_capability(
    window: WindowLabel,
    cmd: &str,
) -> Result<VerifiedWindowCapPermit, UiError> {
    let perm = required_ipc_permission_for_command(cmd).ok_or_else(|| UiError::CapabilityDenied {
        window: window.as_str(),
        cmd: cmd.to_string(),
    })?;
    VerifiedIpcCapMachine::mint_window_cap_permit(
        matches!(window, WindowLabel::VaultAdmin),
        perm as u8,
    )
    .ok_or_else(|| UiError::CapabilityDenied {
        window: window.as_str(),
        cmd: cmd.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn group_local_and_airshare_commands_are_main_shell_only() {
        let cases: &[(&str, IpcPermission)] = &[
            ("group_create", IpcPermission::GatheringWrite),
            ("group_update", IpcPermission::GatheringWrite),
            ("group_member_induct", IpcPermission::GatheringWrite),
            ("group_induction_accept", IpcPermission::GatheringWrite),
            ("group_induction_decline", IpcPermission::GatheringWrite),
            ("group_member_remove", IpcPermission::GatheringWrite),
            ("group_role_update", IpcPermission::GatheringWrite),
            ("group_leave", IpcPermission::GatheringWrite),
            ("gathering_checkin_qr", IpcPermission::GatheringWrite),
            ("gathering_checkin_scan", IpcPermission::GatheringWrite),
            ("pair_ticket_rotate", IpcPermission::PairMesh),
            ("friend_invite_accept", IpcPermission::PairMesh),
            ("friend_invite_decline", IpcPermission::PairMesh),
            ("qr_decode_gray", IpcPermission::PairMesh),
            ("local_board_prefs_update", IpcPermission::RoomThemeWrite),
            ("local_post_publish", IpcPermission::FeedPublish),
            ("local_actor_block_purge", IpcPermission::RoomThemeWrite),
            ("airshare_receive_start", IpcPermission::PairMesh),
            ("airshare_receive_stop", IpcPermission::PairMesh),
            ("airshare_offer_create", IpcPermission::PairMesh),
            ("airshare_offer_receive", IpcPermission::PairMesh),
            ("airshare_offer_accept", IpcPermission::PairMesh),
            ("airshare_offer_decline", IpcPermission::PairMesh),
            ("airshare_status", IpcPermission::RoomRead),
            ("airshare_item_export", IpcPermission::RoomRead),
        ];
        assert_eq!(cases.len(), 25);
        for &(cmd, expected_perm) in cases {
            assert_eq!(required_ipc_permission_for_command(cmd), Some(expected_perm), "{cmd}");
            assert_eq!(required_permission_for_command(cmd), Some(expected_perm.as_str()), "{cmd}");
            assert!(is_window_command_authorized(WindowLabel::MainShell, cmd), "{cmd} allowed in MainShell");
            assert!(!is_window_command_authorized(WindowLabel::VaultAdmin, cmd), "{cmd} denied in VaultAdmin");
            assert!(enforce_window_command_capability(WindowLabel::MainShell, cmd).is_ok(), "{cmd}");
            assert!(enforce_window_command_capability(WindowLabel::VaultAdmin, cmd).is_err(), "{cmd}");
        }
        for removed in ["group_invite_mint", "group_invite_redeem", "group_member_vouch"] {
            assert_eq!(required_ipc_permission_for_command(removed), None, "{removed} must be removed");
            assert!(!is_window_command_authorized(WindowLabel::MainShell, removed));
            assert!(!is_window_command_authorized(WindowLabel::VaultAdmin, removed));
        }
        for vault_cmd in ["account_backup_export", "account_backup_import"] {
            assert_eq!(
                required_ipc_permission_for_command(vault_cmd),
                Some(IpcPermission::VaultGuardianRecover),
                "{vault_cmd}"
            );
            assert!(!is_window_command_authorized(WindowLabel::MainShell, vault_cmd));
            assert!(is_window_command_authorized(WindowLabel::VaultAdmin, vault_cmd));
            let permit = enforce_window_command_capability(WindowLabel::VaultAdmin, vault_cmd)
                .expect("vault command must mint VaultAdmin permit");
            assert_eq!(permit.window_code(), IPC_WINDOW_VAULT_ADMIN);
            assert_eq!(permit.consume().0, IPC_WINDOW_VAULT_ADMIN);
        }
        // Regression guard: friend_follow / friend_unfollow / friend_remove belong exclusively
        // to MainShell (PairMesh) and MUST NEVER bypass capability isolation on VaultAdmin.
        for social_friend_cmd in ["friend_follow", "friend_unfollow", "friend_remove"] {
            let permit = enforce_window_command_capability(WindowLabel::MainShell, social_friend_cmd)
                .expect("MainShell authorized for friend mutations");
            assert_eq!(permit.window_code(), IPC_WINDOW_MAIN_SHELL);
            assert_eq!(permit.perm_idx(), IpcPermission::PairMesh as u8);
            assert_eq!(permit.consume(), (IPC_WINDOW_MAIN_SHELL, IpcPermission::PairMesh as u8));
            assert!(
                enforce_window_command_capability(WindowLabel::VaultAdmin, social_friend_cmd).is_err(),
                "{social_friend_cmd} must be strictly denied in VaultAdmin"
            );
        }
    }

    #[test]
    fn negative_trust_notes_reporting_and_tribunal_commands_are_main_shell_only() {
        let cases: &[(&str, IpcPermission)] = &[
            ("account_block", IpcPermission::PairMesh),
            ("account_unblock", IpcPermission::PairMesh),
            ("context_note_add", IpcPermission::FeedReact),
            ("context_note_rate", IpcPermission::FeedReact),
            ("content_report_submit", IpcPermission::FeedReact),
            ("review_opt_in_set", IpcPermission::RoomThemeWrite),
            ("tribunal_inbox_list", IpcPermission::RoomRead),
            ("tribunal_vote_commit", IpcPermission::FeedReact),
        ];
        assert_eq!(cases.len(), 8);
        for &(cmd, expected_perm) in cases {
            assert_eq!(required_ipc_permission_for_command(cmd), Some(expected_perm), "{cmd}");
            assert_eq!(required_permission_for_command(cmd), Some(expected_perm.as_str()), "{cmd}");
            assert!(is_window_command_authorized(WindowLabel::MainShell, cmd), "{cmd} allowed in MainShell");
            assert!(!is_window_command_authorized(WindowLabel::VaultAdmin, cmd), "{cmd} denied in VaultAdmin");
            assert!(enforce_window_command_capability(WindowLabel::MainShell, cmd).is_ok(), "{cmd}");
            assert!(enforce_window_command_capability(WindowLabel::VaultAdmin, cmd).is_err(), "{cmd}");
        }
    }
}
