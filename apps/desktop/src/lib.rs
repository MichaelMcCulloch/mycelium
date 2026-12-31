#![forbid(unsafe_code)]
// SPDX-License-Identifier: AGPL-3.0-or-later
#![allow(unexpected_cfgs)]
//! Cross-platform Polymorphic Desktop Host & Always-On Multi-VLAN Home Bridge Appliance
//! for Mycelium (Windows 10 1903+ / 11, macOS 13+, and Linux 5.15+).
//!
//! Integrates:
//! - [`desktop_polymorphic`]: Single-AST Dual `Verus` + `Cargo` verified private-field
//!   [`VerifiedDesktopHostMachine`], [`VerifiedDesktopHandoverMealy`], and move-only linear
//!   capabilities ([`VerifiedDesktopCspPermit`], [`HandoverRebindPermit`], [`ApexSeederPermit`]).
//! - [`mycelium_ui::NodeLifecycleManager`] & [`mycelium_ui::build_lifecycle_router`]: Clean-slate
//!   sovereign social runtime with explicit `Unconfigured -> Active` lifecycle and capability-isolated
//!   `main-shell` and `vault-admin` windows.
//! - Automatic non-VPN multi-VLAN / dual-stack interface discovery bounded to
//!   `<= MAX_DESKTOP_INTERFACES = 16` for effortless Always-On Home / Shelter Multi-VLAN Bridging
//!   and 5-Lock Socialized APK Seeding.

pub mod desktop_polymorphic;

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use axum::Router;
use mycelium_ui::{
    EXPECTED_TAURI_CSP, MAIN_SHELL_ONLY_PERMISSIONS, NodeLifecycleManager, UiError,
    VAULT_ADMIN_ONLY_PERMISSIONS, VerifiedTauriManifests, WindowLabel, build_lifecycle_router,
    sanitize_user_facing_error, verify_embedded_tauri_security_config,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub use crate::desktop_polymorphic::{
    ApexSeederPermit, DesktopHandoverMode, DesktopOsFamily, DesktopSecurityProfile,
    DesktopSecurityTier, FORBIDDEN_UI_JARGON_TERMS, HANDOVER_POLL_FALLBACK_SECS,
    HandoverPollTickOutcome, HandoverRebindPermit, HomeBridgeApplianceRole,
    MAX_DESKTOP_INTERFACES, NETLINK_REBIND_BACKOFF_POLLS, VerifiedDesktopCspPermit,
    VerifiedDesktopHandoverMealy, VerifiedDesktopHostMachine,
};
use crate::desktop_polymorphic::{
    calm_desktop_protection_status, classify_desktop_security,
    desktop_ui_copy_has_forbidden_jargon, inspect_desktop_csp_and_capabilities,
    is_eligible_desktop_bridge_interface,
};

/// Embedded desktop Tauri v2 configuration (`apps/desktop/tauri.conf.json`).
pub const DESKTOP_TAURI_CONF_JSON: &str = include_str!("../tauri.conf.json");

/// Embedded desktop `main-shell` single-window capability manifest.
pub const DESKTOP_MAIN_SHELL_CAP_JSON: &str = include_str!("../capabilities/main-shell.json");

/// Embedded desktop `vault-admin` single-window capability manifest.
pub const DESKTOP_VAULT_ADMIN_CAP_JSON: &str = include_str!("../capabilities/vault-admin.json");

/// Required cross-platform installer targets in `apps/desktop/tauri.conf.json`:
/// Windows (`.msi`, `.nsis`), macOS (`.dmg`, `.app`), and Linux (`.AppImage`, `.deb`).
pub const REQUIRED_BUNDLE_TARGETS: &[&str] = &["msi", "nsis", "dmg", "app", "appimage", "deb"];

/// Active desktop `main-shell` IPC capability permissions (`apps/desktop/capabilities/main-shell.json`).
pub const DESKTOP_MAIN_SHELL_ONLY_PERMISSIONS: &[&str] = &[
    "mycelium:allow-room-read",
    "mycelium:allow-feed-list",
    "mycelium:allow-feed-publish",
    "mycelium:allow-search-trigrams",
    "mycelium:allow-applet-viewmodel-render",
    "mycelium:allow-cohort-inspect",
    "mycelium:allow-mycblob-range-read",
    "mycelium:allow-pair-mesh",
    "mycelium:allow-media-upload",
    "mycelium:allow-feed-react",
    "mycelium:allow-chat-write",
    "mycelium:allow-gathering-write",
];

/// Discovered non-VPN LAN / Multi-VLAN interface and dual-stack socket endpoints.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscoveredBridgeInterface {
    pub name: String,
    pub ipv4_addrs: Vec<Ipv4Addr>,
    pub ipv6_addrs: Vec<Ipv6Addr>,
    pub is_vlan_subinterface: bool,
}

/// Summary of discovered non-VPN multi-VLAN / dual-stack connectivity on the desktop host,
/// bounded strictly to `<= MAX_DESKTOP_INTERFACES` (`16`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MultiVlanDiscoverySummary {
    pub interfaces: Vec<DiscoveredBridgeInterface>,
    pub dual_stack_active: bool,
    pub non_vpn_interface_count: u32,
    pub vlan_subinterface_count: u32,
}

impl MultiVlanDiscoverySummary {
    /// Empty interface discovery summary used when Home Bridge LAN advertisement is disabled.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            interfaces: Vec::new(),
            dual_stack_active: false,
            non_vpn_interface_count: 0,
            vlan_subinterface_count: 0,
        }
    }
}

/// Configuration options for launching [`DesktopHostRuntime`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DesktopLaunchConfig {
    pub data_dir: PathBuf,
    pub listen_addr: String,
    pub udp_bind_addr: String,
    pub handle: String,
    pub home_bridge_mode: bool,
}

impl Default for DesktopLaunchConfig {
    fn default() -> Self {
        let base_dir = default_desktop_vault_dir();
        Self {
            data_dir: base_dir,
            listen_addr: "127.0.0.1:7963".to_string(),
            udp_bind_addr: "0.0.0.0:0".to_string(),
            handle: String::new(),
            home_bridge_mode: true,
        }
    }
}

/// Atomically coupled private bridge state ensuring `VerifiedDesktopHostMachine` and
/// `MultiVlanDiscoverySummary` never tear across concurrent handover updates.
struct DesktopBridgeSharedState {
    host_machine: VerifiedDesktopHostMachine,
    discovery: MultiVlanDiscoverySummary,
}

/// Verified cross-platform Desktop Host owning [`NodeLifecycleManager`], private-field
/// [`VerifiedDesktopHostMachine`], verified Tauri v2 CSP manifests, and Multi-VLAN Home Bridge state.
pub struct DesktopHostRuntime {
    lifecycle: Arc<NodeLifecycleManager>,
    core_manifests: VerifiedTauriManifests,
    bridge_state: Arc<RwLock<DesktopBridgeSharedState>>,
    handover_monitor: Option<tokio::task::JoinHandle<()>>,
}

impl Drop for DesktopHostRuntime {
    fn drop(&mut self) {
        if let Some(handle) = self.handover_monitor.take() {
            handle.abort();
        }
    }
}

#[derive(Deserialize)]
struct DesktopTauriConfDoc {
    #[serde(rename = "productName")]
    product_name: String,
    app: DesktopTauriAppSection,
    bundle: DesktopTauriBundleSection,
    plugins: Option<Value>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DesktopTauriAppSection {
    with_global_tauri: bool,
    windows: Vec<DesktopTauriWindowDef>,
    security: DesktopTauriSecuritySection,
}

#[derive(Deserialize)]
struct DesktopTauriWindowDef {
    label: String,
    title: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DesktopTauriSecuritySection {
    csp: String,
    asset_protocol: DesktopAssetProtocol,
    dangerous_disable_asset_csp_modification: bool,
    capabilities: Vec<String>,
}

#[derive(Deserialize)]
struct DesktopAssetProtocol {
    enable: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DesktopTauriBundleSection {
    active: bool,
    targets: Vec<String>,
    short_description: String,
    long_description: String,
}

#[derive(Deserialize)]
struct DesktopCapabilityDoc {
    identifier: String,
    windows: Vec<String>,
    permissions: Vec<String>,
}

/// Resolve platform-idiomatic user data directory for the Mycelium desktop vault.
#[must_use]
pub fn default_desktop_vault_dir() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        if let Ok(appdata) = std::env::var("LOCALAPPDATA") {
            return PathBuf::from(appdata).join("Mycelium").join("Vault");
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("org.mycelium.desktop")
                .join("Vault");
        }
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
            if !xdg.trim().is_empty() {
                return PathBuf::from(xdg).join("mycelium-desktop").join("vault");
            }
        }
        if let Ok(home) = std::env::var("HOME") {
            if !home.trim().is_empty() {
                return PathBuf::from(home)
                    .join(".local")
                    .join("share")
                    .join("mycelium-desktop")
                    .join("vault");
            }
        }
        if let Ok(state_dir) = std::env::var("STATE_DIRECTORY") {
            if let Some(first) = state_dir.split(':').next().filter(|s| !s.trim().is_empty()) {
                return PathBuf::from(first.trim()).join("vault");
            }
        }
    }
    std::env::temp_dir().join("mycelium-desktop-vault")
}

/// Verify both the core `mycelium-ui` embedded manifests AND `apps/desktop/tauri.conf.json`
/// plus `apps/desktop/capabilities/{main-shell,vault-admin}.json` at startup, issuing a
/// Verus-verified linear [`VerifiedDesktopCspPermit`] alongside [`VerifiedTauriManifests`].
pub fn verify_desktop_security_manifests_at_startup()
-> Result<(VerifiedTauriManifests, VerifiedDesktopCspPermit), String> {
    let core_manifests =
        verify_embedded_tauri_security_config().map_err(|e| format!("core UI CSP failure: {e}"))?;

    let csp_permit = verify_desktop_tauri_json_bundle(
        DESKTOP_TAURI_CONF_JSON,
        DESKTOP_MAIN_SHELL_CAP_JSON,
        DESKTOP_VAULT_ADMIN_CAP_JSON,
    )?;

    Ok((core_manifests, csp_permit))
}

/// Pure manifest verifier issuing a move-only [`VerifiedDesktopCspPermit`] iff zero-iframe
/// Trusted Types CSP, single-capability window isolation, cross-platform bundle targets,
/// and `Mycelium Clear` zero-jargon copy all pass.
pub fn verify_desktop_tauri_json_bundle(
    tauri_conf_raw: &str,
    main_cap_raw: &str,
    vault_cap_raw: &str,
) -> Result<VerifiedDesktopCspPermit, String> {
    let conf: DesktopTauriConfDoc = serde_json::from_str(tauri_conf_raw)
        .map_err(|e| format!("invalid desktop tauri.conf.json: {e}"))?;
    let main_cap: DesktopCapabilityDoc = serde_json::from_str(main_cap_raw)
        .map_err(|e| format!("invalid desktop main-shell.json: {e}"))?;
    let vault_cap: DesktopCapabilityDoc = serde_json::from_str(vault_cap_raw)
        .map_err(|e| format!("invalid desktop vault-admin.json: {e}"))?;

    if conf.app.security.csp != EXPECTED_TAURI_CSP {
        return Err(format!(
            "desktop CSP must match exact zero-iframe Trusted Types policy `{EXPECTED_TAURI_CSP}`"
        ));
    }
    if conf.app.security.dangerous_disable_asset_csp_modification {
        return Err("dangerousDisableAssetCspModification must remain false".into());
    }

    let declared_window_labels: BTreeSet<&str> =
        conf.app.windows.iter().map(|w| w.label.as_str()).collect();
    let windows_declared_ok = declared_window_labels.len() == 2
        && declared_window_labels.contains("main-shell")
        && declared_window_labels.contains("vault-admin");
    let single_cap_ok = windows_declared_ok
        && conf.app.security.capabilities.len() == 2
        && main_cap.identifier == "main-shell"
        && main_cap.windows == ["main-shell"]
        && vault_cap.identifier == "vault-admin"
        && vault_cap.windows == ["vault-admin"];

    let main_perms: BTreeSet<&str> = main_cap.permissions.iter().map(String::as_str).collect();
    let vault_perms: BTreeSet<&str> = vault_cap.permissions.iter().map(String::as_str).collect();
    let disjoint_ok = main_perms.is_disjoint(&vault_perms)
        && VAULT_ADMIN_ONLY_PERMISSIONS
            .iter()
            .all(|p| vault_perms.contains(p) && !main_perms.contains(p))
        && DESKTOP_MAIN_SHELL_ONLY_PERMISSIONS
            .iter()
            .all(|p| main_perms.contains(p) && !vault_perms.contains(p))
        && MAIN_SHELL_ONLY_PERMISSIONS
            .iter()
            .all(|p| !vault_perms.contains(p));

    let flags = inspect_desktop_csp_and_capabilities(
        &conf.app.security.csp,
        conf.app.with_global_tauri,
        conf.app.security.asset_protocol.enable,
        single_cap_ok && disjoint_ok,
    );

    let csp_permit = VerifiedDesktopCspPermit::try_issue(flags).ok_or_else(|| {
        "Verus-verified VerifiedDesktopCspPermit::try_issue rejected desktop manifest".to_string()
    })?;

    let mycblob_zero_iframes = conf
        .plugins
        .as_ref()
        .and_then(|p| p.get("mycblob"))
        .and_then(|m| m.get("zeroIframes"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if !mycblob_zero_iframes {
        return Err("plugins.mycblob.zeroIframes must be true".into());
    }

    if !conf.bundle.active {
        return Err("desktop bundle.active must be true".into());
    }
    let declared_targets: BTreeSet<String> = conf
        .bundle
        .targets
        .iter()
        .map(|t| t.to_ascii_lowercase())
        .collect();
    for &req in REQUIRED_BUNDLE_TARGETS {
        if !declared_targets.contains(req) {
            return Err(format!("desktop bundle.targets missing required `{req}` target"));
        }
    }

    let mut visible_strings = vec![
        conf.product_name,
        conf.bundle.short_description,
        conf.bundle.long_description,
    ];
    for w in &conf.app.windows {
        visible_strings.push(w.title.clone());
    }
    for text in &visible_strings {
        assert_zero_ui_jargon(text)?;
    }

    Ok(csp_permit)
}

/// Sanitize a desktop host or IPC error into consumer-safe "Mycelium Clear" copy.
#[must_use]
pub fn format_desktop_user_error(raw: &str) -> String {
    sanitize_user_facing_error(raw, "Something went wrong on this device. Please try again.")
}

/// Return `Err` if `user_facing_text` contains any forbidden cryptographic or distributed-systems jargon.
pub fn assert_zero_ui_jargon(user_facing_text: &str) -> Result<(), String> {
    let lower = user_facing_text.to_ascii_lowercase();
    for &term in FORBIDDEN_UI_JARGON_TERMS {
        if lower.contains(term) {
            return Err(format!(
                "forbidden technical jargon `{term}` found in user-visible string `{user_facing_text}`"
            ));
        }
    }
    if desktop_ui_copy_has_forbidden_jargon(user_facing_text) {
        return Err(format!(
            "forbidden technical jargon token found in user-visible string `{user_facing_text}`"
        ));
    }
    Ok(())
}

/// Parse a Linux `osrelease` string (e.g., `"6.8.12-arch1-1"` or `"5.15.0-122-generic"`)
/// into `major * 100 + minor` (`608`, `515`).
#[must_use]
pub fn parse_linux_kernel_version_code(osrelease: &str) -> u32 {
    let mut parts = osrelease.trim().split(['.', '-', '+']);
    let major = parts
        .next()
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0);
    let minor = parts
        .next()
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0);
    major.saturating_mul(100).saturating_add(minor.min(99))
}

const fn desktop_tier_to_posture(tier: DesktopSecurityTier) -> mycelium_ui::HardwarePostureTier {
    match tier {
        DesktopSecurityTier::HardwareTpm2Enclave | DesktopSecurityTier::HardwareSecureEnclave => {
            mycelium_ui::HardwarePostureTier::DedicatedHsm
        }
        DesktopSecurityTier::SoftwareMissingSelf | DesktopSecurityTier::UnsupportedOs => {
            mycelium_ui::HardwarePostureTier::UnattestedSoftware
        }
    }
}

/// Probe the current host OS & hardware security boundary and classify via [`classify_desktop_security`].
#[must_use]
pub fn probe_host_desktop_security_profile() -> DesktopSecurityProfile {
    #[cfg(target_os = "linux")]
    {
        let osrelease =
            std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_else(|_| "6.1.0".into());
        let kernel_code = parse_linux_kernel_version_code(&osrelease);
        let is_container = Path::new("/.dockerenv").exists()
            || Path::new("/run/.containerenv").exists()
            || std::env::var("container").is_ok();

        let has_tpm2 = matches!(
            mycelium_keystore::LinuxTpm2Detector::probe(),
            mycelium_keystore::TpmProbeStatus::Available { .. }
        );

        classify_desktop_security(
            DesktopOsFamily::Linux,
            kernel_code,
            has_tpm2,
            has_tpm2,
            is_container,
        )
    }

    #[cfg(target_os = "macos")]
    {
        let mac_major = std::process::Command::new("sw_vers")
            .arg("-productVersion")
            .output()
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .and_then(|s| s.trim().split('.').next()?.parse::<u32>().ok())
            .unwrap_or(14);
        let has_se = cfg!(target_arch = "aarch64");
        classify_desktop_security(DesktopOsFamily::MacOs, mac_major, has_se, has_se, false)
    }

    #[cfg(target_os = "windows")]
    {
        let win_build = std::process::Command::new("cmd")
            .args(["/C", "ver"])
            .output()
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .and_then(|ver_str| {
                let idx = ver_str.find("10.0.")?;
                let rest = &ver_str[(idx + 5)..];
                let build_str = rest.split(['.', ']']).next()?;
                build_str.trim().parse::<u32>().ok()
            })
            .unwrap_or(22_631);
        let has_tpm2 = Path::new(r"C:\Windows\System32\PCPKsp.dll").exists();
        let has_vbs_or_hello = win_build >= desktop_polymorphic::WINDOWS_11_MIN_BUILD;
        classify_desktop_security(
            DesktopOsFamily::Windows,
            win_build,
            has_tpm2,
            has_vbs_or_hello,
            false,
        )
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        classify_desktop_security(DesktopOsFamily::Linux, 601, false, false, true)
    }
}

/// Parse Linux `/proc/net/if_inet6` lines into `(iface_name, Ipv6Addr)` pairs, filtering
/// out loopback (`::1`) and VPN/virtual tunnel interfaces via [`is_eligible_desktop_bridge_interface`].
#[must_use]
pub fn parse_proc_net_if_inet6(contents: &str) -> Vec<(String, Ipv6Addr)> {
    let mut out = Vec::new();
    for line in contents.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 6 {
            continue;
        }
        let hex_ip = cols[0];
        let iface = cols[5];
        if hex_ip.len() != 32 || !is_eligible_desktop_bridge_interface(iface) {
            continue;
        }
        let Ok(bytes_vec) = hex::decode(hex_ip) else {
            continue;
        };
        let Ok(octets): Result<[u8; 16], _> = bytes_vec.try_into() else {
            continue;
        };
        let addr = Ipv6Addr::from(octets);
        if !addr.is_loopback() && !addr.is_unspecified() {
            out.push((iface.to_string(), addr));
        }
    }
    out
}

/// Parse Linux `/proc/net/route` lines into `(iface_name, network_u32, netmask_u32)` on-link
/// IPv4 subnet tuples (big-endian `u32` matching `u32::from(Ipv4Addr)`), skipping default routes
/// (`Mask == 0`) and ineligible VPN/virtual tunnel interfaces.
#[must_use]
pub fn parse_proc_net_route_subnets(contents: &str) -> Vec<(String, u32, u32)> {
    let mut out = Vec::new();
    for (idx, line) in contents.lines().enumerate() {
        if idx == 0 {
            continue;
        }
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 8 {
            continue;
        }
        let iface = cols[0];
        if !is_eligible_desktop_bridge_interface(iface) {
            continue;
        }
        let Ok(dest_ne) = u32::from_str_radix(cols[1], 16) else {
            continue;
        };
        let Ok(gw_ne) = u32::from_str_radix(cols[2], 16) else {
            continue;
        };
        let Ok(mask_ne) = u32::from_str_radix(cols[7], 16) else {
            continue;
        };
        if gw_ne != 0 || mask_ne == 0 {
            continue;
        }
        let dest = u32::from(Ipv4Addr::from(dest_ne.to_ne_bytes()));
        let mask = u32::from(Ipv4Addr::from(mask_ne.to_ne_bytes()));
        out.push((iface.to_string(), dest & mask, mask));
    }
    out
}

fn attach_probed_ips_to_interfaces(
    by_name: &mut BTreeMap<String, DiscoveredBridgeInterface>,
    v4_subnets: &[(String, u32, u32)],
    discovered_v4: Vec<Ipv4Addr>,
    discovered_v6: Vec<Ipv6Addr>,
) {
    for v4 in discovered_v4 {
        if by_name.values().any(|iface| iface.ipv4_addrs.contains(&v4)) {
            continue;
        }
        let ip_u32 = u32::from(v4);
        let matched_iface = v4_subnets
            .iter()
            .filter(|(iface, net, mask)| {
                by_name.contains_key(iface) && (ip_u32 & *mask) == (*net & *mask)
            })
            .max_by_key(|(_, _, mask)| mask.count_ones())
            .map(|(iface, _, _)| iface.clone());

        if let Some(iface_name) = matched_iface {
            if let Some(rec) = by_name.get_mut(&iface_name)
                && !rec.ipv4_addrs.contains(&v4)
            {
                rec.ipv4_addrs.push(v4);
            }
        } else {
            let probed = by_name
                .entry("probed".to_string())
                .or_insert_with(|| DiscoveredBridgeInterface {
                    name: "probed".to_string(),
                    ipv4_addrs: Vec::new(),
                    ipv6_addrs: Vec::new(),
                    is_vlan_subinterface: false,
                });
            if !probed.ipv4_addrs.contains(&v4) {
                probed.ipv4_addrs.push(v4);
            }
        }
    }

    for v6 in discovered_v6 {
        if by_name.values().any(|iface| iface.ipv6_addrs.contains(&v6)) {
            continue;
        }
        let prefix64 = &v6.segments()[..4];
        let matched_iface = by_name
            .iter()
            .find(|(_, iface)| {
                iface
                    .ipv6_addrs
                    .iter()
                    .any(|existing| &existing.segments()[..4] == prefix64)
            })
            .map(|(name, _)| name.clone());

        if let Some(iface_name) = matched_iface {
            if let Some(rec) = by_name.get_mut(&iface_name)
                && !rec.ipv6_addrs.contains(&v6)
            {
                rec.ipv6_addrs.push(v6);
            }
        } else {
            let probed = by_name
                .entry("probed".to_string())
                .or_insert_with(|| DiscoveredBridgeInterface {
                    name: "probed".to_string(),
                    ipv4_addrs: Vec::new(),
                    ipv6_addrs: Vec::new(),
                    is_vlan_subinterface: false,
                });
            if !probed.ipv6_addrs.contains(&v6) {
                probed.ipv6_addrs.push(v6);
            }
        }
    }
}

/// Deterministically bound a discovered non-VPN interface list to `<= MAX_DESKTOP_INTERFACES` (`16`),
/// prioritizing interfaces carrying live IPv4/IPv6 addresses over addressless NICs.
#[must_use]
pub fn clamp_discovered_bridge_interfaces(
    mut interfaces: Vec<DiscoveredBridgeInterface>,
) -> MultiVlanDiscoverySummary {
    if interfaces.len() > MAX_DESKTOP_INTERFACES as usize {
        interfaces.sort_by(|a, b| {
            let a_has_ip = !(a.ipv4_addrs.is_empty() && a.ipv6_addrs.is_empty());
            let b_has_ip = !(b.ipv4_addrs.is_empty() && b.ipv6_addrs.is_empty());
            b_has_ip.cmp(&a_has_ip).then_with(|| a.name.cmp(&b.name))
        });
        interfaces.truncate(MAX_DESKTOP_INTERFACES as usize);
        interfaces.sort_by(|a, b| a.name.cmp(&b.name));
    }

    let has_any_v4 = interfaces.iter().any(|i| !i.ipv4_addrs.is_empty());
    let has_any_v6 = interfaces.iter().any(|i| !i.ipv6_addrs.is_empty());
    let vlan_count = interfaces
        .iter()
        .filter(|i| i.is_vlan_subinterface)
        .count() as u32;

    MultiVlanDiscoverySummary {
        non_vpn_interface_count: interfaces.len() as u32,
        vlan_subinterface_count: vlan_count,
        dual_stack_active: has_any_v4 && has_any_v6,
        interfaces,
    }
}

/// Automatically discover non-VPN physical, Wi-Fi, and Multi-VLAN network interfaces
/// and dual-stack IPv4/IPv6 addresses bounded to `<= MAX_DESKTOP_INTERFACES` (`16`).
#[must_use]
pub fn discover_non_vpn_bridge_interfaces() -> MultiVlanDiscoverySummary {
    let mut by_name: BTreeMap<String, DiscoveredBridgeInterface> = BTreeMap::new();
    let mut v4_subnets: Vec<(String, u32, u32)> = Vec::new();

    #[cfg(target_os = "linux")]
    {
        if let Ok(entries) = std::fs::read_dir("/sys/class/net") {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if !is_eligible_desktop_bridge_interface(&name) {
                    continue;
                }
                let iface_path = entry.path();
                if iface_path.join("tun_flags").exists() {
                    continue;
                }
                let operstate = std::fs::read_to_string(iface_path.join("operstate"))
                    .unwrap_or_default()
                    .trim()
                    .to_ascii_lowercase();
                if operstate == "down" {
                    continue;
                }
                let is_vlan = name.contains('.')
                    || (iface_path.join("uevent").exists()
                        && std::fs::read_to_string(iface_path.join("uevent"))
                            .unwrap_or_default()
                            .contains("DEVTYPE=vlan"));
                by_name
                    .entry(name.clone())
                    .or_insert_with(|| DiscoveredBridgeInterface {
                        name,
                        ipv4_addrs: Vec::new(),
                        ipv6_addrs: Vec::new(),
                        is_vlan_subinterface: is_vlan,
                    });
            }
        }

        if let Ok(inet6) = std::fs::read_to_string("/proc/net/if_inet6") {
            for (iface, v6) in parse_proc_net_if_inet6(&inet6) {
                if Path::new("/sys/class/net")
                    .join(&iface)
                    .join("tun_flags")
                    .exists()
                {
                    continue;
                }
                let rec = by_name
                    .entry(iface.clone())
                    .or_insert_with(|| DiscoveredBridgeInterface {
                        is_vlan_subinterface: iface.contains('.'),
                        name: iface,
                        ipv4_addrs: Vec::new(),
                        ipv6_addrs: Vec::new(),
                    });
                if !rec.ipv6_addrs.contains(&v6) {
                    rec.ipv6_addrs.push(v6);
                }
            }
        }

        if let Ok(routes) = std::fs::read_to_string("/proc/net/route") {
            v4_subnets = parse_proc_net_route_subnets(&routes)
                .into_iter()
                .filter(|(iface, _, _)| {
                    !Path::new("/sys/class/net")
                        .join(iface)
                        .join("tun_flags")
                        .exists()
                })
                .collect();
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = &mut v4_subnets;
    }

    let mut discovered_v4 = Vec::new();
    for target in [
        "192.168.1.1:53",
        "10.0.0.1:53",
        "172.16.0.1:53",
        "1.1.1.1:53",
    ] {
        if let Ok(sock) = UdpSocket::bind("0.0.0.0:0")
            && sock.connect(target).is_ok()
            && let Ok(SocketAddr::V4(local)) = sock.local_addr()
        {
            let ip = *local.ip();
            if !ip.is_loopback() && !ip.is_unspecified() && !discovered_v4.contains(&ip) {
                discovered_v4.push(ip);
            }
        }
    }

    let mut discovered_v6 = Vec::new();
    for target in ["[2606:4700:4700::1111]:53", "[fd00::1]:53"] {
        if let Ok(sock) = UdpSocket::bind("[::]:0")
            && sock.connect(target).is_ok()
            && let Ok(SocketAddr::V6(local)) = sock.local_addr()
        {
            let ip = *local.ip();
            if !ip.is_loopback() && !ip.is_unspecified() && !discovered_v6.contains(&ip) {
                discovered_v6.push(ip);
            }
        }
    }

    attach_probed_ips_to_interfaces(&mut by_name, &v4_subnets, discovered_v4, discovered_v6);
    clamp_discovered_bridge_interfaces(by_name.into_values().collect())
}

/// Extract a deduplicated, deterministically sorted list of discovered bridge IP addresses.
#[must_use]
pub fn extract_sorted_bridge_ips(discovery: &MultiVlanDiscoverySummary) -> Vec<String> {
    discovery
        .interfaces
        .iter()
        .flat_map(|iface| {
            iface
                .ipv4_addrs
                .iter()
                .map(ToString::to_string)
                .chain(iface.ipv6_addrs.iter().map(ToString::to_string))
        })
        .collect::<BTreeSet<String>>()
        .into_iter()
        .collect()
}

/// Compute a canonical 64-bit VLAN endpoint fingerprint from a sorted bridge IP slice.
/// Returns `0` iff `sorted_ips.is_empty()` and a deterministic non-zero `u64` otherwise.
#[must_use]
pub fn compute_bridge_vlan_fingerprint(sorted_ips: &[String]) -> u64 {
    if sorted_ips.is_empty() {
        return 0u64;
    }
    const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;
    let mut h = FNV_OFFSET ^ (sorted_ips.len() as u64);
    h = h.wrapping_mul(FNV_PRIME);
    for ip in sorted_ips {
        h ^= ip.len() as u64;
        h = h.wrapping_mul(FNV_PRIME);
        for &b in ip.as_bytes() {
            h ^= u64::from(b);
            h = h.wrapping_mul(FNV_PRIME);
        }
    }
    // SplitMix64 avalanche finalizer; map 0 -> 1 so `fp == 0 <==> sorted_ips.is_empty()`.
    h ^= h >> 30;
    h = h.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h ^= h >> 27;
    h = h.wrapping_mul(0x94d0_49bb_1331_11eb);
    h ^= h >> 31;
    if h == 0 { 1u64 } else { h }
}

const NETLINK_BURST_DEBOUNCE: Duration = Duration::from_millis(150);

/// Periodic fallback poll interval (`4 s`) when event-driven netlink route monitoring is unavailable.
pub const HANDOVER_POLL_FALLBACK_INTERVAL: Duration =
    Duration::from_secs(HANDOVER_POLL_FALLBACK_SECS);

/// Deterministic side-effect action emitted by [`VerifiedDesktopHandoverMealy`] after stepping
/// a refreshed interface IP snapshot.
#[derive(Debug, PartialEq, Eq)]
pub enum HandoverSyncAction {
    /// Interface IP fingerprint is unchanged (`0` packets / `0` `HandoverRebindPermit`s emitted).
    NoOp,
    /// Push initial Home Bridge LAN endpoints without forcing a socket handover rebind.
    PushInitialEndpoints { ips: Vec<String> },
    /// Interface IP fingerprint changed: shared [`DesktopBridgeSharedState`] was refreshed first;
    /// carries the move-only [`HandoverRebindPermit`] required before dispatching `forceHandover`.
    NotifyHandover {
        permit: HandoverRebindPermit,
        ips: Vec<String>,
    },
}

/// Step [`VerifiedDesktopHandoverMealy`] over a fresh [`MultiVlanDiscoverySummary`] and atomically
/// synchronize [`DesktopBridgeSharedState`] **before** returning a [`HandoverSyncAction`].
fn reconcile_discovery_snapshot_and_handover(
    bridge_state: &RwLock<DesktopBridgeSharedState>,
    mealy: &mut VerifiedDesktopHandoverMealy,
    raw_discovered: MultiVlanDiscoverySummary,
) -> HandoverSyncAction {
    let discovered = clamp_discovered_bridge_interfaces(raw_discovered.interfaces);
    let current_ips = extract_sorted_bridge_ips(&discovered);
    let new_fp = compute_bridge_vlan_fingerprint(&current_ips);
    let prev_fp = mealy.current_vlan_fingerprint();
    let (rebind_permit_opt, should_push_initial) =
        mealy.step_vlan_snapshot(new_fp, discovered.non_vpn_interface_count);

    let advertised_ips = if mealy.home_bridge_mode() {
        let snapshot_changed = prev_fp != new_fp
            || bridge_state
                .read()
                .map(|guard| guard.discovery != discovered)
                .unwrap_or(true);
        if snapshot_changed
            && let Ok(mut guard) = bridge_state.write()
        {
            let _ = guard
                .host_machine
                .sync_vlan_interface_count(mealy.non_vpn_interface_count());
            guard.discovery = discovered;
        }
        current_ips
    } else {
        // `--no-home-bridge` never advertises local LAN/VLAN IPs even across network handovers.
        Vec::new()
    };

    match (rebind_permit_opt, should_push_initial) {
        (Some(permit), _) => HandoverSyncAction::NotifyHandover {
            permit,
            ips: advertised_ips,
        },
        (None, true) => HandoverSyncAction::PushInitialEndpoints {
            ips: advertised_ips,
        },
        (None, false) => HandoverSyncAction::NoOp,
    }
}

#[cfg(target_os = "linux")]
type PlatformNetlinkHandle = tokio::io::unix::AsyncFd<std::os::fd::OwnedFd>;
#[cfg(not(target_os = "linux"))]
type PlatformNetlinkHandle = std::convert::Infallible;

#[cfg(target_os = "linux")]
#[allow(deprecated)]
fn open_platform_netlink_handle() -> Option<PlatformNetlinkHandle> {
    mycelium_sys_enclave::open_netlink_route_change_fd()
        .and_then(|fd| tokio::io::unix::AsyncFd::with_interest(fd, tokio::io::Interest::READABLE))
        .ok()
}

#[cfg(not(target_os = "linux"))]
const fn open_platform_netlink_handle() -> Option<PlatformNetlinkHandle> {
    None
}

fn spawn_network_handover_monitor(
    lifecycle: Arc<NodeLifecycleManager>,
    bridge_state: Arc<RwLock<DesktopBridgeSharedState>>,
    home_bridge_mode: bool,
    initial_ips: Vec<String>,
    initial_iface_count: u32,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut last_active_rt_id = lifecycle
            .active_runtime()
            .await
            .map(|rt| Arc::as_ptr(&rt) as usize);
        let mut initial_pushed = false;

        if home_bridge_mode && !initial_ips.is_empty() && last_active_rt_id.is_some() {
            let _ = lifecycle
                .dispatch_ipc(
                    WindowLabel::MainShell,
                    "mesh_update_endpoints",
                    json!({
                        "ips": initial_ips,
                        "localIps": initial_ips,
                    }),
                )
                .await;
            initial_pushed = true;
        }

        let mut netlink_handle = open_platform_netlink_handle();
        let initial_fp = compute_bridge_vlan_fingerprint(&initial_ips);
        let mut mealy = VerifiedDesktopHandoverMealy::new(
            netlink_handle.is_some(),
            home_bridge_mode,
            initial_fp,
            initial_iface_count,
            initial_pushed,
        );
        let lc_notify = lifecycle.lifecycle_changed_notify();

        loop {
            let current_rt_id = lifecycle
                .active_runtime()
                .await
                .map(|rt| Arc::as_ptr(&rt) as usize);

            if current_rt_id.is_none() {
                if mealy.initial_endpoints_pushed() {
                    let _ = mealy.on_runtime_deactivated();
                }
                last_active_rt_id = None;
                lc_notify.notified().await;
                let woken_rt_id = lifecycle
                    .active_runtime()
                    .await
                    .map(|rt| Arc::as_ptr(&rt) as usize);
                let Some(rt_id) = woken_rt_id else {
                    continue;
                };
                last_active_rt_id = Some(rt_id);
                #[cfg(target_os = "linux")]
                if let Some(ref async_fd) = netlink_handle {
                    use std::os::fd::AsFd;
                    let _ = mycelium_sys_enclave::drain_nonblocking_fd(async_fd.get_ref().as_fd());
                }
            } else {
                if current_rt_id != last_active_rt_id {
                    let _ = mealy.on_runtime_deactivated();
                    last_active_rt_id = current_rt_id;
                }

                match mealy.mode() {
                    DesktopHandoverMode::NetlinkActive => {
                        #[cfg(target_os = "linux")]
                        if let Some(ref async_fd) = netlink_handle {
                            let mut netlink_errored = false;
                            {
                                use std::os::fd::AsFd;
                                tokio::select! {
                                    readable_res = async_fd.readable() => {
                                        match readable_res {
                                            Ok(mut guard) => {
                                                let _ = mycelium_sys_enclave::drain_nonblocking_fd(
                                                    guard.get_inner().as_fd(),
                                                );
                                                guard.clear_ready();
                                                let deadline = tokio::time::Instant::now() + NETLINK_BURST_DEBOUNCE;
                                                loop {
                                                    match tokio::time::timeout_at(deadline, async_fd.readable()).await {
                                                        Ok(Ok(mut burst_guard)) => {
                                                            let _ = mycelium_sys_enclave::drain_nonblocking_fd(
                                                                burst_guard.get_inner().as_fd(),
                                                            );
                                                            burst_guard.clear_ready();
                                                        }
                                                        Ok(Err(_)) => {
                                                            netlink_errored = true;
                                                            break;
                                                        }
                                                        Err(_) => break,
                                                    }
                                                }
                                            }
                                            Err(_) => {
                                                netlink_errored = true;
                                            }
                                        }
                                    }
                                    _ = lc_notify.notified() => {}
                                }
                            }
                            if netlink_errored {
                                netlink_handle = None;
                                let _ = mealy.on_netlink_error();
                            }
                        } else {
                            let _ = mealy.on_netlink_error();
                        }

                        #[cfg(not(target_os = "linux"))]
                        {
                            netlink_handle = None;
                            let _ = mealy.on_netlink_error();
                        }
                    }
                    DesktopHandoverMode::PollingFallback => {
                        let mut poll_elapsed = false;
                        tokio::select! {
                            _ = tokio::time::sleep(HANDOVER_POLL_FALLBACK_INTERVAL) => {
                                poll_elapsed = true;
                            }
                            _ = lc_notify.notified() => {}
                        }
                        if poll_elapsed
                            && mealy.step_fallback_poll_tick()
                                == HandoverPollTickOutcome::AttemptNetlinkRebind
                        {
                            debug_assert_eq!(
                                mealy.rebind_backoff_polls(),
                                NETLINK_REBIND_BACKOFF_POLLS
                            );
                            let rebound = open_platform_netlink_handle();
                            let next_mode = mealy.complete_netlink_rebind(rebound.is_some());
                            netlink_handle = rebound;
                            #[cfg(target_os = "linux")]
                            if next_mode == DesktopHandoverMode::NetlinkActive
                                && let Some(ref async_fd) = netlink_handle
                            {
                                use std::os::fd::AsFd;
                                let _ = mycelium_sys_enclave::drain_nonblocking_fd(
                                    async_fd.get_ref().as_fd(),
                                );
                            }
                            #[cfg(not(target_os = "linux"))]
                            let _ = next_mode;
                        }
                    }
                }

                let post_wait_rt_id = lifecycle
                    .active_runtime()
                    .await
                    .map(|rt| Arc::as_ptr(&rt) as usize);
                if post_wait_rt_id.is_none() {
                    if mealy.initial_endpoints_pushed() {
                        let _ = mealy.on_runtime_deactivated();
                    }
                    last_active_rt_id = None;
                    continue;
                }
                if post_wait_rt_id != last_active_rt_id {
                    let _ = mealy.on_runtime_deactivated();
                    last_active_rt_id = post_wait_rt_id;
                }
            }

            let Ok(discovered) =
                tokio::task::spawn_blocking(discover_non_vpn_bridge_interfaces).await
            else {
                continue;
            };

            match reconcile_discovery_snapshot_and_handover(&bridge_state, &mut mealy, discovered) {
                HandoverSyncAction::NotifyHandover { permit, ips } => {
                    let expected_fp = permit.authorized_vlan_fingerprint();
                    let consumed_fp = permit.consume_for_endpoint_rebind();
                    debug_assert_eq!(expected_fp, consumed_fp);
                    let _ = lifecycle
                        .dispatch_ipc(
                            WindowLabel::MainShell,
                            "mesh_update_endpoints",
                            json!({
                                "ips": ips,
                                "localIps": ips,
                                "forceHandover": true,
                            }),
                        )
                        .await;
                }
                HandoverSyncAction::PushInitialEndpoints { ips } => {
                    let _ = lifecycle
                        .dispatch_ipc(
                            WindowLabel::MainShell,
                            "mesh_update_endpoints",
                            json!({
                                "ips": ips,
                                "localIps": ips,
                            }),
                        )
                        .await;
                }
                HandoverSyncAction::NoOp => {}
            }
        }
    })
}

impl DesktopHostRuntime {
    /// Boot a verified, clean-slate (`0` demo posts/peers) Mycelium Desktop & Home Bridge runtime.
    pub async fn boot(config: DesktopLaunchConfig) -> Result<Self, String> {
        // 1. Fail-closed verification of zero-iframe Trusted Types CSP & capability manifests,
        //    minting the linear `VerifiedDesktopCspPermit`.
        let (core_manifests, csp_permit) = verify_desktop_security_manifests_at_startup()?;

        // 2 & 3. Run host security classification and bounded non-VPN interface discovery concurrently.
        let security_task = tokio::task::spawn_blocking(probe_host_desktop_security_profile);
        let discovery_task = tokio::task::spawn_blocking(discover_non_vpn_bridge_interfaces);
        let (security_res, discovery_res) = tokio::join!(security_task, discovery_task);
        let security_profile = security_res
            .map_err(|e| format_desktop_user_error(&format!("security probe failed: {e}")))?;
        let boot_discovery = discovery_res
            .map_err(|e| format_desktop_user_error(&format!("interface discovery failed: {e}")))?;

        // Admit the private-field `VerifiedDesktopHostMachine`, consuming `VerifiedDesktopCspPermit`.
        let host_machine = VerifiedDesktopHostMachine::try_admit(
            security_profile,
            csp_permit,
            config.home_bridge_mode,
            boot_discovery.non_vpn_interface_count,
        )
        .ok_or_else(|| {
            format!(
                "Host OS {:?} (version code {}) failed desktop security admission floor",
                security_profile.os_family, security_profile.os_version_code
            )
        })?;

        let initial_ips = extract_sorted_bridge_ips(&boot_discovery);
        let initial_iface_count = boot_discovery.non_vpn_interface_count;
        let published_discovery = if host_machine.home_bridge_mode() {
            boot_discovery
        } else {
            MultiVlanDiscoverySummary::empty()
        };

        // 4. Open explicit lifecycle manager without creating vault files on an empty directory.
        let lifecycle = NodeLifecycleManager::open_dir(
            &config.data_dir,
            &config.udp_bind_addr,
            desktop_tier_to_posture(host_machine.security_profile().tier),
        )
        .await
        .map_err(|e| format_desktop_user_error(&e.user_facing_message()))?;

        // 5. Honor explicit `--handle <@HANDLE>` CLI provisioning / verification when supplied.
        let requested_handle = config.handle.trim();
        if !requested_handle.is_empty() {
            let status = lifecycle
                .dispatch_ipc(WindowLabel::MainShell, "node_lifecycle_status", json!({}))
                .await
                .map_err(|e| format_desktop_user_error(&e.user_facing_message()))?;
            if status["state"].as_str() == Some("active") {
                let existing = status["handle"].as_str().unwrap_or("");
                let normalize = |h: &str| {
                    let s = h.trim().trim_start_matches('@').to_ascii_lowercase();
                    s.strip_suffix(".myc").unwrap_or(&s).to_string()
                };
                if !existing.is_empty() && normalize(existing) != normalize(requested_handle) {
                    return Err(format!(
                        "Account in this vault is already configured as `{existing}` (cannot override with `{requested_handle}`)."
                    ));
                }
            } else {
                let display_seed = requested_handle
                    .trim_start_matches('@')
                    .trim_end_matches(".myc")
                    .trim();
                let display_name = if display_seed.is_empty() {
                    "Mycelium Desktop"
                } else {
                    display_seed
                };
                lifecycle
                    .dispatch_ipc(
                        WindowLabel::MainShell,
                        "account_create",
                        json!({
                            "handle": requested_handle,
                            "displayName": display_name,
                        }),
                    )
                    .await
                    .map_err(|e| format_desktop_user_error(&e.user_facing_message()))?;
            }
        }

        // 6. Background network-interface handover Mealy monitor (netlink + 4 s poll + 16 s rebind backoff).
        let lifecycle = Arc::new(lifecycle);
        let bridge_state = Arc::new(RwLock::new(DesktopBridgeSharedState {
            host_machine,
            discovery: published_discovery,
        }));
        let handover_monitor = spawn_network_handover_monitor(
            Arc::clone(&lifecycle),
            Arc::clone(&bridge_state),
            config.home_bridge_mode,
            initial_ips,
            initial_iface_count,
        );

        Ok(Self {
            lifecycle,
            core_manifests,
            bridge_state,
            handover_monitor: Some(handover_monitor),
        })
    }

    /// Borrow the verified core Tauri v2 CSP & capability manifest bundle.
    #[must_use]
    pub const fn core_manifests(&self) -> &VerifiedTauriManifests {
        &self.core_manifests
    }

    /// Immutable verified host [`DesktopSecurityProfile`].
    #[must_use]
    pub fn security_profile(&self) -> DesktopSecurityProfile {
        self.bridge_state
            .read()
            .expect("DesktopBridgeSharedState poisoned")
            .host_machine
            .security_profile()
    }

    /// Whether Always-On Home Bridge LAN/Multi-VLAN advertisement is enabled.
    #[must_use]
    pub fn home_bridge_mode(&self) -> bool {
        self.bridge_state
            .read()
            .expect("DesktopBridgeSharedState poisoned")
            .host_machine
            .home_bridge_mode()
    }

    /// Confirm zero-iframe Trusted Types CSP was verified via [`VerifiedDesktopCspPermit`].
    #[must_use]
    pub fn csp_verified(&self) -> bool {
        self.bridge_state
            .read()
            .expect("DesktopBridgeSharedState poisoned")
            .host_machine
            .csp_verified()
    }

    /// Bounded count of discovered non-VPN LAN/Multi-VLAN interfaces (`0..=MAX_DESKTOP_INTERFACES`).
    #[must_use]
    pub fn non_vpn_interface_count(&self) -> u32 {
        self.bridge_state
            .read()
            .expect("DesktopBridgeSharedState poisoned")
            .host_machine
            .non_vpn_interface_count()
    }

    /// Clamped local EigenTrust score (`<= security_profile.eigentrust_ceiling_q32`).
    #[must_use]
    pub fn effective_eigentrust_q32(&self) -> u64 {
        self.bridge_state
            .read()
            .expect("DesktopBridgeSharedState poisoned")
            .host_machine
            .effective_eigentrust_q32()
    }

    /// Active Reach Restriction Tier (`0..=3`).
    #[must_use]
    pub fn reach_tier(&self) -> u8 {
        self.bridge_state
            .read()
            .expect("DesktopBridgeSharedState poisoned")
            .host_machine
            .reach_tier()
    }

    /// Whether local DAMP equivocation slashing is active.
    #[must_use]
    pub fn damp_slashed(&self) -> bool {
        self.bridge_state
            .read()
            .expect("DesktopBridgeSharedState poisoned")
            .host_machine
            .damp_slashed()
    }

    /// Synchronize observed local EigenTrust, DAMP slashing posture, and Reach Restriction Tier
    /// into [`VerifiedDesktopHostMachine`], returning the clamped `effective_eigentrust_q32`.
    pub fn sync_trust_and_reach(
        &self,
        observed_eigentrust_q32: u64,
        damp_slashed: bool,
        reach_tier: u8,
    ) -> u64 {
        self.bridge_state
            .write()
            .expect("DesktopBridgeSharedState poisoned")
            .host_machine
            .sync_trust_and_reach(observed_eigentrust_q32, damp_slashed, reach_tier)
    }

    /// Attempt to mint a move-only [`ApexSeederPermit`] authorizing 5-Lock Socialized APK Apex Seeding.
    #[must_use]
    pub fn try_issue_apex_seeder_permit(&self) -> Option<ApexSeederPermit> {
        self.bridge_state
            .read()
            .expect("DesktopBridgeSharedState poisoned")
            .host_machine
            .try_issue_apex_seeder_permit()
    }

    /// Verify and consume a linear [`ApexSeederPermit`], returning the authorized clamped
    /// `Q0.32` EigenTrust (`>= TAU_APEX_SEEDER_Q32`) iff all 5-Lock appliance gates hold.
    #[must_use]
    pub fn authorize_5lock_apex_seeding(&self) -> Option<u64> {
        let permit = self.try_issue_apex_seeder_permit()?;
        let iface_count = permit.non_vpn_interface_count();
        let peeked_trust = permit.effective_eigentrust_q32();
        debug_assert!((1..=MAX_DESKTOP_INTERFACES).contains(&iface_count));
        let consumed_trust = permit.consume_for_apex_seeding();
        debug_assert_eq!(peeked_trust, consumed_trust);
        Some(consumed_trust)
    }

    /// Current live snapshot of discovered non-VPN LAN / Multi-VLAN bridge interfaces (`<= 16`).
    #[must_use]
    pub fn network_discovery_snapshot(&self) -> MultiVlanDiscoverySummary {
        let Ok(guard) = self.bridge_state.read() else {
            return MultiVlanDiscoverySummary::empty();
        };
        if !guard.host_machine.home_bridge_mode() {
            return MultiVlanDiscoverySummary::empty();
        }
        guard.discovery.clone()
    }

    /// Dynamically evaluated Home Bridge Appliance capabilities from [`VerifiedDesktopHostMachine`].
    #[must_use]
    pub fn appliance_role(&self) -> HomeBridgeApplianceRole {
        self.bridge_state
            .read()
            .expect("DesktopBridgeSharedState poisoned")
            .host_machine
            .appliance_role()
    }

    /// Build the loopback HTTP/SSE + capability-isolated IPC `axum::Router` with strict
    /// zero-iframe CSP, `X-Frame-Options: DENY`, and `X-Content-Type-Options: nosniff` headers.
    pub fn build_loopback_router(&self) -> Router {
        build_lifecycle_router(Arc::clone(&self.lifecycle))
    }

    /// Dispatch a capability-isolated Tauri v2 / desktop IPC command (`"main-shell"` vs `"vault-admin"`).
    pub async fn dispatch_ipc(
        &self,
        window_label: &str,
        command: &str,
        payload: Value,
    ) -> Result<Value, UiError> {
        let window = WindowLabel::parse(window_label)?;
        self.lifecycle.dispatch_ipc(window, command, payload).await
    }

    /// Dispatch a capability-isolated desktop IPC command and format any error as a
    /// consumer-safe `{ "ok": false, "error": "..." }` JSON payload.
    pub async fn dispatch_ipc_response(
        &self,
        window_label: &str,
        command: &str,
        payload: Value,
    ) -> Value {
        match self.dispatch_ipc(window_label, command, payload).await {
            Ok(val) => val,
            Err(err) => json!({
                "ok": false,
                "error": format_desktop_user_error(&err.user_facing_message()),
            }),
        }
    }

    /// Calm, human-friendly Account Safety label (zero crypto/TPM/key jargon).
    #[must_use]
    pub fn calm_protection_label(&self) -> &'static str {
        let profile = self.security_profile();
        calm_desktop_protection_status(&profile)
    }

    /// Structured status summary for desktop diagnostics & Home Bridge Appliance orchestration.
    pub async fn appliance_status_json(&self) -> Value {
        let active_rt = self.lifecycle.active_runtime().await;
        let (
            security_profile,
            home_bridge_mode,
            csp_verified,
            effective_eigentrust_q32,
            reach_tier,
            damp_slashed,
            appliance_role,
            discovery_snapshot,
        ) = {
            let guard = self
                .bridge_state
                .read()
                .expect("DesktopBridgeSharedState poisoned");
            let hm = &guard.host_machine;
            let hm_enabled = hm.home_bridge_mode();
            (
                hm.security_profile(),
                hm_enabled,
                hm.csp_verified(),
                hm.effective_eigentrust_q32(),
                hm.reach_tier(),
                hm.damp_slashed(),
                hm.appliance_role(),
                if hm_enabled {
                    guard.discovery.clone()
                } else {
                    MultiVlanDiscoverySummary::empty()
                },
            )
        };
        let apex_seeder_authorized = self.authorize_5lock_apex_seeding().is_some();

        let (lifecycle_state, udp_listen_addr, non_loopback_endpoints) = match active_rt {
            Some(rt) => {
                let port = rt.udp_listen_addr().port();
                let eps: Vec<String> = if home_bridge_mode {
                    discovery_snapshot
                        .interfaces
                        .iter()
                        .flat_map(|iface| {
                            let v4_iter = iface
                                .ipv4_addrs
                                .iter()
                                .map(move |ip| SocketAddr::new(IpAddr::V4(*ip), port).to_string());
                            let v6_iter = iface
                                .ipv6_addrs
                                .iter()
                                .map(move |ip| SocketAddr::new(IpAddr::V6(*ip), port).to_string());
                            v4_iter.chain(v6_iter)
                        })
                        .collect()
                } else {
                    Vec::new()
                };
                ("active", rt.udp_advertised_addr().to_string(), eps)
            }
            None => ("unconfigured", String::new(), Vec::new()),
        };

        json!({
            "ok": true,
            "lifecycleState": lifecycle_state,
            "udpListenAddr": udp_listen_addr,
            "homeBridgeMode": home_bridge_mode,
            "calmAccountSafety": calm_desktop_protection_status(&security_profile),
            "securityProfile": security_profile,
            "applianceRole": appliance_role,
            "effectiveEigentrustQ32": effective_eigentrust_q32,
            "reachTier": reach_tier,
            "dampSlashed": damp_slashed,
            "apexSeederPermitAuthorized": apex_seeder_authorized,
            "networkDiscovery": discovery_snapshot,
            "advertisedLanEndpoints": non_loopback_endpoints,
            "cspVerified": csp_verified,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn desktop_trust_and_argon2_constants_match_core_crates() {
        assert_eq!(
            desktop_polymorphic::MISSING_SELF_CEILING_Q32,
            mycelium_trust::TAU_MISSING_SELF_Q32 as u64
        );
        assert_eq!(
            desktop_polymorphic::TAU_TRUSTED_Q32,
            mycelium_trust::TAU_TRUSTED_Q32 as u64
        );
        assert_eq!(
            desktop_polymorphic::TAU_APK_WITNESS_Q32,
            mycelium_ui::TAU_APK_WITNESS_Q32 as u64
        );
        assert_eq!(
            desktop_polymorphic::TAU_APEX_SEEDER_Q32,
            mycelium_ui::TAU_APEX_SEEDER_Q32 as u64
        );
        assert_eq!(
            desktop_polymorphic::DESKTOP_ARGON2_MEMORY_KIB,
            mycelium_keystore::ARGON2_DESKTOP_M_COST_KIB
        );
    }

    #[test]
    fn startup_csp_permit_bundle_targets_and_zero_jargon_verification() {
        let (manifests, csp_permit) =
            verify_desktop_security_manifests_at_startup().expect("embedded desktop manifests valid");
        assert_eq!(manifests.csp, EXPECTED_TAURI_CSP);
        assert!(csp_permit.consume_verified());

        for p in [
            classify_desktop_security(DesktopOsFamily::Windows, 22_631, true, true, false),
            classify_desktop_security(DesktopOsFamily::Windows, 19_045, false, false, false),
            classify_desktop_security(DesktopOsFamily::MacOs, 14, true, true, false),
            classify_desktop_security(DesktopOsFamily::Linux, 608, true, true, false),
            classify_desktop_security(DesktopOsFamily::Linux, 608, false, false, true),
        ] {
            let label = calm_desktop_protection_status(&p);
            assert_zero_ui_jargon(label).expect("calm Account Safety label must contain zero jargon");
        }

        let tampered_iframe =
            DESKTOP_TAURI_CONF_JSON.replace("frame-src 'none'", "frame-src 'self'");
        assert!(
            verify_desktop_tauri_json_bundle(
                &tampered_iframe,
                DESKTOP_MAIN_SHELL_CAP_JSON,
                DESKTOP_VAULT_ADMIN_CAP_JSON,
            )
            .is_err()
        );

        let tampered_global = DESKTOP_TAURI_CONF_JSON
            .replace("\"withGlobalTauri\": false", "\"withGlobalTauri\": true");
        assert!(
            verify_desktop_tauri_json_bundle(
                &tampered_global,
                DESKTOP_MAIN_SHELL_CAP_JSON,
                DESKTOP_VAULT_ADMIN_CAP_JSON,
            )
            .is_err()
        );

        let leaked_cap = DESKTOP_MAIN_SHELL_CAP_JSON.replace(
            "\"mycelium:allow-gathering-write\"",
            "\"mycelium:allow-gathering-write\", \"mycelium:allow-vault-unlock\"",
        );
        assert!(
            verify_desktop_tauri_json_bundle(
                DESKTOP_TAURI_CONF_JSON,
                &leaked_cap,
                DESKTOP_VAULT_ADMIN_CAP_JSON,
            )
            .is_err()
        );
    }

    #[test]
    fn linux_kernel_parser_multi_vlan_filter_and_16_interface_clamp() {
        assert_eq!(parse_linux_kernel_version_code("6.8.12-arch1-1"), 608);
        assert_eq!(parse_linux_kernel_version_code("5.15.0-122-generic"), 515);
        assert_eq!(parse_linux_kernel_version_code("5.10.198"), 510);

        let sample_if_inet6 = "\
00000000000000000000000000000001 01 80 10 80       lo\n\
fd7a115c99e000010000000000000001 09 80 00 80 tailscale0\n\
fd00001000000000021122fffe334455 02 40 00 80  eth0.10\n\
fd00002000000000021122fffe334456 03 40 00 80  eth0.20\n\
fe80000000000000021122fffe334457 08 40 20 80     tun0\n";

        let parsed = parse_proc_net_if_inet6(sample_if_inet6);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].0, "eth0.10");
        assert_eq!(parsed[1].0, "eth0.20");

        let sample_routes = "\
Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
eth0.10\t00000000\t010AA8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n\
eth0.10\t000AA8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n\
eth0.20\t0014A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n\
tun0\t0008000A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n";
        let v4_20 = Ipv4Addr::new(192, 168, 20, 42);
        let v4_unknown = Ipv4Addr::new(172, 20, 5, 9);
        let mut by_name = BTreeMap::new();
        by_name.insert(
            "eth0.10".to_string(),
            DiscoveredBridgeInterface {
                name: "eth0.10".to_string(),
                ipv4_addrs: Vec::new(),
                ipv6_addrs: Vec::new(),
                is_vlan_subinterface: true,
            },
        );
        by_name.insert(
            "eth0.20".to_string(),
            DiscoveredBridgeInterface {
                name: "eth0.20".to_string(),
                ipv4_addrs: Vec::new(),
                ipv6_addrs: Vec::new(),
                is_vlan_subinterface: true,
            },
        );
        let subnets = if cfg!(target_endian = "little") {
            parse_proc_net_route_subnets(sample_routes)
        } else {
            vec![
                (
                    "eth0.10".to_string(),
                    u32::from(Ipv4Addr::new(192, 168, 10, 0)),
                    0xFFFF_FF00,
                ),
                (
                    "eth0.20".to_string(),
                    u32::from(Ipv4Addr::new(192, 168, 20, 0)),
                    0xFFFF_FF00,
                ),
            ]
        };
        attach_probed_ips_to_interfaces(&mut by_name, &subnets, vec![v4_20, v4_unknown], Vec::new());
        assert!(by_name["eth0.10"].ipv4_addrs.is_empty());
        assert_eq!(by_name["eth0.20"].ipv4_addrs, vec![v4_20]);
        assert_eq!(by_name["probed"].ipv4_addrs, vec![v4_unknown]);

        // 20 VLAN interfaces (> MAX_DESKTOP_INTERFACES = 16) clamp to 16 while preserving IP-bearing NICs
        let mut twenty_ifaces = Vec::new();
        for idx in 0..18 {
            twenty_ifaces.push(DiscoveredBridgeInterface {
                name: format!("dummy{idx:02}"),
                ipv4_addrs: Vec::new(),
                ipv6_addrs: Vec::new(),
                is_vlan_subinterface: false,
            });
        }
        twenty_ifaces.push(DiscoveredBridgeInterface {
            name: "wlan0.40".to_string(),
            ipv4_addrs: vec![Ipv4Addr::new(10, 40, 0, 2)],
            ipv6_addrs: Vec::new(),
            is_vlan_subinterface: true,
        });
        twenty_ifaces.push(DiscoveredBridgeInterface {
            name: "zeth9.50".to_string(),
            ipv4_addrs: Vec::new(),
            ipv6_addrs: vec![Ipv6Addr::new(0xfd00, 0, 0, 0x50, 0, 0, 0, 2)],
            is_vlan_subinterface: true,
        });
        let clamped = clamp_discovered_bridge_interfaces(twenty_ifaces);
        assert_eq!(clamped.non_vpn_interface_count, MAX_DESKTOP_INTERFACES);
        assert_eq!(clamped.interfaces.len(), MAX_DESKTOP_INTERFACES as usize);
        assert!(clamped.dual_stack_active);
        assert!(clamped.interfaces.iter().any(|i| i.name == "wlan0.40"));
        assert!(clamped.interfaces.iter().any(|i| i.name == "zeth9.50"));
    }

    #[test]
    fn bridge_ip_extraction_and_vlan_fingerprint_detect_handover() {
        assert_eq!(compute_bridge_vlan_fingerprint(&[]), 0);

        let wifi = MultiVlanDiscoverySummary {
            interfaces: vec![
                DiscoveredBridgeInterface {
                    name: "wlan0".to_string(),
                    ipv4_addrs: vec![
                        Ipv4Addr::new(192, 168, 1, 20),
                        Ipv4Addr::new(192, 168, 1, 20),
                    ],
                    ipv6_addrs: vec![Ipv6Addr::new(0xfd00, 0, 0, 1, 0, 0, 0, 2)],
                    is_vlan_subinterface: false,
                },
                DiscoveredBridgeInterface {
                    name: "eth0".to_string(),
                    ipv4_addrs: vec![Ipv4Addr::new(10, 0, 0, 15)],
                    ipv6_addrs: Vec::new(),
                    is_vlan_subinterface: false,
                },
            ],
            dual_stack_active: true,
            non_vpn_interface_count: 2,
            vlan_subinterface_count: 0,
        };
        let hotspot = MultiVlanDiscoverySummary {
            interfaces: vec![DiscoveredBridgeInterface {
                name: "wlan0".to_string(),
                ipv4_addrs: vec![Ipv4Addr::new(172, 20, 10, 4)],
                ipv6_addrs: Vec::new(),
                is_vlan_subinterface: false,
            }],
            dual_stack_active: false,
            non_vpn_interface_count: 1,
            vlan_subinterface_count: 0,
        };

        let wifi_ips = extract_sorted_bridge_ips(&wifi);
        assert_eq!(wifi_ips, vec!["10.0.0.15", "192.168.1.20", "fd00:0:0:1::2"]);
        let wifi_fp = compute_bridge_vlan_fingerprint(&wifi_ips);
        assert_ne!(wifi_fp, 0);
        assert_eq!(wifi_fp, compute_bridge_vlan_fingerprint(&wifi_ips));
        let hotspot_fp = compute_bridge_vlan_fingerprint(&extract_sorted_bridge_ips(&hotspot));
        assert_ne!(wifi_fp, hotspot_fp);
    }

    #[tokio::test]
    async fn desktop_cli_handle_and_no_home_bridge_flags_never_leak_lan_ips_on_handover() {
        let dir = std::env::temp_dir().join(format!(
            "mycelium-desktop-flags-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);

        let host = DesktopHostRuntime::boot(DesktopLaunchConfig {
            data_dir: dir.clone(),
            listen_addr: "127.0.0.1:0".to_string(),
            udp_bind_addr: "127.0.0.1:0".to_string(),
            handle: "@bridge-cli.myc".to_string(),
            home_bridge_mode: false,
        })
        .await
        .expect("boot with --handle and --no-home-bridge");

        assert!(!host.home_bridge_mode());
        assert!(host.csp_verified());
        assert_eq!(host.core_manifests().csp, EXPECTED_TAURI_CSP);
        assert_eq!(host.non_vpn_interface_count(), 0);
        assert_eq!(host.network_discovery_snapshot().non_vpn_interface_count, 0);
        let role = host.appliance_role();
        assert!(!role.can_lan_relay);
        assert!(!role.can_multi_vlan_bridge);
        assert!(!role.can_seed_5lock_apk_witness);
        assert!(!role.can_seed_5lock_apk_apex);
        assert!(host.authorize_5lock_apex_seeding().is_none());

        // Regression test for `--no-home-bridge` IP leak: roaming to a new VLAN subnet must emit
        // a `HandoverRebindPermit` so UDP transport rebinds, while keeping `ips` strictly empty!
        let mut mealy = VerifiedDesktopHandoverMealy::new(false, false, 0x1111, 0, false);
        let roamed = MultiVlanDiscoverySummary {
            interfaces: vec![DiscoveredBridgeInterface {
                name: "wlan0".to_string(),
                ipv4_addrs: vec![Ipv4Addr::new(172, 20, 10, 4)],
                ipv6_addrs: Vec::new(),
                is_vlan_subinterface: false,
            }],
            dual_stack_active: false,
            non_vpn_interface_count: 1,
            vlan_subinterface_count: 0,
        };
        match reconcile_discovery_snapshot_and_handover(&host.bridge_state, &mut mealy, roamed) {
            HandoverSyncAction::NotifyHandover { permit, ips } => {
                assert!(
                    ips.is_empty(),
                    "--no-home-bridge must never advertise LAN IPs on handover"
                );
                let _ = permit.consume_for_endpoint_rebind();
            }
            other => panic!("expected NotifyHandover with empty IPs, got {other:?}"),
        }
        assert_eq!(host.non_vpn_interface_count(), 0);

        let status = host.appliance_status_json().await;
        assert_eq!(status["lifecycleState"], "active");
        assert_eq!(status["homeBridgeMode"], false);
        assert!(status["advertisedLanEndpoints"].as_array().unwrap().is_empty());

        let state = host
            .dispatch_ipc("main-shell", "initial_state", json!({}))
            .await
            .expect("initial_state");
        assert_eq!(state["localHandle"], "@bridge-cli.myc");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn desktop_clean_slate_boot_capability_isolation_and_loopback_csp_headers() {
        let dir = std::env::temp_dir().join(format!(
            "mycelium-desktop-host-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);

        let host = DesktopHostRuntime::boot(DesktopLaunchConfig {
            data_dir: dir.clone(),
            listen_addr: "127.0.0.1:0".to_string(),
            udp_bind_addr: "127.0.0.1:0".to_string(),
            handle: String::new(),
            home_bridge_mode: true,
        })
        .await
        .expect("boot clean-slate desktop host");

        assert_ne!(host.security_profile().tier, DesktopSecurityTier::UnsupportedOs);
        assert_eq!(host.effective_eigentrust_q32(), 0);
        assert_eq!(host.reach_tier(), desktop_polymorphic::DESKTOP_REACH_TIER_NONE);
        assert!(!host.damp_slashed());
        assert_zero_ui_jargon(host.calm_protection_label()).unwrap();

        // Syncing trust standing clamps to host hardware / Missing-Self ceiling
        let synced_trust = host.sync_trust_and_reach(
            desktop_polymorphic::Q32_ONE,
            false,
            desktop_polymorphic::DESKTOP_REACH_TIER_COMMONS_QUARANTINE,
        );
        assert_eq!(synced_trust, host.security_profile().eigentrust_ceiling_q32);
        assert_eq!(
            host.reach_tier(),
            desktop_polymorphic::DESKTOP_REACH_TIER_COMMONS_QUARANTINE
        );

        assert!(!dir.join("local_identity.mycenc").exists());
        let lifecycle_before = host
            .dispatch_ipc("main-shell", "node_lifecycle_status", json!({}))
            .await
            .expect("node_lifecycle_status");
        assert_eq!(lifecycle_before["state"], "unconfigured");
        assert_eq!(lifecycle_before["needsOnboarding"], true);

        let status_unconf = host.appliance_status_json().await;
        assert_eq!(status_unconf["lifecycleState"], "unconfigured");

        let created = host
            .dispatch_ipc(
                "main-shell",
                "account_create",
                json!({
                    "handle": "@desktop-clear.myc",
                    "displayName": "Desktop Clear",
                }),
            )
            .await
            .expect("account_create");
        assert_eq!(created["ok"], true);
        assert_eq!(created["state"], "active");
        assert!(dir.join("local_identity.mycenc").exists());

        let state = host
            .dispatch_ipc("main-shell", "initial_state", json!({}))
            .await
            .expect("main-shell initial_state");
        assert_eq!(state["localHandle"], "@desktop-clear.myc");
        assert!(state["peers"].as_object().unwrap().is_empty());
        assert!(state["posts"].as_array().unwrap().is_empty());
        assert!(state["chatMessages"].as_array().unwrap().is_empty());
        assert!(state["gatherings"].as_array().unwrap().is_empty());

        let status_active = host.appliance_status_json().await;
        assert_eq!(status_active["lifecycleState"], "active");

        assert!(
            host.dispatch_ipc("main-shell", "vault_status", json!({}))
                .await
                .is_err()
        );
        let denied_json = host
            .dispatch_ipc_response("main-shell", "vault_status", json!({}))
            .await;
        assert_eq!(denied_json["ok"], false);
        assert_zero_ui_jargon(denied_json["error"].as_str().unwrap_or("")).unwrap();
        assert_eq!(
            format_desktop_user_error("serde tokio SomaticGate failure"),
            "Something went wrong on this device. Please try again."
        );
        assert!(
            host.dispatch_ipc("main-shell", "profile_recovery_code_get", json!({}))
                .await
                .is_err()
        );
        let vault_ok = host
            .dispatch_ipc("vault-admin", "vault_status", json!({}))
            .await
            .expect("vault-admin vault_status");
        assert!(vault_ok.get("error").is_none());
        assert!(
            host.dispatch_ipc("vault-admin", "feed_publish", json!({ "body": "denied" }))
                .await
                .is_err()
        );

        let router = host.build_loopback_router();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind ephemeral loopback");
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        let mut stream = tokio::net::TcpStream::connect(addr)
            .await
            .expect("connect loopback");
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            .await
            .expect("write HTTP GET");
        let mut raw_resp = Vec::new();
        stream.read_to_end(&mut raw_resp).await.expect("read HTTP response");
        let resp_text = String::from_utf8_lossy(&raw_resp);
        let lower_headers = resp_text
            .split("\r\n\r\n")
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        assert!(lower_headers.contains("200 ok"));
        assert!(lower_headers.contains("content-security-policy:"));
        assert!(lower_headers.contains("frame-src 'none'"));
        assert!(lower_headers.contains("child-src 'none'"));
        assert!(lower_headers.contains("object-src 'none'"));
        assert!(lower_headers.contains("require-trusted-types-for 'script'"));
        assert!(lower_headers.contains("x-frame-options: deny"));
        assert!(lower_headers.contains("x-content-type-options: nosniff"));
        assert!(lower_headers.contains("referrer-policy: no-referrer"));

        server_task.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn verified_handover_mealy_enforces_4_tick_16s_netlink_rebind_backoff() {
        assert_eq!(HANDOVER_POLL_FALLBACK_INTERVAL, Duration::from_secs(4));
        assert_eq!(
            HANDOVER_POLL_FALLBACK_SECS * u64::from(NETLINK_REBIND_BACKOFF_POLLS),
            16
        );

        let unavailable = VerifiedDesktopHandoverMealy::new(false, true, 0, 1, false);
        assert_eq!(unavailable.mode(), DesktopHandoverMode::PollingFallback);
        assert_eq!(unavailable.rebind_backoff_polls(), 0);

        let mut mealy = VerifiedDesktopHandoverMealy::new(true, true, 0x55, 2, true);
        assert_eq!(mealy.mode(), DesktopHandoverMode::NetlinkActive);
        assert_eq!(mealy.on_netlink_error(), DesktopHandoverMode::PollingFallback);
        assert_eq!(mealy.rebind_backoff_polls(), 0);

        for expected_tick in 1..NETLINK_REBIND_BACKOFF_POLLS {
            assert_eq!(
                mealy.step_fallback_poll_tick(),
                HandoverPollTickOutcome::BackoffCoolingDown
            );
            assert_eq!(mealy.rebind_backoff_polls(), expected_tick);
        }

        assert_eq!(
            mealy.step_fallback_poll_tick(),
            HandoverPollTickOutcome::AttemptNetlinkRebind
        );
        assert_eq!(mealy.rebind_backoff_polls(), NETLINK_REBIND_BACKOFF_POLLS);

        // Failed rebind resets backoff to 0 and stays in PollingFallback
        assert_eq!(
            mealy.complete_netlink_rebind(false),
            DesktopHandoverMode::PollingFallback
        );
        assert_eq!(mealy.rebind_backoff_polls(), 0);

        // Full 4-tick cycle required before next rebind succeeds onto NetlinkActive
        for _ in 1..NETLINK_REBIND_BACKOFF_POLLS {
            assert_eq!(
                mealy.step_fallback_poll_tick(),
                HandoverPollTickOutcome::BackoffCoolingDown
            );
        }
        assert_eq!(
            mealy.step_fallback_poll_tick(),
            HandoverPollTickOutcome::AttemptNetlinkRebind
        );
        assert_eq!(
            mealy.complete_netlink_rebind(true),
            DesktopHandoverMode::NetlinkActive
        );
        assert_eq!(mealy.rebind_backoff_polls(), 0);
    }

    #[tokio::test]
    async fn handover_reconcile_atomically_refreshes_bridge_state_and_absorbs_unchanged_vlans() {
        let initial_wifi = MultiVlanDiscoverySummary {
            interfaces: vec![DiscoveredBridgeInterface {
                name: "wlan0".to_string(),
                ipv4_addrs: vec![Ipv4Addr::new(192, 168, 1, 20)],
                ipv6_addrs: Vec::new(),
                is_vlan_subinterface: false,
            }],
            dual_stack_active: false,
            non_vpn_interface_count: 1,
            vlan_subinterface_count: 0,
        };

        let dir = std::env::temp_dir().join(format!(
            "mycelium-desktop-handover-snapshot-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let host = DesktopHostRuntime::boot(DesktopLaunchConfig {
            data_dir: dir.clone(),
            listen_addr: "127.0.0.1:0".to_string(),
            udp_bind_addr: "127.0.0.1:0".to_string(),
            handle: "@handover-bridge.myc".to_string(),
            home_bridge_mode: true,
        })
        .await
        .expect("boot home bridge desktop host");

        let init_ips = extract_sorted_bridge_ips(&initial_wifi);
        let init_fp = compute_bridge_vlan_fingerprint(&init_ips);
        let mut mealy = VerifiedDesktopHandoverMealy::new(true, true, init_fp, 1, false);

        // 1. Initial push when VLAN fingerprint is unchanged and not yet pushed (`0` HandoverRebindPermits!)
        let action_init = reconcile_discovery_snapshot_and_handover(
            &host.bridge_state,
            &mut mealy,
            initial_wifi.clone(),
        );
        assert_eq!(
            action_init,
            HandoverSyncAction::PushInitialEndpoints {
                ips: vec!["192.168.1.20".to_string()],
            }
        );
        assert!(mealy.initial_endpoints_pushed());

        // 2. Subsequent unchanged VLAN snapshot emits NoOp (`0` permits, `0` packets)
        let action_noop = reconcile_discovery_snapshot_and_handover(
            &host.bridge_state,
            &mut mealy,
            initial_wifi.clone(),
        );
        assert_eq!(action_noop, HandoverSyncAction::NoOp);

        // 3. Runtime deactivation (`Active -> Unconfigured -> Active`) re-arms one-shot initial push
        assert!(!mealy.on_runtime_deactivated());
        assert_eq!(
            reconcile_discovery_snapshot_and_handover(
                &host.bridge_state,
                &mut mealy,
                initial_wifi,
            ),
            HandoverSyncAction::PushInitialEndpoints {
                ips: vec!["192.168.1.20".to_string()],
            }
        );

        // 4. Roaming to dual-VLAN hotspot + eth0.20 refreshes BOTH `discovery` and `host_machine`
        //    interface count atomically BEFORE returning `NotifyHandover` with `HandoverRebindPermit`.
        let roamed_multi_vlan = MultiVlanDiscoverySummary {
            interfaces: vec![
                DiscoveredBridgeInterface {
                    name: "eth0.20".to_string(),
                    ipv4_addrs: vec![Ipv4Addr::new(10, 20, 0, 5)],
                    ipv6_addrs: vec![Ipv6Addr::new(0xfd00, 0, 0, 0x20, 0, 0, 0, 5)],
                    is_vlan_subinterface: true,
                },
                DiscoveredBridgeInterface {
                    name: "wlan0".to_string(),
                    ipv4_addrs: vec![Ipv4Addr::new(172, 20, 10, 4)],
                    ipv6_addrs: Vec::new(),
                    is_vlan_subinterface: false,
                },
            ],
            dual_stack_active: true,
            non_vpn_interface_count: 2,
            vlan_subinterface_count: 1,
        };
        let expected_roam_ips = vec![
            "10.20.0.5".to_string(),
            "172.20.10.4".to_string(),
            "fd00:0:0:20::5".to_string(),
        ];
        let expected_roam_fp = compute_bridge_vlan_fingerprint(&expected_roam_ips);

        match reconcile_discovery_snapshot_and_handover(
            &host.bridge_state,
            &mut mealy,
            roamed_multi_vlan.clone(),
        ) {
            HandoverSyncAction::NotifyHandover { permit, ips } => {
                assert_eq!(ips, expected_roam_ips);
                assert_eq!(permit.authorized_vlan_fingerprint(), expected_roam_fp);
                assert_eq!(permit.consume_for_endpoint_rebind(), expected_roam_fp);
            }
            other => panic!("expected NotifyHandover, got {other:?}"),
        }

        assert_eq!(host.network_discovery_snapshot(), roamed_multi_vlan);
        assert_eq!(host.non_vpn_interface_count(), 2);
        assert!(host.appliance_role().can_multi_vlan_bridge);

        let live_status = host.appliance_status_json().await;
        assert_eq!(live_status["networkDiscovery"]["nonVpnInterfaceCount"], 2);
        assert_eq!(live_status["networkDiscovery"]["vlanSubinterfaceCount"], 1);
        let advertised: Vec<String> = live_status["advertisedLanEndpoints"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str().map(ToString::to_string))
            .collect();
        assert!(advertised.iter().any(|ep| ep.starts_with("172.20.10.4:")));
        assert!(advertised.iter().any(|ep| ep.starts_with("10.20.0.5:")));
        assert!(advertised.iter().any(|ep| ep.starts_with("[fd00:0:0:20::5]:")));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
