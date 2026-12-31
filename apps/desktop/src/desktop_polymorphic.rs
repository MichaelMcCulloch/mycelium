// SPDX-License-Identifier: AGPL-3.0-or-later
#![allow(unexpected_cfgs)]
#![cfg_attr(not(verus_keep_ghost), forbid(unsafe_code))]
//! Polymorphic Desktop Hardware Security, Zero-Iframe CSP & Multi-VLAN Home Bridge Mealy Engine
//! for Windows (`10 1903+` / `11`), macOS (`13 Ventura+`), and Linux (`5.15 LTS+`).
//!
//! Single-AST Dual `Verus` + `Cargo` Verified Production Module:
//! - Deductively verified via Verus (`verus --edition=2024 --crate-type=lib .../desktop_polymorphic.rs`)
//! - Compiled directly into `mycelium-desktop` via Cargo with zero shadow-copy gap.
//!
//! Enforces three structural laws on private-field state machines:
//! - **Law I (`wf(&self)`)**: Bounded `<= MAX_DESKTOP_INTERFACES = 16` non-VPN VLAN interfaces,
//!   fail-closed OS security floors (`Win >= 18362`, `macOS >= 13`, `Linux >= 5.15`), Missing-Self
//!   trust clamping (`< TAU_TRUSTED_Q32`), and bounded `rebind_backoff_polls <= 4`.
//! - **Law II (Quiescent VLAN Fingerprint Absorption & 16 s Rebind Backoff)**: Identical VLAN
//!   fingerprints (`new_vlan_fingerprint == current_vlan_fingerprint`) emit `0`
//!   [`HandoverRebindPermit`]s; `PollingFallback` netlink rebinds strictly obey `4`-tick (`16 s`)
//!   backoff without busy-looping.
//! - **Law III (Linear Capability Permits)**: Move-only [`VerifiedDesktopCspPermit`],
//!   [`HandoverRebindPermit`], and [`ApexSeederPermit`] gate host admission, socket handover
//!   rebinds, and 5-Lock Socialized APK Apex Seeding respectively.

#[cfg(not(verus_keep_ghost))]
use serde::{Deserialize, Serialize};
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
use vstd::prelude::verus as verus_ghost_block;

#[cfg(not(verus_keep_ghost))]
#[allow(unused_macros)]
macro_rules! verus_ghost_block {
    ($($tt:tt)*) => {};
}

macro_rules! dual_consts {
    (
        $(
            $(#[$meta:meta])*
            $vis:vis const $name:ident : $ty:ty = $val:expr ;
        )*
    ) => {
        #[cfg(verus_keep_ghost)]
        verus_ghost_block! {
            $(
                $(#[$meta])*
                $vis const $name : $ty = $val ;
            )*
        }
        $(
            #[cfg(not(verus_keep_ghost))]
            $(#[$meta])*
            $vis const $name : $ty = $val ;
        )*
    };
}

/// Emit a type definition identically inside `verus! { ... }` under Verus
/// and as a standard top-level Rust item under Cargo.
macro_rules! dual_item {
    ($($tokens:tt)+) => {
        #[cfg(verus_keep_ghost)]
        verus_ghost_block! {
            $($tokens)+
        }

        #[cfg(not(verus_keep_ghost))]
        $($tokens)+
    };
}

/// Emit private-field move-only linear capability tokens and Mealy state machines
/// (`!Copy`, `!Clone`) from a single AST across Verus and Cargo.
macro_rules! dual_linear_structs {
    (
        $(
            $(#[$meta:meta])*
            $vis:vis struct $name:ident {
                $(
                    $(#[$fmeta:meta])*
                    $fvis:vis $fname:ident : $fty:ty
                ),* $(,)?
            }
        )*
    ) => {
        #[cfg(verus_keep_ghost)]
        verus_ghost_block! {
            $(
                $(#[$meta])*
                $vis struct $name {
                    $(
                        $(#[$fmeta])*
                        $fvis $fname : $fty,
                    )*
                }
            )*
        }
        $(
            #[cfg(not(verus_keep_ghost))]
            $(#[$meta])*
            $vis struct $name {
                $(
                    $(#[$fmeta])*
                    $fvis $fname : $fty,
                )*
            }
        )*
    };
}

/// Emit a pure `const fn` from a single shared `$body` AST across Verus and Cargo.
macro_rules! dual_verified {
    (
        $(#[$meta:meta])*
        [spec_fn = $spec_name:ident]
        $vis:vis const fn $name:ident (
            $($arg:ident : $arg_ty:ty),* $(,)?
        ) -> ( $ret:ident : $ret_ty:ty )
        ensures [ $($ens:tt)+ ]
        { $($body:tt)* }
    ) => {
        #[cfg(verus_keep_ghost)]
        verus_ghost_block! {
            $vis open spec fn $spec_name ( $($arg : $arg_ty),* ) -> $ret_ty {
                $($body)*
            }

            $(#[$meta])*
            #[verifier::when_used_as_spec($spec_name)]
            $vis const fn $name ( $($arg : $arg_ty),* ) -> ( $ret : $ret_ty )
                ensures
                    $ret == $spec_name ( $($arg),* ),
                    $($ens)+
            {
                $($body)*
            }
        }

        #[cfg(not(verus_keep_ghost))]
        $(#[$meta])*
        $vis const fn $name ( $($arg : $arg_ty),* ) -> $ret_ty {
            $($body)*
        }
    };
}

/// Emit `impl` methods on private-field linear capabilities and Mealy machines from a single AST.
macro_rules! dual_impl_verified {
    (
        impl $target:ident {
            $(
                $(#[$meta:meta])*
                $vis:vis fn $name:ident ( $($args:tt)* ) -> ( $ret_name:ident : $ret_ty:ty )
                    requires [ $($req:tt)* ]
                    ensures [ $($ens:tt)+ ]
                $body:block
            )*
        }
    ) => {
        #[cfg(verus_keep_ghost)]
        verus_ghost_block! {
            impl $target {
                $(
                    $(#[$meta])*
                    $vis fn $name ( $($args)* ) -> ( $ret_name : $ret_ty )
                        requires $($req)* true,
                        ensures $($ens)+
                    $body
                )*
            }
        }
        #[cfg(not(verus_keep_ghost))]
        impl $target {
            $(
                #[allow(
                    clippy::manual_clamp,
                    clippy::manual_range_contains,
                    clippy::match_like_matches_macro
                )]
                $(#[$meta])*
                $vis fn $name ( $($args)* ) -> $ret_ty
                $body
            )*
        }
    };
}

dual_consts! {
    /// Hard finite bound on discovered non-VPN LAN / Multi-VLAN bridge interfaces (`<= 16`).
    pub const MAX_DESKTOP_INTERFACES: u32 = 16u32;
    /// Periodic fallback poll interval in seconds (`4 s`) when event-driven netlink is unavailable.
    pub const HANDOVER_POLL_FALLBACK_SECS: u64 = 4u64;
    /// Fallback poll ticks between bounded netlink socket rebind attempts (`4 * 4 s = 16 s`).
    pub const NETLINK_REBIND_BACKOFF_POLLS: u32 = 4u32;
    /// Minimum supported Windows NT build (`18362` = Windows 10 version 1903: WebView2 + CNG TPM 2.0 PCP).
    pub const WINDOWS_MIN_BUILD_1903: u32 = 18_362u32;
    /// Windows 11 baseline build (`22000`: mandatory TPM 2.0 + VBS / HVCI capable).
    pub const WINDOWS_11_MIN_BUILD: u32 = 22_000u32;
    /// Minimum supported macOS major release (`13` = macOS Ventura).
    pub const MACOS_MIN_VENTURA_MAJOR: u32 = 13u32;
    /// Minimum supported Linux kernel encoded as `major * 100 + minor` (`515` = Linux 5.15 LTS: `/dev/tpmrm0`).
    pub const LINUX_MIN_KERNEL_5_15: u32 = 515u32;
    /// Desktop Argon2id memory cost in KiB (`262,144 KiB` = 256 MiB).
    pub const DESKTOP_ARGON2_MEMORY_KIB: u32 = 262_144u32;
    /// Desktop Argon2id time cost (iterations).
    pub const DESKTOP_ARGON2_TIME_COST: u32 = 3u32;
    /// Desktop Argon2id parallelism (lanes).
    pub const DESKTOP_ARGON2_LANES: u32 = 4u32;
    /// Minimum Mycelium Argon2id memory floor in KiB (`8,192 KiB` = 8 MiB).
    pub const ARGON2_MIN_MEMORY_FLOOR_KIB: u32 = 8_192u32;
    /// EigenTrust Missing-Self ceiling (`0.0800` in Q0.32) for unattested software/VM/container nodes.
    pub const MISSING_SELF_CEILING_Q32: u64 = 343_597_383u64;
    /// EigenTrust TrustGate threshold (`0.1500` in Q0.32).
    pub const TAU_TRUSTED_Q32: u64 = 0x2666_6666u64;
    /// 5-Lock Socialized APK Checksum Witness EigenTrust threshold (`0.1800` in Q0.32).
    pub const TAU_APK_WITNESS_Q32: u64 = 0x2E14_7AE1u64;
    /// 5-Lock Socialized APK Apex Seeder EigenTrust threshold (`0.2500` in Q0.32).
    pub const TAU_APEX_SEEDER_Q32: u64 = 0x4000_0000u64;
    /// Full Q0.32 probability mass (`2^32 = 1.0`).
    pub const Q32_ONE: u64 = 4_294_967_296u64;
    /// Reach Tier 0: Unrestricted standing.
    pub const DESKTOP_REACH_TIER_NONE: u8 = 0u8;
    /// Reach Tier 1: Commons Quarantine (public/nearby paused; private friends & LAN preserved).
    pub const DESKTOP_REACH_TIER_COMMONS_QUARANTINE: u8 = 1u8;
    /// Reach Tier 2: Social Freeze & Recruitment Lock (halts vouching & 5-Lock APK seeding).
    pub const DESKTOP_REACH_TIER_SOCIAL_FREEZE: u8 = 2u8;
    /// Reach Tier 3: Network Tombstone (revokes all relay, multi-VLAN bridge, and seeding roles).
    pub const DESKTOP_REACH_TIER_NETWORK_TOMBSTONE: u8 = 3u8;
}

dual_item! {
    /// Desktop host operating system family.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    #[cfg_attr(
        not(verus_keep_ghost),
        derive(PartialOrd, Ord, Hash, Serialize, Deserialize)
    )]
    pub enum DesktopOsFamily {
        /// Windows (`os_version_code` = NT build number, e.g. `19045` or `22631`).
        Windows,
        /// macOS (`os_version_code` = major version, e.g. `13`, `14`, `15`).
        MacOs,
        /// Linux (`os_version_code` = `major * 100 + minor`, e.g. `608` for Linux `6.8`).
        Linux,
    }
}

dual_item! {
    /// Polymorphic desktop hardware security tier across Windows, macOS, and Linux.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    #[cfg_attr(
        not(verus_keep_ghost),
        derive(PartialOrd, Ord, Hash, Serialize, Deserialize)
    )]
    pub enum DesktopSecurityTier {
        /// Below OS security floor (`< Win10 1903` / `< macOS 13` / `< Linux 5.15`) — fail-closed `0`.
        UnsupportedOs,
        /// Software keyring / DPAPI / container / VM without TPM 2.0 or Secure Enclave (`< TAU_TRUSTED_Q32`).
        SoftwareMissingSelf,
        /// Windows CNG `NCrypt` TPM 2.0 PCP or Linux `/dev/tpmrm0` hardware TPM 2.0 (`Q32_ONE`).
        HardwareTpm2Enclave,
        /// macOS 13+ Apple Silicon Secure Enclave / T2 hardware-bound key (`Q32_ONE`).
        HardwareSecureEnclave,
    }
}

dual_item! {
    /// Polymorphic desktop runtime security profile.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    #[cfg_attr(
        not(verus_keep_ghost),
        derive(Serialize, Deserialize),
        serde(rename_all = "camelCase")
    )]
    pub struct DesktopSecurityProfile {
        pub os_family: DesktopOsFamily,
        pub os_version_code: u32,
        pub tier: DesktopSecurityTier,
        pub hardware_attested: bool,
        pub vbs_or_biometric_bound: bool,
        pub eigentrust_ceiling_q32: u64,
        pub requires_zero_iframe_trusted_types_csp: bool,
        pub requires_single_capability_per_window: bool,
        pub skip_vpn_tunnel_interfaces: bool,
        pub argon2_memory_kib: u32,
        pub argon2_time_cost: u32,
        pub argon2_lanes: u32,
    }
}

dual_item! {
    /// Pure `Copy` structural flags extracted from `tauri.conf.json` and per-window
    /// capability manifests (`main-shell.json`, `vault-admin.json`).
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    #[cfg_attr(
        not(verus_keep_ghost),
        derive(Serialize, Deserialize),
        serde(rename_all = "camelCase")
    )]
    pub struct DesktopCspIsolationFlags {
        pub default_src_none: bool,
        pub frame_src_none: bool,
        pub child_src_none: bool,
        pub object_src_none: bool,
        pub require_trusted_types_for_script: bool,
        pub has_mycelium_trusted_types_policy: bool,
        pub global_tauri_disabled: bool,
        pub asset_protocol_disabled: bool,
        pub single_capability_per_window: bool,
    }
}

dual_item! {
    /// Evaluated capabilities of a desktop / mini-PC acting as an Always-On Home / Shelter
    /// Multi-VLAN Bridge & 5-Lock Socialized APK Seeder.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    #[cfg_attr(
        not(verus_keep_ghost),
        derive(Serialize, Deserialize),
        serde(rename_all = "camelCase")
    )]
    pub struct HomeBridgeApplianceRole {
        pub can_lan_relay: bool,
        pub can_multi_vlan_bridge: bool,
        pub can_seed_5lock_apk_witness: bool,
        pub can_seed_5lock_apk_apex: bool,
    }
}

dual_item! {
    /// Finite-state monitor mode inside [`VerifiedDesktopHandoverMealy`].
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    #[cfg_attr(not(verus_keep_ghost), derive(Serialize, Deserialize))]
    pub enum DesktopHandoverMode {
        /// Event-driven Linux `NETLINK_ROUTE` socket active (`0` periodic polling wakeups).
        NetlinkActive,
        /// Periodic `4 s` fallback polling when netlink is unavailable or errored (`16 s` rebind backoff).
        PollingFallback,
    }
}

dual_item! {
    /// Bounded netlink rebind backoff decision returned by [`VerifiedDesktopHandoverMealy::step_fallback_poll_tick`].
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum HandoverPollTickOutcome {
        /// Either `NetlinkActive` or `< 4` fallback ticks elapsed: do not attempt a netlink rebind.
        BackoffCoolingDown,
        /// Exact `4`-tick (`16 s`) backoff window elapsed: attempt one bounded netlink socket rebind.
        AttemptNetlinkRebind,
    }
}

dual_linear_structs! {
    /// Law III move-only linear capability proving zero-iframe Trusted Types CSP and
    /// Tauri v2 single-capability-per-window isolation succeeded before host admission.
    #[derive(Debug, PartialEq, Eq)]
    pub struct VerifiedDesktopCspPermit {
        _seal: u8,
    }

    /// Law III move-only linear capability proving the discovered non-VPN VLAN endpoint
    /// fingerprint changed (`new_vlan_fingerprint != current_vlan_fingerprint`), required
    /// before triggering `mesh_update_endpoints` (`forceHandover: true`).
    #[derive(Debug, PartialEq, Eq)]
    pub struct HandoverRebindPermit {
        _seal: u8,
        authorized_vlan_fingerprint: u64,
    }

    /// Law III move-only linear capability proving all 5-Lock Socialized APK Apex Seeder
    /// appliance gates hold (`hardware_attested`, `home_bridge_mode`, `!damp_slashed`,
    /// `reach_tier < DESKTOP_REACH_TIER_SOCIAL_FREEZE`, `1 <= non_vpn_interface_count <= 16`,
    /// and `effective_eigentrust_q32 >= TAU_APEX_SEEDER_Q32`).
    #[derive(Debug, PartialEq, Eq)]
    pub struct ApexSeederPermit {
        _seal: u8,
        effective_eigentrust_q32: u64,
        non_vpn_interface_count: u32,
    }

    /// Single-AST private-field host security & Home Bridge appliance state machine.
    #[derive(Debug, PartialEq, Eq)]
    pub struct VerifiedDesktopHostMachine {
        security_profile: DesktopSecurityProfile,
        csp_verified: bool,
        home_bridge_mode: bool,
        non_vpn_interface_count: u32,
        observed_eigentrust_q32: u64,
        damp_slashed: bool,
        reach_tier: u8,
    }

    /// Single-AST private-field network handover & `NetlinkActive <-> PollingFallback` Mealy machine.
    #[derive(Debug, PartialEq, Eq)]
    pub struct VerifiedDesktopHandoverMealy {
        mode: DesktopHandoverMode,
        rebind_backoff_polls: u32,
        current_vlan_fingerprint: u64,
        non_vpn_interface_count: u32,
        home_bridge_mode: bool,
        initial_endpoints_pushed: bool,
    }
}

dual_verified! {
    /// Return the minimum supported `os_version_code` for each [`DesktopOsFamily`].
    #[must_use]
    [spec_fn = min_supported_desktop_os_code_spec]
    pub const fn min_supported_desktop_os_code(
        os_family: DesktopOsFamily,
    ) -> (min_code: u32)
    ensures [
        match os_family {
            DesktopOsFamily::Windows => min_code == WINDOWS_MIN_BUILD_1903,
            DesktopOsFamily::MacOs => min_code == MACOS_MIN_VENTURA_MAJOR,
            DesktopOsFamily::Linux => min_code == LINUX_MIN_KERNEL_5_15,
        },
        min_code >= MACOS_MIN_VENTURA_MAJOR,
    ]
    {
        match os_family {
            DesktopOsFamily::Windows => WINDOWS_MIN_BUILD_1903,
            DesktopOsFamily::MacOs => MACOS_MIN_VENTURA_MAJOR,
            DesktopOsFamily::Linux => LINUX_MIN_KERNEL_5_15,
        }
    }
}

dual_verified! {
    /// Classify a Windows, macOS, or Linux host into its polymorphic Mycelium security profile.
    #[must_use]
    [spec_fn = classify_desktop_security_spec]
    pub const fn classify_desktop_security(
        os_family: DesktopOsFamily,
        os_version_code: u32,
        has_hardware_enclave_or_tpm2: bool,
        has_vbs_or_biometric: bool,
        is_unprivileged_container: bool,
    ) -> (profile: DesktopSecurityProfile)
    ensures [
        profile.os_family == os_family,
        profile.os_version_code == os_version_code,
        os_version_code < min_supported_desktop_os_code(os_family) ==> (
            profile.tier == DesktopSecurityTier::UnsupportedOs
            && !profile.hardware_attested
            && !profile.vbs_or_biometric_bound
            && profile.eigentrust_ceiling_q32 == 0u64
        ),
        (os_version_code >= min_supported_desktop_os_code(os_family)
            && (!has_hardware_enclave_or_tpm2 || is_unprivileged_container)) ==> (
            profile.tier == DesktopSecurityTier::SoftwareMissingSelf
            && !profile.hardware_attested
            && profile.eigentrust_ceiling_q32 == MISSING_SELF_CEILING_Q32
        ),
        (os_version_code >= min_supported_desktop_os_code(os_family)
            && has_hardware_enclave_or_tpm2
            && !is_unprivileged_container
            && os_family == DesktopOsFamily::MacOs) ==> (
            profile.tier == DesktopSecurityTier::HardwareSecureEnclave
            && profile.hardware_attested
            && profile.eigentrust_ceiling_q32 == Q32_ONE
        ),
        (os_version_code >= min_supported_desktop_os_code(os_family)
            && has_hardware_enclave_or_tpm2
            && !is_unprivileged_container
            && (os_family == DesktopOsFamily::Windows || os_family == DesktopOsFamily::Linux)) ==> (
            profile.tier == DesktopSecurityTier::HardwareTpm2Enclave
            && profile.hardware_attested
            && profile.eigentrust_ceiling_q32 == Q32_ONE
        ),
        profile.requires_zero_iframe_trusted_types_csp,
        profile.requires_single_capability_per_window,
        profile.skip_vpn_tunnel_interfaces,
        profile.argon2_memory_kib == DESKTOP_ARGON2_MEMORY_KIB,
        profile.argon2_time_cost == DESKTOP_ARGON2_TIME_COST,
        profile.argon2_lanes == DESKTOP_ARGON2_LANES,
    ]
    {
        let min_code = min_supported_desktop_os_code(os_family);
        let (tier, hardware_attested, vbs_or_biometric_bound, eigentrust_ceiling_q32) =
            if os_version_code < min_code {
                (DesktopSecurityTier::UnsupportedOs, false, false, 0u64)
            } else if !has_hardware_enclave_or_tpm2 || is_unprivileged_container {
                (
                    DesktopSecurityTier::SoftwareMissingSelf,
                    false,
                    false,
                    MISSING_SELF_CEILING_Q32,
                )
            } else {
                let hw_tier = match os_family {
                    DesktopOsFamily::MacOs => DesktopSecurityTier::HardwareSecureEnclave,
                    DesktopOsFamily::Windows => DesktopSecurityTier::HardwareTpm2Enclave,
                    DesktopOsFamily::Linux => DesktopSecurityTier::HardwareTpm2Enclave,
                };
                (hw_tier, true, has_vbs_or_biometric, Q32_ONE)
            };

        DesktopSecurityProfile {
            os_family,
            os_version_code,
            tier,
            hardware_attested,
            vbs_or_biometric_bound,
            eigentrust_ceiling_q32,
            requires_zero_iframe_trusted_types_csp: true,
            requires_single_capability_per_window: true,
            skip_vpn_tunnel_interfaces: true,
            argon2_memory_kib: DESKTOP_ARGON2_MEMORY_KIB,
            argon2_time_cost: DESKTOP_ARGON2_TIME_COST,
            argon2_lanes: DESKTOP_ARGON2_LANES,
        }
    }
}

dual_verified! {
    /// Pure `Copy` cross-platform interface name prefix filter skipping VPN tunnels
    /// (`tun*`, `tap*`, `utun*`, `wg*`, `tailscale*`, `ipsec*`, `ppp*`), loopback (`lo*`),
    /// and ephemeral container virtual bridges (`docker*`, `veth*`, `virbr*`) when discovering
    /// multi-VLAN LAN / Shelter interfaces on Windows, macOS, and Linux.
    #[must_use]
    [spec_fn = is_desktop_vpn_or_virtual_prefix_spec]
    pub const fn is_desktop_vpn_or_virtual_prefix(
        b0: u8,
        b1: u8,
        b2: u8,
        b3: u8,
        name_len: usize,
    ) -> (skip: bool)
    ensures [
        name_len == 0usize ==> skip,
        (name_len >= 2usize && b0 == 108u8 && b1 == 111u8) ==> skip,
        (name_len >= 3usize && b0 == 116u8 && b1 == 117u8 && b2 == 110u8) ==> skip,
        (name_len >= 3usize && b0 == 116u8 && b1 == 97u8 && b2 == 112u8) ==> skip,
        (name_len >= 4usize && b0 == 117u8 && b1 == 116u8 && b2 == 117u8 && b3 == 110u8) ==> skip,
        (name_len >= 2usize && b0 == 119u8 && b1 == 103u8) ==> skip,
        (name_len >= 4usize && b0 == 116u8 && b1 == 97u8 && b2 == 105u8 && b3 == 108u8) ==> skip,
        (name_len >= 4usize && b0 == 105u8 && b1 == 112u8 && b2 == 115u8 && b3 == 101u8) ==> skip,
        (name_len >= 3usize && b0 == 112u8 && b1 == 112u8 && b2 == 112u8) ==> skip,
        (name_len >= 4usize && b0 == 100u8 && b1 == 111u8 && b2 == 99u8 && b3 == 107u8) ==> skip,
        (name_len >= 4usize && b0 == 118u8 && b1 == 101u8 && b2 == 116u8 && b3 == 104u8) ==> skip,
        (name_len >= 4usize && b0 == 118u8 && b1 == 105u8 && b2 == 114u8 && b3 == 98u8) ==> skip,
    ]
    {
        name_len == 0usize
            || (name_len >= 2usize && b0 == 108u8 && b1 == 111u8)
            || (name_len >= 3usize && b0 == 116u8 && b1 == 117u8 && b2 == 110u8)
            || (name_len >= 3usize && b0 == 116u8 && b1 == 97u8 && b2 == 112u8)
            || (name_len >= 4usize && b0 == 117u8 && b1 == 116u8 && b2 == 117u8 && b3 == 110u8)
            || (name_len >= 2usize && b0 == 119u8 && b1 == 103u8)
            || (name_len >= 4usize && b0 == 116u8 && b1 == 97u8 && b2 == 105u8 && b3 == 108u8)
            || (name_len >= 4usize && b0 == 105u8 && b1 == 112u8 && b2 == 115u8 && b3 == 101u8)
            || (name_len >= 3usize && b0 == 112u8 && b1 == 112u8 && b2 == 112u8)
            || (name_len >= 4usize && b0 == 100u8 && b1 == 111u8 && b2 == 99u8 && b3 == 107u8)
            || (name_len >= 4usize && b0 == 118u8 && b1 == 101u8 && b2 == 116u8 && b3 == 104u8)
            || (name_len >= 4usize && b0 == 118u8 && b1 == 105u8 && b2 == 114u8 && b3 == 98u8)
    }
}

dual_verified! {
    /// Pure `Copy` Verus-verified `Mycelium Clear` token guard rejecting protocol,
    /// cryptographic, and statutory jargon tokens (`"sprt"`, `"ecvrf"`, `"damp"`, `"baoroot"`,
    /// `"2252a"`, `"2258a"`, `"treekem"`, `"6nf"`, `"eigentrust"`, `"csae"`, `"ncii"`, `"blsag"`, `"rln"`)
    /// from user-visible UI strings while never false-positiving on ordinary English words (e.g. `"tree"`).
    #[must_use]
    [spec_fn = is_forbidden_ui_jargon_token_spec]
    pub const fn is_forbidden_ui_jargon_token(
        b0: u8,
        b1: u8,
        b2: u8,
        b3: u8,
        token_len: usize,
    ) -> (forbidden: bool)
    ensures [
        (token_len == 3usize && b0 == 54u8 && b1 == 110u8 && b2 == 102u8) ==> forbidden,
        (token_len == 3usize && b0 == 114u8 && b1 == 108u8 && b2 == 110u8) ==> forbidden,
        (token_len == 4usize && b0 == 115u8 && b1 == 112u8 && b2 == 114u8 && b3 == 116u8) ==> forbidden,
        (token_len == 4usize && b0 == 100u8 && b1 == 97u8 && b2 == 109u8 && b3 == 112u8) ==> forbidden,
        (token_len == 4usize && b0 == 99u8 && b1 == 115u8 && b2 == 97u8 && b3 == 101u8) ==> forbidden,
        (token_len == 4usize && b0 == 110u8 && b1 == 99u8 && b2 == 105u8 && b3 == 105u8) ==> forbidden,
        (token_len == 5usize && b0 == 101u8 && b1 == 99u8 && b2 == 118u8 && b3 == 114u8) ==> forbidden,
        (token_len == 5usize && b0 == 98u8 && b1 == 108u8 && b2 == 115u8 && b3 == 97u8) ==> forbidden,
        (token_len == 5usize && b0 == 50u8 && b1 == 50u8 && b2 == 53u8 && b3 == 50u8) ==> forbidden,
        (token_len == 5usize && b0 == 50u8 && b1 == 50u8 && b2 == 53u8 && b3 == 56u8) ==> forbidden,
        (token_len == 7usize && b0 == 98u8 && b1 == 97u8 && b2 == 111u8 && b3 == 114u8) ==> forbidden,
        (token_len == 7usize && b0 == 116u8 && b1 == 114u8 && b2 == 101u8 && b3 == 101u8) ==> forbidden,
        (token_len == 10usize && b0 == 101u8 && b1 == 105u8 && b2 == 103u8 && b3 == 101u8) ==> forbidden,
        (token_len == 4usize && b0 == 116u8 && b1 == 114u8 && b2 == 101u8 && b3 == 101u8) ==> !forbidden,
    ]
    {
        (token_len == 3usize && b0 == 54u8 && b1 == 110u8 && b2 == 102u8)
            || (token_len == 3usize && b0 == 114u8 && b1 == 108u8 && b2 == 110u8)
            || (token_len == 4usize && b0 == 115u8 && b1 == 112u8 && b2 == 114u8 && b3 == 116u8)
            || (token_len == 4usize && b0 == 100u8 && b1 == 97u8 && b2 == 109u8 && b3 == 112u8)
            || (token_len == 4usize && b0 == 99u8 && b1 == 115u8 && b2 == 97u8 && b3 == 101u8)
            || (token_len == 4usize && b0 == 110u8 && b1 == 99u8 && b2 == 105u8 && b3 == 105u8)
            || (token_len == 5usize && b0 == 101u8 && b1 == 99u8 && b2 == 118u8 && b3 == 114u8)
            || (token_len == 5usize && b0 == 98u8 && b1 == 108u8 && b2 == 115u8 && b3 == 97u8)
            || (token_len == 5usize && b0 == 50u8 && b1 == 50u8 && b2 == 53u8 && b3 == 50u8)
            || (token_len == 5usize && b0 == 50u8 && b1 == 50u8 && b2 == 53u8 && b3 == 56u8)
            || (token_len == 7usize && b0 == 98u8 && b1 == 97u8 && b2 == 111u8 && b3 == 114u8)
            || (token_len == 7usize && b0 == 116u8 && b1 == 114u8 && b2 == 101u8 && b3 == 101u8)
            || (token_len == 10usize && b0 == 101u8 && b1 == 105u8 && b2 == 103u8 && b3 == 101u8)
    }
}

#[cfg(verus_keep_ghost)]
verus! {
    pub open spec fn csp_flags_all_isolated_spec(flags: DesktopCspIsolationFlags) -> bool {
        &&& flags.default_src_none
        &&& flags.frame_src_none
        &&& flags.child_src_none
        &&& flags.object_src_none
        &&& flags.require_trusted_types_for_script
        &&& flags.has_mycelium_trusted_types_policy
        &&& flags.global_tauri_disabled
        &&& flags.asset_protocol_disabled
        &&& flags.single_capability_per_window
    }

    pub open spec fn desktop_profile_structurally_valid_spec(p: DesktopSecurityProfile) -> bool {
        &&& p.tier != DesktopSecurityTier::UnsupportedOs
        &&& p.os_version_code >= min_supported_desktop_os_code_spec(p.os_family)
        &&& (p.os_family == DesktopOsFamily::Windows ==> p.os_version_code >= WINDOWS_MIN_BUILD_1903)
        &&& (p.os_family == DesktopOsFamily::MacOs ==> p.os_version_code >= MACOS_MIN_VENTURA_MAJOR)
        &&& (p.os_family == DesktopOsFamily::Linux ==> p.os_version_code >= LINUX_MIN_KERNEL_5_15)
        &&& p.argon2_memory_kib == DESKTOP_ARGON2_MEMORY_KIB
        &&& p.argon2_memory_kib >= ARGON2_MIN_MEMORY_FLOOR_KIB
        &&& p.argon2_time_cost == DESKTOP_ARGON2_TIME_COST
        &&& p.argon2_lanes == DESKTOP_ARGON2_LANES
        &&& p.requires_zero_iframe_trusted_types_csp
        &&& p.requires_single_capability_per_window
        &&& p.skip_vpn_tunnel_interfaces
        &&& (p.hardware_attested <==> (
            p.tier == DesktopSecurityTier::HardwareTpm2Enclave
            || p.tier == DesktopSecurityTier::HardwareSecureEnclave
        ))
        &&& (p.hardware_attested ==> p.eigentrust_ceiling_q32 == Q32_ONE)
        &&& (!p.hardware_attested ==> (
            p.tier == DesktopSecurityTier::SoftwareMissingSelf
            && p.eigentrust_ceiling_q32 == MISSING_SELF_CEILING_Q32
        ))
        &&& p.eigentrust_ceiling_q32 <= Q32_ONE
    }

    impl VerifiedDesktopCspPermit {
        /// Law III unforgeable capability seal invariant (`_seal == 1`).
        pub closed spec fn wf(&self) -> bool {
            self._seal == 1u8
        }
    }

    impl HandoverRebindPermit {
        /// Law III unforgeable handover rebind seal invariant (`_seal == 1`).
        pub closed spec fn wf(&self) -> bool {
            self._seal == 1u8
        }

        /// Ghost observer for the VLAN endpoint fingerprint authorized by this rebind permit.
        pub closed spec fn spec_authorized_vlan_fingerprint(&self) -> u64 {
            self.authorized_vlan_fingerprint
        }
    }

    impl ApexSeederPermit {
        /// Law III unforgeable 5-Lock Socialized APK Apex Seeder seal & standing invariant.
        pub closed spec fn wf(&self) -> bool {
            &&& self._seal == 1u8
            &&& self.effective_eigentrust_q32 >= TAU_APEX_SEEDER_Q32
            &&& self.effective_eigentrust_q32 <= Q32_ONE
            &&& 1u32 <= self.non_vpn_interface_count
            &&& self.non_vpn_interface_count <= MAX_DESKTOP_INTERFACES
        }

        /// Ghost observer for the clamped EigenTrust authorized by this permit.
        pub closed spec fn spec_effective_eigentrust_q32(&self) -> u64 {
            self.effective_eigentrust_q32
        }

        /// Ghost observer for the bounded non-VPN VLAN interface count (`1..=16`).
        pub closed spec fn spec_non_vpn_interface_count(&self) -> u32 {
            self.non_vpn_interface_count
        }
    }

    impl VerifiedDesktopHostMachine {
        /// Law II quiescent zero-autonomous-work potential (`0`).
        pub closed spec fn spec_potential(&self) -> nat {
            0
        }

        /// Law I structural well-formedness invariant on private desktop host state.
        pub closed spec fn wf(&self) -> bool {
            &&& desktop_profile_structurally_valid_spec(self.security_profile)
            &&& self.csp_verified
            &&& self.non_vpn_interface_count <= MAX_DESKTOP_INTERFACES
            &&& (!self.home_bridge_mode ==> self.non_vpn_interface_count == 0u32)
            &&& self.reach_tier <= DESKTOP_REACH_TIER_NETWORK_TOMBSTONE
            &&& self.spec_potential() == 0
        }

        pub closed spec fn spec_security_profile(&self) -> DesktopSecurityProfile {
            self.security_profile
        }

        pub closed spec fn spec_csp_verified(&self) -> bool {
            self.csp_verified
        }

        pub closed spec fn spec_home_bridge_mode(&self) -> bool {
            self.home_bridge_mode
        }

        pub closed spec fn spec_non_vpn_interface_count(&self) -> u32 {
            self.non_vpn_interface_count
        }

        pub closed spec fn spec_observed_eigentrust_q32(&self) -> u64 {
            self.observed_eigentrust_q32
        }

        pub closed spec fn spec_effective_eigentrust_q32(&self) -> u64 {
            if self.observed_eigentrust_q32 <= self.security_profile.eigentrust_ceiling_q32 {
                self.observed_eigentrust_q32
            } else {
                self.security_profile.eigentrust_ceiling_q32
            }
        }

        pub closed spec fn spec_damp_slashed(&self) -> bool {
            self.damp_slashed
        }

        pub closed spec fn spec_reach_tier(&self) -> u8 {
            self.reach_tier
        }
    }

    impl VerifiedDesktopHandoverMealy {
        /// Law II quiescent zero-autonomous-work potential (`0`).
        pub closed spec fn spec_potential(&self) -> nat {
            0
        }

        /// Law I structural well-formedness invariant on private handover Mealy state.
        pub closed spec fn wf(&self) -> bool {
            &&& self.non_vpn_interface_count <= MAX_DESKTOP_INTERFACES
            &&& (!self.home_bridge_mode ==> self.non_vpn_interface_count == 0u32)
            &&& self.rebind_backoff_polls <= NETLINK_REBIND_BACKOFF_POLLS
            &&& (self.mode == DesktopHandoverMode::NetlinkActive ==> self.rebind_backoff_polls == 0u32)
            &&& self.spec_potential() == 0
        }

        pub closed spec fn spec_mode(&self) -> DesktopHandoverMode {
            self.mode
        }

        pub closed spec fn spec_rebind_backoff_polls(&self) -> u32 {
            self.rebind_backoff_polls
        }

        pub closed spec fn spec_current_vlan_fingerprint(&self) -> u64 {
            self.current_vlan_fingerprint
        }

        pub closed spec fn spec_non_vpn_interface_count(&self) -> u32 {
            self.non_vpn_interface_count
        }

        pub closed spec fn spec_home_bridge_mode(&self) -> bool {
            self.home_bridge_mode
        }

        pub closed spec fn spec_initial_endpoints_pushed(&self) -> bool {
            self.initial_endpoints_pushed
        }
    }
}

dual_impl_verified! {
    impl VerifiedDesktopCspPermit {
        /// Enforce zero-iframe Trusted Types CSP and Tauri v2 single-capability-per-window
        /// isolation before minting a linear [`VerifiedDesktopCspPermit`].
        #[inline]
        #[must_use]
        pub fn try_issue(flags: DesktopCspIsolationFlags) -> (permit: Option<VerifiedDesktopCspPermit>)
            requires []
            ensures [
                permit.is_some() <==> csp_flags_all_isolated_spec(flags),
                match permit {
                    Some(p) => p.wf(),
                    None => true,
                },
            ]
        {
            if flags.default_src_none
                && flags.frame_src_none
                && flags.child_src_none
                && flags.object_src_none
                && flags.require_trusted_types_for_script
                && flags.has_mycelium_trusted_types_policy
                && flags.global_tauri_disabled
                && flags.asset_protocol_disabled
                && flags.single_capability_per_window
            {
                Some(VerifiedDesktopCspPermit { _seal: 1u8 })
            } else {
                None
            }
        }

        /// Consume the move-only [`VerifiedDesktopCspPermit`] by value.
        #[inline]
        #[must_use]
        pub fn consume_verified(self) -> (ok: bool)
            requires [ self.wf(), ]
            ensures [ ok, ]
        {
            self._seal == 1u8
        }
    }
}

dual_impl_verified! {
    impl HandoverRebindPermit {
        /// Read the VLAN endpoint fingerprint authorized by this permit.
        #[inline]
        #[must_use]
        pub fn authorized_vlan_fingerprint(&self) -> (fp: u64)
            requires [ self.wf(), ]
            ensures [ fp == self.spec_authorized_vlan_fingerprint(), ]
        {
            self.authorized_vlan_fingerprint
        }

        /// Consume the move-only [`HandoverRebindPermit`] by value immediately before
        /// dispatching `mesh_update_endpoints` (`forceHandover: true`).
        #[inline]
        #[must_use]
        pub fn consume_for_endpoint_rebind(self) -> (fp: u64)
            requires [ self.wf(), ]
            ensures [ fp == self.spec_authorized_vlan_fingerprint(), ]
        {
            let _ = self._seal;
            self.authorized_vlan_fingerprint
        }
    }
}

dual_impl_verified! {
    impl ApexSeederPermit {
        /// Read the clamped EigenTrust score (`>= TAU_APEX_SEEDER_Q32`) authorized by this permit.
        #[inline]
        #[must_use]
        pub fn effective_eigentrust_q32(&self) -> (trust_q32: u64)
            requires [ self.wf(), ]
            ensures [
                trust_q32 == self.spec_effective_eigentrust_q32(),
                trust_q32 >= TAU_APEX_SEEDER_Q32,
                trust_q32 <= Q32_ONE,
            ]
        {
            self.effective_eigentrust_q32
        }

        /// Read the bounded non-VPN VLAN interface count (`1..=MAX_DESKTOP_INTERFACES`) on this permit.
        #[inline]
        #[must_use]
        pub fn non_vpn_interface_count(&self) -> (count: u32)
            requires [ self.wf(), ]
            ensures [
                count == self.spec_non_vpn_interface_count(),
                1u32 <= count && count <= MAX_DESKTOP_INTERFACES,
            ]
        {
            self.non_vpn_interface_count
        }

        /// Consume the move-only [`ApexSeederPermit`] by value to authorize 5-Lock APK Apex Seeding.
        #[inline]
        #[must_use]
        pub fn consume_for_apex_seeding(self) -> (authorized_trust_q32: u64)
            requires [ self.wf(), ]
            ensures [
                authorized_trust_q32 == self.spec_effective_eigentrust_q32(),
                authorized_trust_q32 >= TAU_APEX_SEEDER_Q32,
                authorized_trust_q32 <= Q32_ONE,
            ]
        {
            let _ = self._seal;
            let _ = self.non_vpn_interface_count;
            self.effective_eigentrust_q32
        }
    }
}

dual_impl_verified! {
    impl VerifiedDesktopHostMachine {
        /// Fail-closed desktop host admission consuming [`VerifiedDesktopCspPermit`], enforcing
        /// OS floors (`Win >= 18362`, `macOS >= 13`, `Linux >= 5.15`), Argon2id `256 MiB` floor,
        /// Missing-Self clamping, and clamping discovered non-VPN VLAN interfaces to `<= 16`.
        #[must_use]
        pub fn try_admit(
            profile: DesktopSecurityProfile,
            csp_permit: VerifiedDesktopCspPermit,
            home_bridge_mode: bool,
            raw_non_vpn_interfaces: u32,
        ) -> (res: Option<VerifiedDesktopHostMachine>)
            requires [ csp_permit.wf(), ]
            ensures [
                !desktop_profile_structurally_valid_spec(profile) ==> res.is_none(),
                desktop_profile_structurally_valid_spec(profile) ==> match res {
                    Some(m) => {
                        &&& m.wf()
                        &&& m.spec_security_profile() == profile
                        &&& m.spec_csp_verified()
                        &&& m.spec_home_bridge_mode() == home_bridge_mode
                        &&& m.spec_non_vpn_interface_count() == (
                            if !home_bridge_mode {
                                0u32
                            } else if raw_non_vpn_interfaces > MAX_DESKTOP_INTERFACES {
                                MAX_DESKTOP_INTERFACES
                            } else {
                                raw_non_vpn_interfaces
                            }
                        )
                        &&& m.spec_non_vpn_interface_count() <= MAX_DESKTOP_INTERFACES
                        &&& (!home_bridge_mode ==> m.spec_non_vpn_interface_count() == 0u32)
                        &&& m.spec_observed_eigentrust_q32() == 0u64
                        &&& m.spec_effective_eigentrust_q32() == 0u64
                        &&& !m.spec_damp_slashed()
                        &&& m.spec_reach_tier() == DESKTOP_REACH_TIER_NONE
                    },
                    None => false,
                },
            ]
        {
            let csp_ok = csp_permit.consume_verified();
            let min_code = min_supported_desktop_os_code(profile.os_family);
            let tier_ceiling_ok = match profile.tier {
                DesktopSecurityTier::UnsupportedOs => false,
                DesktopSecurityTier::SoftwareMissingSelf => {
                    !profile.hardware_attested
                        && profile.eigentrust_ceiling_q32 == MISSING_SELF_CEILING_Q32
                }
                DesktopSecurityTier::HardwareTpm2Enclave => {
                    profile.hardware_attested && profile.eigentrust_ceiling_q32 == Q32_ONE
                }
                DesktopSecurityTier::HardwareSecureEnclave => {
                    profile.hardware_attested && profile.eigentrust_ceiling_q32 == Q32_ONE
                }
            };

            if !csp_ok
                || !tier_ceiling_ok
                || profile.os_version_code < min_code
                || profile.eigentrust_ceiling_q32 > Q32_ONE
                || profile.argon2_memory_kib < ARGON2_MIN_MEMORY_FLOOR_KIB
                || profile.argon2_memory_kib != DESKTOP_ARGON2_MEMORY_KIB
                || profile.argon2_time_cost != DESKTOP_ARGON2_TIME_COST
                || profile.argon2_lanes != DESKTOP_ARGON2_LANES
                || !profile.requires_zero_iframe_trusted_types_csp
                || !profile.requires_single_capability_per_window
                || !profile.skip_vpn_tunnel_interfaces
            {
                None
            } else {
                let clamped_ifaces = if !home_bridge_mode {
                    0u32
                } else if raw_non_vpn_interfaces > MAX_DESKTOP_INTERFACES {
                    MAX_DESKTOP_INTERFACES
                } else {
                    raw_non_vpn_interfaces
                };
                Some(VerifiedDesktopHostMachine {
                    security_profile: profile,
                    csp_verified: true,
                    home_bridge_mode,
                    non_vpn_interface_count: clamped_ifaces,
                    observed_eigentrust_q32: 0u64,
                    damp_slashed: false,
                    reach_tier: DESKTOP_REACH_TIER_NONE,
                })
            }
        }

        /// Read the immutable verified [`DesktopSecurityProfile`].
        #[inline]
        #[must_use]
        pub fn security_profile(&self) -> (p: DesktopSecurityProfile)
            requires [ self.wf(), ]
            ensures [
                p == self.spec_security_profile(),
                desktop_profile_structurally_valid_spec(p),
            ]
        {
            self.security_profile
        }

        /// Confirm zero-iframe Trusted Types CSP was verified via [`VerifiedDesktopCspPermit`].
        #[inline]
        #[must_use]
        pub fn csp_verified(&self) -> (ok: bool)
            requires [ self.wf(), ]
            ensures [ ok && ok == self.spec_csp_verified(), ]
        {
            self.csp_verified
        }

        /// Return whether Always-On Home Bridge LAN/Multi-VLAN advertisement is enabled.
        #[inline]
        #[must_use]
        pub fn home_bridge_mode(&self) -> (enabled: bool)
            requires [ self.wf(), ]
            ensures [ enabled == self.spec_home_bridge_mode(), ]
        {
            self.home_bridge_mode
        }

        /// Return the bounded non-VPN LAN/Multi-VLAN interface count (`0..=MAX_DESKTOP_INTERFACES`).
        #[inline]
        #[must_use]
        pub fn non_vpn_interface_count(&self) -> (count: u32)
            requires [ self.wf(), ]
            ensures [
                count == self.spec_non_vpn_interface_count(),
                count <= MAX_DESKTOP_INTERFACES,
                !self.spec_home_bridge_mode() ==> count == 0u32,
            ]
        {
            self.non_vpn_interface_count
        }

        /// Return the active Reach Restriction Tier (`0..=DESKTOP_REACH_TIER_NETWORK_TOMBSTONE`).
        #[inline]
        #[must_use]
        pub fn reach_tier(&self) -> (tier: u8)
            requires [ self.wf(), ]
            ensures [
                tier == self.spec_reach_tier(),
                tier <= DESKTOP_REACH_TIER_NETWORK_TOMBSTONE,
            ]
        {
            self.reach_tier
        }

        /// Return whether local DAMP equivocation slashing is active.
        #[inline]
        #[must_use]
        pub fn damp_slashed(&self) -> (slashed: bool)
            requires [ self.wf(), ]
            ensures [ slashed == self.spec_damp_slashed(), ]
        {
            self.damp_slashed
        }

        /// Return effective EigenTrust clamped strictly to `security_profile.eigentrust_ceiling_q32`.
        #[inline]
        #[must_use]
        pub fn effective_eigentrust_q32(&self) -> (trust_q32: u64)
            requires [ self.wf(), ]
            ensures [
                trust_q32 == self.spec_effective_eigentrust_q32(),
                trust_q32 <= self.spec_security_profile().eigentrust_ceiling_q32,
                !self.spec_security_profile().hardware_attested ==> trust_q32 <= MISSING_SELF_CEILING_Q32,
            ]
        {
            if self.observed_eigentrust_q32 <= self.security_profile.eigentrust_ceiling_q32 {
                self.observed_eigentrust_q32
            } else {
                self.security_profile.eigentrust_ceiling_q32
            }
        }

        /// Update the bounded non-VPN Multi-VLAN interface count (`<= MAX_DESKTOP_INTERFACES`).
        #[inline]
        pub fn sync_vlan_interface_count(&mut self, raw_non_vpn_interfaces: u32) -> (clamped: u32)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                final(self).spec_security_profile() == old(self).spec_security_profile(),
                final(self).spec_home_bridge_mode() == old(self).spec_home_bridge_mode(),
                final(self).spec_observed_eigentrust_q32() == old(self).spec_observed_eigentrust_q32(),
                final(self).spec_damp_slashed() == old(self).spec_damp_slashed(),
                final(self).spec_reach_tier() == old(self).spec_reach_tier(),
                clamped == final(self).spec_non_vpn_interface_count(),
                clamped <= MAX_DESKTOP_INTERFACES,
                !final(self).spec_home_bridge_mode() ==> clamped == 0u32,
            ]
        {
            let next_count = if !self.home_bridge_mode {
                0u32
            } else if raw_non_vpn_interfaces > MAX_DESKTOP_INTERFACES {
                MAX_DESKTOP_INTERFACES
            } else {
                raw_non_vpn_interfaces
            };
            self.non_vpn_interface_count = next_count;
            next_count
        }

        /// Synchronize observed EigenTrust, DAMP slashing posture, and Reach Restriction Tier,
        /// clamping effective EigenTrust to `eigentrust_ceiling_q32` and `reach_tier <= 3`.
        #[inline]
        pub fn sync_trust_and_reach(
            &mut self,
            observed_eigentrust_q32: u64,
            damp_slashed: bool,
            raw_reach_tier: u8,
        ) -> (effective_trust_q32: u64)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                final(self).spec_security_profile() == old(self).spec_security_profile(),
                final(self).spec_home_bridge_mode() == old(self).spec_home_bridge_mode(),
                final(self).spec_non_vpn_interface_count() == old(self).spec_non_vpn_interface_count(),
                final(self).spec_observed_eigentrust_q32() == observed_eigentrust_q32,
                final(self).spec_damp_slashed() == damp_slashed,
                raw_reach_tier <= DESKTOP_REACH_TIER_NETWORK_TOMBSTONE
                    ==> final(self).spec_reach_tier() == raw_reach_tier,
                raw_reach_tier > DESKTOP_REACH_TIER_NETWORK_TOMBSTONE
                    ==> final(self).spec_reach_tier() == DESKTOP_REACH_TIER_NETWORK_TOMBSTONE,
                effective_trust_q32 == final(self).spec_effective_eigentrust_q32(),
                effective_trust_q32 <= final(self).spec_security_profile().eigentrust_ceiling_q32,
            ]
        {
            self.observed_eigentrust_q32 = observed_eigentrust_q32;
            self.damp_slashed = damp_slashed;
            self.reach_tier = if raw_reach_tier > DESKTOP_REACH_TIER_NETWORK_TOMBSTONE {
                DESKTOP_REACH_TIER_NETWORK_TOMBSTONE
            } else {
                raw_reach_tier
            };
            self.effective_eigentrust_q32()
        }

        /// Evaluate Always-On Home / Shelter Multi-VLAN Bridge & 5-Lock Socialized APK Seeder
        /// appliance roles directly from private verified machine state, enforcing Missing-Self
        /// ceiling clamping and Reach Restriction Tier (`Tier 2` social freeze, `Tier 3` tombstone).
        #[must_use]
        pub fn appliance_role(&self) -> (role: HomeBridgeApplianceRole)
            requires [ self.wf(), ]
            ensures [
                !self.spec_home_bridge_mode() ==> (
                    !role.can_lan_relay
                    && !role.can_multi_vlan_bridge
                    && !role.can_seed_5lock_apk_witness
                    && !role.can_seed_5lock_apk_apex
                ),
                self.spec_reach_tier() >= DESKTOP_REACH_TIER_NETWORK_TOMBSTONE ==> (
                    !role.can_lan_relay
                    && !role.can_multi_vlan_bridge
                    && !role.can_seed_5lock_apk_witness
                    && !role.can_seed_5lock_apk_apex
                ),
                self.spec_reach_tier() >= DESKTOP_REACH_TIER_SOCIAL_FREEZE ==> (
                    !role.can_seed_5lock_apk_witness
                    && !role.can_seed_5lock_apk_apex
                ),
                !self.spec_security_profile().hardware_attested ==> (
                    !role.can_seed_5lock_apk_witness
                    && !role.can_seed_5lock_apk_apex
                ),
                role.can_multi_vlan_bridge <==> (
                    self.spec_home_bridge_mode()
                    && self.spec_reach_tier() < DESKTOP_REACH_TIER_NETWORK_TOMBSTONE
                    && self.spec_non_vpn_interface_count() >= 2u32
                ),
                role.can_seed_5lock_apk_apex ==> role.can_seed_5lock_apk_witness,
                role.can_seed_5lock_apk_apex <==> (
                    self.spec_home_bridge_mode()
                    && self.spec_security_profile().hardware_attested
                    && !self.spec_damp_slashed()
                    && self.spec_reach_tier() < DESKTOP_REACH_TIER_SOCIAL_FREEZE
                    && self.spec_non_vpn_interface_count() >= 1u32
                    && self.spec_effective_eigentrust_q32() >= TAU_APEX_SEEDER_Q32
                ),
            ]
        {
            if !self.home_bridge_mode || self.reach_tier >= DESKTOP_REACH_TIER_NETWORK_TOMBSTONE {
                HomeBridgeApplianceRole {
                    can_lan_relay: false,
                    can_multi_vlan_bridge: false,
                    can_seed_5lock_apk_witness: false,
                    can_seed_5lock_apk_apex: false,
                }
            } else {
                let can_lan_relay = self.non_vpn_interface_count >= 1u32;
                let can_multi_vlan_bridge = self.non_vpn_interface_count >= 2u32;
                if self.reach_tier >= DESKTOP_REACH_TIER_SOCIAL_FREEZE
                    || !self.security_profile.hardware_attested
                    || self.damp_slashed
                    || self.non_vpn_interface_count == 0u32
                {
                    HomeBridgeApplianceRole {
                        can_lan_relay,
                        can_multi_vlan_bridge,
                        can_seed_5lock_apk_witness: false,
                        can_seed_5lock_apk_apex: false,
                    }
                } else {
                    let eff = self.effective_eigentrust_q32();
                    let can_seed_5lock_apk_witness = eff >= TAU_APK_WITNESS_Q32;
                    let can_seed_5lock_apk_apex = eff >= TAU_APEX_SEEDER_Q32;
                    HomeBridgeApplianceRole {
                        can_lan_relay,
                        can_multi_vlan_bridge,
                        can_seed_5lock_apk_witness,
                        can_seed_5lock_apk_apex,
                    }
                }
            }
        }

        /// Law III 5-Lock Socialized APK Apex Seeder capability gate: issues a move-only
        /// [`ApexSeederPermit`] iff all hardware, trust, interface, DAMP, and reach gates hold.
        #[must_use]
        pub fn try_issue_apex_seeder_permit(&self) -> (permit: Option<ApexSeederPermit>)
            requires [ self.wf(), ]
            ensures [
                permit.is_some() <==> (
                    self.spec_home_bridge_mode()
                    && self.spec_security_profile().hardware_attested
                    && !self.spec_damp_slashed()
                    && self.spec_reach_tier() < DESKTOP_REACH_TIER_SOCIAL_FREEZE
                    && self.spec_non_vpn_interface_count() >= 1u32
                    && self.spec_effective_eigentrust_q32() >= TAU_APEX_SEEDER_Q32
                ),
                !self.spec_security_profile().hardware_attested ==> permit.is_none(),
                match permit {
                    Some(p) => {
                        &&& p.wf()
                        &&& p.spec_effective_eigentrust_q32() == self.spec_effective_eigentrust_q32()
                        &&& p.spec_non_vpn_interface_count() == self.spec_non_vpn_interface_count()
                    },
                    None => true,
                },
            ]
        {
            let role = self.appliance_role();
            if role.can_seed_5lock_apk_apex {
                let eff = self.effective_eigentrust_q32();
                Some(ApexSeederPermit {
                    _seal: 1u8,
                    effective_eigentrust_q32: eff,
                    non_vpn_interface_count: self.non_vpn_interface_count,
                })
            } else {
                None
            }
        }
    }
}

dual_impl_verified! {
    impl VerifiedDesktopHandoverMealy {
        /// Construct a verified handover Mealy machine from initial netlink availability and
        /// boot VLAN interface snapshot (`non_vpn_interface_count` clamped to `<= 16`).
        #[must_use]
        pub fn new(
            has_netlink_socket: bool,
            home_bridge_mode: bool,
            initial_vlan_fingerprint: u64,
            raw_non_vpn_interfaces: u32,
            initial_endpoints_pushed: bool,
        ) -> (mealy: VerifiedDesktopHandoverMealy)
            requires []
            ensures [
                mealy.wf(),
                has_netlink_socket ==> (
                    mealy.spec_mode() == DesktopHandoverMode::NetlinkActive
                    && mealy.spec_rebind_backoff_polls() == 0u32
                ),
                !has_netlink_socket ==> (
                    mealy.spec_mode() == DesktopHandoverMode::PollingFallback
                    && mealy.spec_rebind_backoff_polls() == 0u32
                ),
                mealy.spec_current_vlan_fingerprint() == initial_vlan_fingerprint,
                mealy.spec_home_bridge_mode() == home_bridge_mode,
                mealy.spec_non_vpn_interface_count() <= MAX_DESKTOP_INTERFACES,
                !home_bridge_mode ==> mealy.spec_non_vpn_interface_count() == 0u32,
                mealy.spec_initial_endpoints_pushed() == (home_bridge_mode && initial_endpoints_pushed),
            ]
        {
            let mode = if has_netlink_socket {
                DesktopHandoverMode::NetlinkActive
            } else {
                DesktopHandoverMode::PollingFallback
            };
            let clamped_ifaces = if !home_bridge_mode {
                0u32
            } else if raw_non_vpn_interfaces > MAX_DESKTOP_INTERFACES {
                MAX_DESKTOP_INTERFACES
            } else {
                raw_non_vpn_interfaces
            };
            VerifiedDesktopHandoverMealy {
                mode,
                rebind_backoff_polls: 0u32,
                current_vlan_fingerprint: initial_vlan_fingerprint,
                non_vpn_interface_count: clamped_ifaces,
                home_bridge_mode,
                initial_endpoints_pushed: home_bridge_mode && initial_endpoints_pushed,
            }
        }

        /// Current handover monitor mode (`NetlinkActive` vs `PollingFallback`).
        #[inline]
        #[must_use]
        pub fn mode(&self) -> (m: DesktopHandoverMode)
            requires [ self.wf(), ]
            ensures [ m == self.spec_mode(), ]
        {
            self.mode
        }

        /// Current `4 s` poll ticks accumulated toward the `4`-tick (`16 s`) netlink rebind backoff.
        #[inline]
        #[must_use]
        pub fn rebind_backoff_polls(&self) -> (polls: u32)
            requires [ self.wf(), ]
            ensures [
                polls == self.spec_rebind_backoff_polls(),
                polls <= NETLINK_REBIND_BACKOFF_POLLS,
                self.spec_mode() == DesktopHandoverMode::NetlinkActive ==> polls == 0u32,
            ]
        {
            self.rebind_backoff_polls
        }

        /// Last absorbed non-VPN VLAN endpoint set fingerprint (`0` when empty).
        #[inline]
        #[must_use]
        pub fn current_vlan_fingerprint(&self) -> (fp: u64)
            requires [ self.wf(), ]
            ensures [ fp == self.spec_current_vlan_fingerprint(), ]
        {
            self.current_vlan_fingerprint
        }

        /// Bounded count of discovered non-VPN VLAN interfaces (`0..=MAX_DESKTOP_INTERFACES`).
        #[inline]
        #[must_use]
        pub fn non_vpn_interface_count(&self) -> (count: u32)
            requires [ self.wf(), ]
            ensures [
                count == self.spec_non_vpn_interface_count(),
                count <= MAX_DESKTOP_INTERFACES,
                !self.spec_home_bridge_mode() ==> count == 0u32,
            ]
        {
            self.non_vpn_interface_count
        }

        /// Return whether Home Bridge LAN advertisement is enabled on this handover monitor.
        #[inline]
        #[must_use]
        pub fn home_bridge_mode(&self) -> (enabled: bool)
            requires [ self.wf(), ]
            ensures [ enabled == self.spec_home_bridge_mode(), ]
        {
            self.home_bridge_mode
        }

        /// Return whether initial Home Bridge LAN endpoints have been pushed to the active runtime.
        #[inline]
        #[must_use]
        pub fn initial_endpoints_pushed(&self) -> (pushed: bool)
            requires [ self.wf(), ]
            ensures [ pushed == self.spec_initial_endpoints_pushed(), ]
        {
            self.initial_endpoints_pushed
        }

        /// Transition cleanly onto `PollingFallback` with `rebind_backoff_polls = 0` when an
        /// active Linux `NETLINK_ROUTE` socket reports an error instead of crashing the monitor.
        #[inline]
        pub fn on_netlink_error(&mut self) -> (next_mode: DesktopHandoverMode)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                next_mode == DesktopHandoverMode::PollingFallback,
                final(self).spec_mode() == DesktopHandoverMode::PollingFallback,
                final(self).spec_rebind_backoff_polls() == 0u32,
                final(self).spec_current_vlan_fingerprint() == old(self).spec_current_vlan_fingerprint(),
                final(self).spec_non_vpn_interface_count() == old(self).spec_non_vpn_interface_count(),
                final(self).spec_home_bridge_mode() == old(self).spec_home_bridge_mode(),
                final(self).spec_initial_endpoints_pushed() == old(self).spec_initial_endpoints_pushed(),
            ]
        {
            self.mode = DesktopHandoverMode::PollingFallback;
            self.rebind_backoff_polls = 0u32;
            DesktopHandoverMode::PollingFallback
        }

        /// Advance one `4 s` fallback poll tick. Strictly enforces `4`-tick (`16 s`) backoff:
        /// ticks `1..3` return [`HandoverPollTickOutcome::BackoffCoolingDown`] (`0` rebind syscalls);
        /// tick `4` reaches `NETLINK_REBIND_BACKOFF_POLLS` (`4`) and returns
        /// [`HandoverPollTickOutcome::AttemptNetlinkRebind`].
        #[must_use]
        pub fn step_fallback_poll_tick(&mut self) -> (outcome: HandoverPollTickOutcome)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                final(self).spec_mode() == old(self).spec_mode(),
                final(self).spec_current_vlan_fingerprint() == old(self).spec_current_vlan_fingerprint(),
                final(self).spec_non_vpn_interface_count() == old(self).spec_non_vpn_interface_count(),
                final(self).spec_home_bridge_mode() == old(self).spec_home_bridge_mode(),
                final(self).spec_initial_endpoints_pushed() == old(self).spec_initial_endpoints_pushed(),
                old(self).spec_mode() == DesktopHandoverMode::NetlinkActive ==> (
                    outcome == HandoverPollTickOutcome::BackoffCoolingDown
                    && final(self).spec_rebind_backoff_polls() == 0u32
                ),
                (old(self).spec_mode() == DesktopHandoverMode::PollingFallback
                    && old(self).spec_rebind_backoff_polls() + 1 < NETLINK_REBIND_BACKOFF_POLLS) ==> (
                    outcome == HandoverPollTickOutcome::BackoffCoolingDown
                    && final(self).spec_rebind_backoff_polls() == old(self).spec_rebind_backoff_polls() + 1
                ),
                (old(self).spec_mode() == DesktopHandoverMode::PollingFallback
                    && old(self).spec_rebind_backoff_polls() + 1 >= NETLINK_REBIND_BACKOFF_POLLS) ==> (
                    outcome == HandoverPollTickOutcome::AttemptNetlinkRebind
                    && final(self).spec_rebind_backoff_polls() == NETLINK_REBIND_BACKOFF_POLLS
                ),
            ]
        {
            match self.mode {
                DesktopHandoverMode::NetlinkActive => {
                    self.rebind_backoff_polls = 0u32;
                    HandoverPollTickOutcome::BackoffCoolingDown
                }
                DesktopHandoverMode::PollingFallback => {
                    if self.rebind_backoff_polls < NETLINK_REBIND_BACKOFF_POLLS - 1u32 {
                        self.rebind_backoff_polls += 1u32;
                        HandoverPollTickOutcome::BackoffCoolingDown
                    } else {
                        self.rebind_backoff_polls = NETLINK_REBIND_BACKOFF_POLLS;
                        HandoverPollTickOutcome::AttemptNetlinkRebind
                    }
                }
            }
        }

        /// Complete a bounded netlink rebind attempt once `rebind_backoff_polls == 4` (`16 s`).
        /// Resets `rebind_backoff_polls = 0` whether the socket re-opened (`NetlinkActive`) or
        /// remained unavailable (`PollingFallback`, requiring another `4` ticks / `16 s`).
        pub fn complete_netlink_rebind(&mut self, rebind_succeeded: bool) -> (next_mode: DesktopHandoverMode)
            requires [
                old(self).wf(),
                old(self).spec_mode() == DesktopHandoverMode::PollingFallback,
                old(self).spec_rebind_backoff_polls() == NETLINK_REBIND_BACKOFF_POLLS,
            ]
            ensures [
                final(self).wf(),
                final(self).spec_rebind_backoff_polls() == 0u32,
                rebind_succeeded ==> (
                    next_mode == DesktopHandoverMode::NetlinkActive
                    && final(self).spec_mode() == DesktopHandoverMode::NetlinkActive
                ),
                !rebind_succeeded ==> (
                    next_mode == DesktopHandoverMode::PollingFallback
                    && final(self).spec_mode() == DesktopHandoverMode::PollingFallback
                ),
                final(self).spec_current_vlan_fingerprint() == old(self).spec_current_vlan_fingerprint(),
                final(self).spec_non_vpn_interface_count() == old(self).spec_non_vpn_interface_count(),
                final(self).spec_home_bridge_mode() == old(self).spec_home_bridge_mode(),
                final(self).spec_initial_endpoints_pushed() == old(self).spec_initial_endpoints_pushed(),
            ]
        {
            self.rebind_backoff_polls = 0u32;
            if rebind_succeeded {
                self.mode = DesktopHandoverMode::NetlinkActive;
                DesktopHandoverMode::NetlinkActive
            } else {
                self.mode = DesktopHandoverMode::PollingFallback;
                DesktopHandoverMode::PollingFallback
            }
        }

        /// Reset one-shot initial endpoint advertisement flag when the node runtime deactivates
        /// (`Active -> Unconfigured`), ensuring a future re-activated runtime receives its
        /// initial Home Bridge LAN endpoints without spurious socket handover rebinds.
        #[inline]
        pub fn on_runtime_deactivated(&mut self) -> (pushed_after: bool)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                !pushed_after,
                !final(self).spec_initial_endpoints_pushed(),
                final(self).spec_mode() == old(self).spec_mode(),
                final(self).spec_rebind_backoff_polls() == old(self).spec_rebind_backoff_polls(),
                final(self).spec_current_vlan_fingerprint() == old(self).spec_current_vlan_fingerprint(),
                final(self).spec_non_vpn_interface_count() == old(self).spec_non_vpn_interface_count(),
                final(self).spec_home_bridge_mode() == old(self).spec_home_bridge_mode(),
            ]
        {
            self.initial_endpoints_pushed = false;
            false
        }

        /// Law II & Law III VLAN snapshot Mealy step:
        /// - Clamps `non_vpn_interface_count <= MAX_DESKTOP_INTERFACES` (`16`).
        /// - When `new_vlan_fingerprint == current_vlan_fingerprint`, emits **`None`
        ///   (`0` [`HandoverRebindPermit`]s)** — absorbing unchanged VLAN polls with zero
        ///   redundant `forceHandover` socket rebind storms!
        /// - When `new_vlan_fingerprint != current_vlan_fingerprint`, updates
        ///   `current_vlan_fingerprint` and mints one move-only [`HandoverRebindPermit`].
        #[must_use]
        pub fn step_vlan_snapshot(
            &mut self,
            new_vlan_fingerprint: u64,
            raw_non_vpn_interfaces: u32,
        ) -> (step: (Option<HandoverRebindPermit>, bool))
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                final(self).spec_mode() == old(self).spec_mode(),
                final(self).spec_rebind_backoff_polls() == old(self).spec_rebind_backoff_polls(),
                final(self).spec_home_bridge_mode() == old(self).spec_home_bridge_mode(),
                final(self).spec_current_vlan_fingerprint() == new_vlan_fingerprint,
                final(self).spec_non_vpn_interface_count() <= MAX_DESKTOP_INTERFACES,
                !final(self).spec_home_bridge_mode() ==> final(self).spec_non_vpn_interface_count() == 0u32,
                // Law II: identical VLAN fingerprint emits 0 HandoverRebindPermits!
                (new_vlan_fingerprint == old(self).spec_current_vlan_fingerprint()) ==> step.0.is_none(),
                // Genuine VLAN fingerprint change emits 1 wf() HandoverRebindPermit and suppresses initial push
                (new_vlan_fingerprint != old(self).spec_current_vlan_fingerprint()) ==> (
                    step.0.is_some()
                    && !step.1
                    && final(self).spec_initial_endpoints_pushed()
                ),
                match step.0 {
                    Some(p) => {
                        &&& p.wf()
                        &&& p.spec_authorized_vlan_fingerprint() == new_vlan_fingerprint
                    },
                    None => true,
                },
                // One-shot initial push fires at most once when unchanged, home_bridge_mode, !pushed, and non-empty
                step.1 <==> (
                    new_vlan_fingerprint == old(self).spec_current_vlan_fingerprint()
                    && old(self).spec_home_bridge_mode()
                    && !old(self).spec_initial_endpoints_pushed()
                    && new_vlan_fingerprint != 0u64
                ),
                step.1 ==> final(self).spec_initial_endpoints_pushed(),
                old(self).spec_initial_endpoints_pushed() ==> final(self).spec_initial_endpoints_pushed(),
            ]
        {
            let clamped_ifaces = if !self.home_bridge_mode {
                0u32
            } else if raw_non_vpn_interfaces > MAX_DESKTOP_INTERFACES {
                MAX_DESKTOP_INTERFACES
            } else {
                raw_non_vpn_interfaces
            };
            self.non_vpn_interface_count = clamped_ifaces;

            if new_vlan_fingerprint != self.current_vlan_fingerprint {
                self.current_vlan_fingerprint = new_vlan_fingerprint;
                self.initial_endpoints_pushed = true;
                (
                    Some(HandoverRebindPermit {
                        _seal: 1u8,
                        authorized_vlan_fingerprint: new_vlan_fingerprint,
                    }),
                    false,
                )
            } else if self.home_bridge_mode
                && !self.initial_endpoints_pushed
                && new_vlan_fingerprint != 0u64
            {
                self.initial_endpoints_pushed = true;
                (None, true)
            } else {
                (None, false)
            }
        }
    }
}

/// Check whether a desktop network interface name (e.g., `"eth0"`, `"eth0.20"`, `"en0"`,
/// `"wlan0"`, `"Ethernet"` vs `"tun0"`, `"wg0"`, `"utun3"`, `"tailscale0"`, `"docker0"`)
/// is an eligible non-VPN LAN/VLAN interface for multi-VLAN Home/Shelter bridging.
#[must_use]
pub fn is_eligible_desktop_bridge_interface(iface_name: &str) -> bool {
    let trimmed = iface_name.trim();
    let lower = trimmed.to_ascii_lowercase();
    if lower.contains("wireguard")
        || lower.contains("tailscale")
        || lower.contains("zerotier")
        || lower.contains("openvpn")
        || lower.contains("loopback")
    {
        return false;
    }
    let bytes = lower.as_bytes();
    let b0 = bytes.first().copied().unwrap_or(0);
    let b1 = bytes.get(1).copied().unwrap_or(0);
    let b2 = bytes.get(2).copied().unwrap_or(0);
    let b3 = bytes.get(3).copied().unwrap_or(0);
    !is_desktop_vpn_or_virtual_prefix(b0, b1, b2, b3, bytes.len())
}

/// Extract [`DesktopCspIsolationFlags`] from a Tauri v2 CSP header and manifest properties.
#[must_use]
pub fn inspect_desktop_csp_and_capabilities(
    csp: &str,
    with_global_tauri: bool,
    asset_protocol_enabled: bool,
    single_capability_per_window: bool,
) -> DesktopCspIsolationFlags {
    DesktopCspIsolationFlags {
        default_src_none: csp.contains("default-src 'none'"),
        frame_src_none: csp.contains("frame-src 'none'"),
        child_src_none: csp.contains("child-src 'none'"),
        object_src_none: csp.contains("object-src 'none'"),
        require_trusted_types_for_script: csp.contains("require-trusted-types-for 'script'"),
        has_mycelium_trusted_types_policy: csp.contains("trusted-types mycelium-ui-policy"),
        global_tauri_disabled: !with_global_tauri,
        asset_protocol_disabled: !asset_protocol_enabled,
        single_capability_per_window,
    }
}

/// Calm, jargon-free human description of device protection for Settings -> Account Safety.
#[must_use]
pub const fn calm_desktop_protection_status(profile: &DesktopSecurityProfile) -> &'static str {
    match (profile.os_family, profile.hardware_attested) {
        (DesktopOsFamily::Windows, true) => "Protected by hardware on this PC",
        (DesktopOsFamily::MacOs, true) => "Protected by hardware on this Mac",
        (DesktopOsFamily::Linux, true) => "Protected by hardware on this computer",
        (_, false) => "Standard device protection",
    }
}

/// Complete `Mycelium Clear` forbidden technical, cryptographic, and statutory jargon list.
#[cfg(not(verus_keep_ghost))]
pub const FORBIDDEN_UI_JARGON_TERMS: &[&str] = &[
    "sprt",
    "ecvrf",
    "damp",
    "baoroot",
    "2252a",
    "2258a",
    "treekem",
    "6nf",
    "eigentrust",
    "csae",
    "ncii",
    "blsag",
    "rln",
    "ed25519",
    "ml-kem",
    "ml-dsa",
    "ciphertext",
    "crdt",
    "attestation",
    "tpm",
    "ncrypt",
    "strongbox",
    "sigchain",
    "caprevoke",
    "npub",
    "mnemonic",
];

/// Audit a user-visible UI string against both the Verus-verified jargon token kernel
/// [`is_forbidden_ui_jargon_token`] and [`FORBIDDEN_UI_JARGON_TERMS`].
#[cfg(not(verus_keep_ghost))]
#[must_use]
pub fn desktop_ui_copy_has_forbidden_jargon(user_facing_text: &str) -> bool {
    let lower = user_facing_text.to_ascii_lowercase();
    for token in lower.split(|c: char| !c.is_ascii_alphanumeric() && c != '-') {
        if token.is_empty() {
            continue;
        }
        let bytes = token.as_bytes();
        let b0 = bytes.first().copied().unwrap_or(0);
        let b1 = bytes.get(1).copied().unwrap_or(0);
        let b2 = bytes.get(2).copied().unwrap_or(0);
        let b3 = bytes.get(3).copied().unwrap_or(0);
        if is_forbidden_ui_jargon_token(b0, b1, b2, b3, bytes.len()) {
            return true;
        }
        if FORBIDDEN_UI_JARGON_TERMS.contains(&token) {
            return true;
        }
    }
    false
}

#[cfg(verus_keep_ghost)]
verus! {

/// Numerical security rank of each [`DesktopSecurityTier`] for dominance and monotonicity proofs.
pub open spec fn desktop_tier_rank_spec(tier: DesktopSecurityTier) -> nat {
    match tier {
        DesktopSecurityTier::UnsupportedOs => 0nat,
        DesktopSecurityTier::SoftwareMissingSelf => 1nat,
        DesktopSecurityTier::HardwareTpm2Enclave => 2nat,
        DesktopSecurityTier::HardwareSecureEnclave => 2nat,
    }
}

/// Theorem 1 (Law I OS Floors & Bounded Interfaces):
/// Any host below its OS security floor (`Windows < 18362`, `macOS < 13`, `Linux < 5.15`) fails
/// closed as `UnsupportedOs` and is rejected by `VerifiedDesktopHostMachine::try_admit`.
pub proof fn theorem_desktop_os_floors_and_host_admission_fail_closed(
    os_family: DesktopOsFamily,
    os_version_code: u32,
    has_hw: bool,
    has_vbs_or_bio: bool,
    is_container: bool,
)
    ensures
        ({
            let p = classify_desktop_security(
                os_family,
                os_version_code,
                has_hw,
                has_vbs_or_bio,
                is_container,
            );
            let min_code = min_supported_desktop_os_code(os_family);
            (os_version_code < min_code <==> p.tier == DesktopSecurityTier::UnsupportedOs)
                && (os_version_code < min_code ==> (
                    !p.hardware_attested
                        && !p.vbs_or_biometric_bound
                        && p.eigentrust_ceiling_q32 == 0u64
                        && !desktop_profile_structurally_valid_spec(p)
                ))
                && (os_version_code >= min_code ==> desktop_profile_structurally_valid_spec(p))
        }),
{
    assert(262_144u32 >= 8_192u32);
    assert(343_597_383u64 <= 4_294_967_296u64);
}

/// Theorem 2 (Missing-Self Clamping & Unforgeable `ApexSeederPermit`):
/// Unattested software desktops, VMs, and containers are strictly clamped to
/// `MISSING_SELF_CEILING_Q32 < TAU_TRUSTED_Q32` and can NEVER qualify as a 5-Lock APK Witness
/// or mint a linear [`ApexSeederPermit`] regardless of claimed trust or VLAN count.
pub fn theorem_exec_missing_self_never_mints_apex_permit(
    os_family: DesktopOsFamily,
    os_version_code: u32,
    has_hw: bool,
    is_container: bool,
    csp_permit: VerifiedDesktopCspPermit,
    claimed_trust_q32: u64,
    raw_ifaces: u32,
) -> (res: Option<ApexSeederPermit>)
    requires
        os_version_code >= min_supported_desktop_os_code_spec(os_family),
        !has_hw || is_container,
        csp_permit.wf(),
    ensures
        MISSING_SELF_CEILING_Q32 < TAU_TRUSTED_Q32,
        res.is_none(),
{
    assert(343_597_383u64 < 0x2666_6666u64);
    assert(262_144u32 >= 8_192u32);
    let profile = classify_desktop_security(os_family, os_version_code, has_hw, false, is_container);
    match VerifiedDesktopHostMachine::try_admit(profile, csp_permit, true, raw_ifaces) {
        Some(mut host) => {
            let _ = host.sync_trust_and_reach(claimed_trust_q32, false, DESKTOP_REACH_TIER_NONE);
            let role = host.appliance_role();
            assert(!role.can_seed_5lock_apk_witness);
            assert(!role.can_seed_5lock_apk_apex);
            host.try_issue_apex_seeder_permit()
        }
        None => None,
    }
}

/// Theorem 3 (Hardware Tier Dominance & Monotonicity):
/// - Windows & Linux hardware attestation yields `HardwareTpm2Enclave` (`Q32_ONE`).
/// - macOS hardware attestation yields `HardwareSecureEnclave` (`Q32_ONE`).
/// - Tier dominance (`Hardware > SoftwareMissingSelf > UnsupportedOs`) and Argon2id `256 MiB >= 8 MiB`.
pub proof fn theorem_desktop_hardware_tier_dominance_and_argon2_floor(
    os_family: DesktopOsFamily,
    v1: u32,
    v2: u32,
    has_hw: bool,
    has_vbs_or_bio: bool,
    is_container: bool,
)
    ensures
        (v1 >= min_supported_desktop_os_code(os_family) ==> ({
            let sw = classify_desktop_security(os_family, v1, false, false, false);
            let hw = classify_desktop_security(os_family, v1, true, true, false);
            desktop_tier_rank_spec(sw.tier) < desktop_tier_rank_spec(hw.tier)
                && sw.eigentrust_ceiling_q32 < hw.eigentrust_ceiling_q32
        })),
        (v1 <= v2 ==> ({
            let p1 = classify_desktop_security(os_family, v1, has_hw, has_vbs_or_bio, is_container);
            let p2 = classify_desktop_security(os_family, v2, has_hw, has_vbs_or_bio, is_container);
            desktop_tier_rank_spec(p1.tier) <= desktop_tier_rank_spec(p2.tier)
                && p1.eigentrust_ceiling_q32 <= p2.eigentrust_ceiling_q32
                && p1.argon2_memory_kib == DESKTOP_ARGON2_MEMORY_KIB
                && p1.argon2_memory_kib >= ARGON2_MIN_MEMORY_FLOOR_KIB
                && (p1.argon2_memory_kib as int) >= 8 * (p1.argon2_lanes as int)
        })),
{
    assert(343_597_383u64 < 4_294_967_296u64);
    assert(262_144u32 >= 8_192u32);
    assert(262_144int >= 8int * 4int);
}

/// Theorem 4 (Law III Zero-Iframe Trusted Types CSP Linear Permit Gate):
/// `VerifiedDesktopCspPermit::try_issue` fails closed (`None`) whenever ANY single isolation
/// directive is missing or weakened.
pub proof fn theorem_zero_iframe_trusted_types_csp_permit_fails_closed(
    flags: DesktopCspIsolationFlags,
)
    ensures
        (!flags.default_src_none ==> !csp_flags_all_isolated_spec(flags)),
        (!flags.frame_src_none ==> !csp_flags_all_isolated_spec(flags)),
        (!flags.child_src_none ==> !csp_flags_all_isolated_spec(flags)),
        (!flags.object_src_none ==> !csp_flags_all_isolated_spec(flags)),
        (!flags.require_trusted_types_for_script ==> !csp_flags_all_isolated_spec(flags)),
        (!flags.has_mycelium_trusted_types_policy ==> !csp_flags_all_isolated_spec(flags)),
        (!flags.global_tauri_disabled ==> !csp_flags_all_isolated_spec(flags)),
        (!flags.asset_protocol_disabled ==> !csp_flags_all_isolated_spec(flags)),
        (!flags.single_capability_per_window ==> !csp_flags_all_isolated_spec(flags)),
{
}

/// Theorem 5 (Law II Quiescent VLAN Fingerprint Absorption & 4-Tick `16 s` Netlink Backoff):
/// 1. Stepping an unchanged VLAN fingerprint emits `0` [`HandoverRebindPermit`]s and converges
///    to `(None, false)` quiescence across all subsequent identical polls.
/// 2. In `PollingFallback`, ticks `1..3` (`4 s`, `8 s`, `12 s`) never attempt a netlink rebind,
///    tick `4` (`16 s`) triggers `AttemptNetlinkRebind`, and failed rebinds reset the full `4`-tick
///    backoff without busy-looping.
pub fn theorem_exec_handover_quiescence_and_16s_backoff(
    home_bridge_mode: bool,
    vlan_fp: u64,
    raw_ifaces: u32,
)
    ensures
        HANDOVER_POLL_FALLBACK_SECS * (NETLINK_REBIND_BACKOFF_POLLS as u64) == 16u64,
{
    let mut mealy = VerifiedDesktopHandoverMealy::new(false, home_bridge_mode, vlan_fp, raw_ifaces, false);
    assert(mealy.wf());
    let init_ifaces = mealy.non_vpn_interface_count();
    assert(init_ifaces <= MAX_DESKTOP_INTERFACES);

    // Law II(a): unchanged VLAN fingerprint emits 0 HandoverRebindPermits; 2nd identical poll is total NoOp!
    let step1 = mealy.step_vlan_snapshot(vlan_fp, raw_ifaces);
    assert(step1.0.is_none());
    let step2 = mealy.step_vlan_snapshot(vlan_fp, raw_ifaces);
    assert(step2.0.is_none() && !step2.1);

    // Law II(b): 4-tick (16 s) netlink rebind backoff in PollingFallback without busy-looping
    let t1 = mealy.step_fallback_poll_tick();
    assert(t1 == HandoverPollTickOutcome::BackoffCoolingDown);
    let t2 = mealy.step_fallback_poll_tick();
    assert(t2 == HandoverPollTickOutcome::BackoffCoolingDown);
    let t3 = mealy.step_fallback_poll_tick();
    assert(t3 == HandoverPollTickOutcome::BackoffCoolingDown);
    let t4 = mealy.step_fallback_poll_tick();
    assert(t4 == HandoverPollTickOutcome::AttemptNetlinkRebind);

    let after_fail = mealy.complete_netlink_rebind(false);
    assert(after_fail == DesktopHandoverMode::PollingFallback);
    let polls_after_fail = mealy.rebind_backoff_polls();
    assert(polls_after_fail == 0u32);
    let t5 = mealy.step_fallback_poll_tick();
    assert(t5 == HandoverPollTickOutcome::BackoffCoolingDown);
}

/// Theorem 6 (VPN/Container Exclusion, 5-Lock Threshold Hierarchy & `Mycelium Clear` Jargon Guard):
pub proof fn theorem_home_bridge_vpn_exclusion_thresholds_and_jargon_guards()
    ensures
        MISSING_SELF_CEILING_Q32 < TAU_TRUSTED_Q32,
        TAU_TRUSTED_Q32 < TAU_APK_WITNESS_Q32,
        TAU_APK_WITNESS_Q32 < TAU_APEX_SEEDER_Q32,
        TAU_APEX_SEEDER_Q32 < Q32_ONE,
        is_desktop_vpn_or_virtual_prefix(116u8, 117u8, 110u8, 48u8, 4usize),  // "tun0"
        is_desktop_vpn_or_virtual_prefix(119u8, 103u8, 48u8, 0u8, 3usize),    // "wg0"
        is_desktop_vpn_or_virtual_prefix(117u8, 116u8, 117u8, 110u8, 5usize), // "utun0"
        is_desktop_vpn_or_virtual_prefix(116u8, 97u8, 105u8, 108u8, 10usize), // "tailscale0"
        is_desktop_vpn_or_virtual_prefix(100u8, 111u8, 99u8, 107u8, 7usize),  // "docker0"
        is_desktop_vpn_or_virtual_prefix(108u8, 111u8, 0u8, 0u8, 2usize),     // "lo"
        !is_desktop_vpn_or_virtual_prefix(101u8, 116u8, 104u8, 48u8, 4usize), // "eth0"
        !is_desktop_vpn_or_virtual_prefix(101u8, 116u8, 104u8, 48u8, 7usize), // "eth0.10"
        !is_desktop_vpn_or_virtual_prefix(101u8, 110u8, 48u8, 0u8, 3usize),   // "en0"
        !is_desktop_vpn_or_virtual_prefix(119u8, 108u8, 97u8, 110u8, 5usize), // "wlan0"
        is_forbidden_ui_jargon_token(115u8, 112u8, 114u8, 116u8, 4usize),     // "sprt"
        is_forbidden_ui_jargon_token(101u8, 99u8, 118u8, 114u8, 5usize),      // "ecvrf"
        is_forbidden_ui_jargon_token(100u8, 97u8, 109u8, 112u8, 4usize),      // "damp"
        is_forbidden_ui_jargon_token(98u8, 97u8, 111u8, 114u8, 7usize),       // "baoroot"
        is_forbidden_ui_jargon_token(50u8, 50u8, 53u8, 50u8, 5usize),         // "2252a"
        is_forbidden_ui_jargon_token(50u8, 50u8, 53u8, 56u8, 5usize),         // "2258a"
        is_forbidden_ui_jargon_token(116u8, 114u8, 101u8, 101u8, 7usize),     // "treekem"
        is_forbidden_ui_jargon_token(54u8, 110u8, 102u8, 0u8, 3usize),        // "6nf"
        is_forbidden_ui_jargon_token(101u8, 105u8, 103u8, 101u8, 10usize),    // "eigentrust"
        is_forbidden_ui_jargon_token(99u8, 115u8, 97u8, 101u8, 4usize),       // "csae"
        is_forbidden_ui_jargon_token(110u8, 99u8, 105u8, 105u8, 4usize),      // "ncii"
        is_forbidden_ui_jargon_token(98u8, 108u8, 115u8, 97u8, 5usize),       // "blsag"
        is_forbidden_ui_jargon_token(114u8, 108u8, 110u8, 0u8, 3usize),       // "rln"
        !is_forbidden_ui_jargon_token(116u8, 114u8, 101u8, 101u8, 4usize),    // "tree"
{
    assert(343_597_383u64 < 0x2666_6666u64);
    assert(0x2666_6666u64 < 0x2E14_7AE1u64);
    assert(0x2E14_7AE1u64 < 0x4000_0000u64);
    assert(0x4000_0000u64 < 4_294_967_296u64);
}

/// Non-vacuity witness demonstrating end-to-end inhabitation of [`VerifiedDesktopCspPermit`],
/// [`VerifiedDesktopHostMachine`], [`ApexSeederPermit`], [`VerifiedDesktopHandoverMealy`],
/// and [`HandoverRebindPermit`] across Windows, macOS, and Linux.
pub fn witness_desktop_machines_and_permits_inhabited() -> (ok: bool)
    ensures
        ok,
        classify_desktop_security(DesktopOsFamily::Windows, 17_763u32, true, true, false).tier
            == DesktopSecurityTier::UnsupportedOs,
        classify_desktop_security(DesktopOsFamily::MacOs, 12u32, true, true, false).tier
            == DesktopSecurityTier::UnsupportedOs,
        classify_desktop_security(DesktopOsFamily::Linux, 510u32, true, false, false).tier
            == DesktopSecurityTier::UnsupportedOs,
        classify_desktop_security(DesktopOsFamily::Windows, 22_631u32, true, true, false).tier
            == DesktopSecurityTier::HardwareTpm2Enclave,
        classify_desktop_security(DesktopOsFamily::MacOs, 14u32, true, true, false).tier
            == DesktopSecurityTier::HardwareSecureEnclave,
        classify_desktop_security(DesktopOsFamily::Linux, 608u32, true, false, true).tier
            == DesktopSecurityTier::SoftwareMissingSelf,
{
    assert(262_144u32 >= 8_192u32);
    assert(0x4000_0000u64 <= 4_294_967_296u64);
    assert(0x4000_0000u64 >= 0x2E14_7AE1u64);

    let flags = DesktopCspIsolationFlags {
        default_src_none: true,
        frame_src_none: true,
        child_src_none: true,
        object_src_none: true,
        require_trusted_types_for_script: true,
        has_mycelium_trusted_types_policy: true,
        global_tauri_disabled: true,
        asset_protocol_disabled: true,
        single_capability_per_window: true,
    };
    let csp_permit = VerifiedDesktopCspPermit::try_issue(flags).unwrap();
    let linux_hw = classify_desktop_security(DesktopOsFamily::Linux, 608u32, true, true, false);
    let mut host = VerifiedDesktopHostMachine::try_admit(linux_hw, csp_permit, true, 3u32).unwrap();
    let _ = host.sync_trust_and_reach(TAU_APEX_SEEDER_Q32, false, DESKTOP_REACH_TIER_NONE);
    let apex_permit = host.try_issue_apex_seeder_permit().unwrap();
    let authorized_trust = apex_permit.consume_for_apex_seeding();
    assert(authorized_trust == TAU_APEX_SEEDER_Q32);

    let mut mealy = VerifiedDesktopHandoverMealy::new(true, true, 101u64, 2u32, true);
    let (rebind_opt, push_init) = mealy.step_vlan_snapshot(202u64, 3u32);
    assert(!push_init);
    let rebind_permit = rebind_opt.unwrap();
    let rebound_fp = rebind_permit.consume_for_endpoint_rebind();
    rebound_fp == 202u64
}

} // verus!

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_csp_flags() -> DesktopCspIsolationFlags {
        DesktopCspIsolationFlags {
            default_src_none: true,
            frame_src_none: true,
            child_src_none: true,
            object_src_none: true,
            require_trusted_types_for_script: true,
            has_mycelium_trusted_types_policy: true,
            global_tauri_disabled: true,
            asset_protocol_disabled: true,
            single_capability_per_window: true,
        }
    }

    #[test]
    fn windows_macos_linux_os_floors_and_host_admission_fail_closed() {
        for unsupported in [
            classify_desktop_security(DesktopOsFamily::Windows, 17_763, true, true, false),
            classify_desktop_security(DesktopOsFamily::MacOs, 12, true, true, false),
            classify_desktop_security(DesktopOsFamily::Linux, 510, true, false, false),
        ] {
            assert_eq!(unsupported.tier, DesktopSecurityTier::UnsupportedOs);
            assert!(!unsupported.hardware_attested);
            assert_eq!(unsupported.eigentrust_ceiling_q32, 0);
            let csp_permit = VerifiedDesktopCspPermit::try_issue(valid_csp_flags()).unwrap();
            assert!(
                VerifiedDesktopHostMachine::try_admit(unsupported, csp_permit, true, 2).is_none()
            );
        }

        // Weakened CSP flags never mint a VerifiedDesktopCspPermit
        let mut bad_csp = valid_csp_flags();
        bad_csp.frame_src_none = false;
        assert!(VerifiedDesktopCspPermit::try_issue(bad_csp).is_none());
    }

    #[test]
    fn host_machine_clamps_interfaces_missing_self_reach_tiers_and_apex_permits() {
        // 1. Hardware TPM / Secure Enclave host clamps > 16 VLAN interfaces to MAX_DESKTOP_INTERFACES (16)
        let linux_tpm = classify_desktop_security(DesktopOsFamily::Linux, 608, true, true, false);
        let csp = VerifiedDesktopCspPermit::try_issue(valid_csp_flags()).unwrap();
        let mut host = VerifiedDesktopHostMachine::try_admit(linux_tpm, csp, true, 42)
            .expect("admit Linux 6.8 TPM 2.0 host");
        assert!(host.csp_verified());
        assert_eq!(host.non_vpn_interface_count(), MAX_DESKTOP_INTERFACES);
        assert_eq!(host.effective_eigentrust_q32(), 0);
        // Zero initial earned EigenTrust cannot prematurely seed 5-Lock APKs at cold boot
        assert!(host.try_issue_apex_seeder_permit().is_none());

        // Earning >= TAU_APEX_SEEDER_Q32 unlocks 5-Lock Apex Seeder & mints ApexSeederPermit
        assert_eq!(
            host.sync_trust_and_reach(TAU_APEX_SEEDER_Q32, false, DESKTOP_REACH_TIER_NONE),
            TAU_APEX_SEEDER_Q32
        );
        let role = host.appliance_role();
        assert!(
            role.can_lan_relay
                && role.can_multi_vlan_bridge
                && role.can_seed_5lock_apk_witness
                && role.can_seed_5lock_apk_apex
        );
        let permit = host
            .try_issue_apex_seeder_permit()
            .expect("mint ApexSeederPermit");
        assert_eq!(permit.non_vpn_interface_count(), MAX_DESKTOP_INTERFACES);
        assert_eq!(permit.consume_for_apex_seeding(), TAU_APEX_SEEDER_Q32);

        // Reach Tier 2 (Social Freeze) revokes APK seeding & ApexSeederPermit while preserving LAN bridge
        host.sync_trust_and_reach(TAU_APEX_SEEDER_Q32, false, DESKTOP_REACH_TIER_SOCIAL_FREEZE);
        let freeze_role = host.appliance_role();
        assert!(freeze_role.can_lan_relay && freeze_role.can_multi_vlan_bridge);
        assert!(!freeze_role.can_seed_5lock_apk_witness && !freeze_role.can_seed_5lock_apk_apex);
        assert!(host.try_issue_apex_seeder_permit().is_none());

        // Reach Tier 3 (Network Tombstone) revokes all LAN relay, multi-VLAN bridge, and APK seeding roles
        host.sync_trust_and_reach(
            TAU_APEX_SEEDER_Q32,
            false,
            DESKTOP_REACH_TIER_NETWORK_TOMBSTONE,
        );
        let tomb_role = host.appliance_role();
        assert!(
            !tomb_role.can_lan_relay
                && !tomb_role.can_multi_vlan_bridge
                && !tomb_role.can_seed_5lock_apk_witness
                && !tomb_role.can_seed_5lock_apk_apex
        );

        // 2. Software / VM / Container Missing-Self hosts can NEVER mint ApexSeederPermit
        for sw_profile in [
            classify_desktop_security(DesktopOsFamily::Windows, 19_045, false, false, false),
            classify_desktop_security(DesktopOsFamily::MacOs, 14, false, false, false),
            classify_desktop_security(DesktopOsFamily::Linux, 608, false, false, false),
            classify_desktop_security(DesktopOsFamily::Linux, 608, true, true, true),
        ] {
            let csp_sw = VerifiedDesktopCspPermit::try_issue(valid_csp_flags()).unwrap();
            let mut sw_host =
                VerifiedDesktopHostMachine::try_admit(sw_profile, csp_sw, true, 4).unwrap();
            assert_eq!(
                sw_host.sync_trust_and_reach(Q32_ONE, false, DESKTOP_REACH_TIER_NONE),
                MISSING_SELF_CEILING_Q32
            );
            let sw_role = sw_host.appliance_role();
            assert!(sw_role.can_lan_relay && sw_role.can_multi_vlan_bridge);
            assert!(!sw_role.can_seed_5lock_apk_witness && !sw_role.can_seed_5lock_apk_apex);
            assert!(sw_host.try_issue_apex_seeder_permit().is_none());
        }
    }

    #[test]
    fn handover_mealy_absorbs_identical_vlan_fingerprints_and_enforces_16s_backoff() {
        let mut mealy = VerifiedDesktopHandoverMealy::new(true, true, 0xABCD, 20, false);
        assert_eq!(mealy.mode(), DesktopHandoverMode::NetlinkActive);
        assert_eq!(mealy.non_vpn_interface_count(), MAX_DESKTOP_INTERFACES);
        assert_eq!(mealy.rebind_backoff_polls(), 0);

        // Identical VLAN fingerprint emits 0 HandoverRebindPermits (1st poll marks initial push)
        let (p0, init0) = mealy.step_vlan_snapshot(0xABCD, 2);
        assert!(p0.is_none());
        assert!(init0);
        // Subsequent identical VLAN fingerprint emits (None, false) — pure quiescence
        let (p1, init1) = mealy.step_vlan_snapshot(0xABCD, 2);
        assert!(p1.is_none() && !init1);

        // Distinct VLAN fingerprint mints move-only HandoverRebindPermit
        let (p2, init2) = mealy.step_vlan_snapshot(0x1234, 3);
        assert!(!init2);
        let permit = p2.expect("changed VLAN fingerprint must issue HandoverRebindPermit");
        assert_eq!(permit.authorized_vlan_fingerprint(), 0x1234);
        assert_eq!(permit.consume_for_endpoint_rebind(), 0x1234);

        // Netlink error -> PollingFallback -> 4-tick (16 s) backoff before rebind
        assert_eq!(mealy.on_netlink_error(), DesktopHandoverMode::PollingFallback);
        for expected in 1..NETLINK_REBIND_BACKOFF_POLLS {
            assert_eq!(
                mealy.step_fallback_poll_tick(),
                HandoverPollTickOutcome::BackoffCoolingDown
            );
            assert_eq!(mealy.rebind_backoff_polls(), expected);
        }
        assert_eq!(
            mealy.step_fallback_poll_tick(),
            HandoverPollTickOutcome::AttemptNetlinkRebind
        );
        assert_eq!(
            mealy.complete_netlink_rebind(false),
            DesktopHandoverMode::PollingFallback
        );
        assert_eq!(mealy.rebind_backoff_polls(), 0);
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

    #[test]
    fn desktop_interface_filter_and_ui_jargon_guards() {
        for vpn_or_virt in [
            "",
            "lo",
            "lo0",
            "tun0",
            "tap0",
            "utun2",
            "wg0",
            "tailscale0",
            "ipsec0",
            "ppp0",
            "docker0",
            "veth4a9c1",
            "virbr0",
            "WireGuard Tunnel",
        ] {
            assert!(!is_eligible_desktop_bridge_interface(vpn_or_virt));
        }

        for lan_or_vlan in [
            "eth0",
            "eth0.10",
            "eth0.20",
            "enp3s0",
            "enp3s0.100",
            "en0",
            "wlan0",
            "Ethernet",
            "Wi-Fi",
        ] {
            assert!(is_eligible_desktop_bridge_interface(lan_or_vlan));
        }

        for forbidden in [
            "SPRT panel",
            "ECVRF juror",
            "DAMP slash",
            "BaoRoot nullifier",
            "18 U.S.C. 2252A",
            "2258A gateway",
            "TreeKEM epoch",
            "6NF tuple",
            "EigenTrust score",
            "CSAE report",
            "NCII media",
            "bLSAG ring",
            "RLN quota",
        ] {
            assert!(desktop_ui_copy_has_forbidden_jargon(forbidden));
        }
        for calm_copy in [
            "Protected by hardware on this PC",
            "Protected by hardware on this Mac",
            "Protected by hardware on this computer",
            "Standard device protection",
            "Oak Street Tool Library under the shade tree",
        ] {
            assert!(!desktop_ui_copy_has_forbidden_jargon(calm_copy));
        }
    }
}
