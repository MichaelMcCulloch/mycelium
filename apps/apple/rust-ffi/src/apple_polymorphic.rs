// SPDX-License-Identifier: AGPL-3.0-or-later
#![allow(unexpected_cfgs)]
#![cfg_attr(not(verus_keep_ghost), forbid(unsafe_code))]
//! Single-AST Private-State Apple Polymorphic Security & FFI Bridge Mealy Machine
//! (`min_ios_major = 16`, `min_macos_major = 13`).
//!
//! Single-AST Dual `Verus` + `Cargo` Verified Production Module:
//! - Deductively verified via Verus (`verus --edition=2024 --crate-type=lib .../apple_polymorphic.rs`)
//! - Compiled directly into `libmycelium_apple_ffi.{a,dylib}` with zero shadow-copy gap.
//!
//! Enforces the Three Universal Machine Laws across the Apple C-FFI boundary:
//! - **Law I (`wf(&self)`)**: Private-field state enforcing OS version floors (`iOS/iPadOS >= 16`,
//!   `macOS >= 13`), FFI buffer ceilings (`QR <= 64 MiB`, `Sonic <= 960,000` samples,
//!   `BLE <= 64 KiB`), and monotonic `(node_gen, nw_path_gen, pump_gen)` watermarks.
//! - **Law II (Quiescent `NWPathMonitor` Fingerprint Absorption & Background L2 Quiescence)**:
//!   Excludes `utun*`, `ipsec*`, `ppp*`, `gif*`, `stf*`, and `lo*` VPN/loopback interfaces;
//!   absorbs duplicate `NWPathMonitor` path snapshots (`fp_new == fp_old ==> 0 AppleNwGenPermit`);
//!   and forbids background L2 scanning without an active discovery impulse
//!   (`!fg_visible && impulse_ms == 0 ==> !l2_scan_active`).
//! - **Law III (Move-Only Linear Capability Permits)**: [`ApplePosturePermit`] and
//!   [`AppleNwGenPermit`] carry private fields and neither `Copy` nor `Clone`, requiring explicit
//!   consumption before opening a sovereign node lifecycle or forwarding a network handover.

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

macro_rules! dual_linear_structs {
    (
        $(
            $(#[$meta:meta])*
            $vis:vis struct $name:ident {
                $( $fvis:vis $fname:ident : $fty:ty ),* $(,)?
            }
        )*
    ) => {
        #[cfg(verus_keep_ghost)]
        verus_ghost_block! {
            $(
                #[derive(PartialEq, Eq)]
                $(#[$meta])*
                $vis struct $name {
                    $( $fvis $fname : $fty ),*
                }
            )*
        }
        $(
            #[cfg(not(verus_keep_ghost))]
            #[derive(PartialEq, Eq, Debug)]
            $(#[$meta])*
            $vis struct $name {
                $( $fvis $fname : $fty ),*
            }
        )*
    };
}

macro_rules! dual_impl_const_verified {
    (
        impl $ty:ident {
            $(
                $(#[$meta:meta])*
                $vis:vis const fn $mname:ident ( $($params:tt)* ) -> ( $ret_name:ident : $ret_ty:ty )
                    requires [ $($req:tt)* ]
                    ensures [ $($ens:tt)+ ]
                $body:block
            )*
        }
    ) => {
        #[cfg(verus_keep_ghost)]
        verus_ghost_block! {
            impl $ty {
                $(
                    $(#[$meta])*
                    $vis fn $mname ( $($params)* ) -> ( $ret_name : $ret_ty )
                        requires $($req)* true,
                        ensures $($ens)+
                    $body
                )*
            }
        }
        #[cfg(not(verus_keep_ghost))]
        impl $ty {
            $(
                #[allow(
                    clippy::manual_range_contains,
                    clippy::manual_clamp,
                    clippy::implicit_saturating_sub,
                    clippy::new_without_default,
                    clippy::too_many_arguments
                )]
                $(#[$meta])*
                $vis const fn $mname ( $($params)* ) -> $ret_ty
                $body
            )*
        }
    };
}

macro_rules! dual_impl_verified {
    (
        impl $ty:ident {
            $(
                $(#[$meta:meta])*
                $vis:vis fn $mname:ident ( $($params:tt)* ) -> ( $ret_name:ident : $ret_ty:ty )
                    requires [ $($req:tt)* ]
                    ensures [ $($ens:tt)+ ]
                $body:block
            )*
        }
    ) => {
        #[cfg(verus_keep_ghost)]
        verus_ghost_block! {
            impl $ty {
                $(
                    $(#[$meta])*
                    $vis fn $mname ( $($params)* ) -> ( $ret_name : $ret_ty )
                        requires $($req)* true,
                        ensures $($ens)+
                    $body
                )*
            }
        }
        #[cfg(not(verus_keep_ghost))]
        impl $ty {
            $(
                #[allow(
                    clippy::manual_range_contains,
                    clippy::manual_clamp,
                    clippy::implicit_saturating_sub,
                    clippy::too_many_arguments
                )]
                $(#[$meta])*
                $vis fn $mname ( $($params)* ) -> $ret_ty
                $body
            )*
        }
    };
}

dual_consts! {
    /// Minimum supported iOS / iPadOS major release (`NavigationStack`, `PhotosPicker`,
    /// `CryptoKit.SecureEnclave`, `DCAppAttestService`).
    pub const APPLE_MIN_IOS_MAJOR: u32 = 16u32;
    /// Minimum supported macOS major release (macOS 13 Ventura: `NavigationSplitView`,
    /// `CryptoKit.SecureEnclave`, Data Protection Keychain).
    pub const APPLE_MIN_MACOS_MAJOR: u32 = 13u32;
    /// iOS 17+ (`PrivacyInfo.xcprivacy` required-reason API enforcement & `AVCaptureRotationCoordinator`).
    pub const APPLE_IOS_PRIVACY_MANIFEST_MAJOR: u32 = 17u32;
    /// macOS 14+ Sonoma privacy manifest enforcement baseline.
    pub const APPLE_MACOS_PRIVACY_MANIFEST_MAJOR: u32 = 14u32;
    /// Mobile (iOS / iPadOS) Argon2id memory parameter in KiB (64 MiB).
    pub const APPLE_MOBILE_ARGON2_MEMORY_KIB: u32 = 65_536u32;
    /// Desktop (macOS) Argon2id memory parameter in KiB (256 MiB).
    pub const APPLE_MACOS_ARGON2_MEMORY_KIB: u32 = 262_144u32;
    /// Apple Argon2id time cost (iterations).
    pub const APPLE_ARGON2_TIME_COST: u32 = 3u32;
    /// Apple Argon2id parallelism (lanes).
    pub const APPLE_ARGON2_LANES: u32 = 4u32;
    /// Minimum Mycelium Argon2id memory floor in KiB (8 MiB).
    pub const ARGON2_MIN_MEMORY_FLOOR_KIB: u32 = 8_192u32;
    /// EigenTrust Missing-Self ceiling (`0.0800` in Q0.32) for Simulator / unattested software nodes.
    pub const MISSING_SELF_CEILING_Q32: u64 = 343_597_383u64;
    /// EigenTrust TrustGate threshold (`0.1500` in Q0.32).
    pub const TAU_TRUSTED_Q32: u64 = 0x2666_6666u64;
    /// Full Q0.32 probability mass (`2^32 = 1.0`).
    pub const Q32_ONE: u64 = 4_294_967_296u64;
    /// Maximum accepted camera Y-luminance plane buffer (`64 MiB`, sufficient for 8K UHD frames).
    pub const MAX_QR_LUMINANCE_BUFFER_BYTES: usize = 67_108_864usize;
    /// Maximum accepted acoustic capture buffer (`10 seconds` at `96 kHz` mono = `960,000` samples).
    pub const MAX_SONIC_CAPTURE_SAMPLES: usize = 960_000usize;
    /// Maximum accepted BLE proximity mesh packet buffer (`64 KiB`).
    pub const MAX_BLE_PACKET_BYTES: usize = 65_536usize;
    /// Hard ceiling on background L2 discovery impulse duration (`60,000 ms`).
    pub const APPLE_MAX_L2_IMPULSE_MS: u64 = 60_000u64;
}

dual_item! {
    /// Apple OS family targeted by the universal SwiftUI client.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    #[cfg_attr(
        not(verus_keep_ghost),
        derive(PartialOrd, Ord, Hash, Serialize, Deserialize)
    )]
    pub enum ApplePlatformFamily {
        /// iPhone (`iOS 16+`, C-FFI code `0`).
        Ios,
        /// iPad (`iPadOS 16+`, C-FFI code `1`).
        IpadOs,
        /// Mac (`macOS 13+`, C-FFI code `2`).
        MacOs,
    }
}

dual_item! {
    /// Polymorphic Apple hardware security tier.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    #[cfg_attr(
        not(verus_keep_ghost),
        derive(PartialOrd, Ord, Hash, Serialize, Deserialize)
    )]
    pub enum AppleSecurityTier {
        /// `< iOS 16` / `< iPadOS 16` / `< macOS 13` — rejected fail-closed (`eigentrust_ceiling_q32 = 0`).
        UnsupportedOs,
        /// Xcode Simulator or Mac VM without Secure Enclave (`Missing-Self` clamped `< TAU_TRUSTED_Q32`).
        SimulatorMissingSelf,
        /// Hardware `CryptoKit.SecureEnclave.P256` non-exportable key without `DCAppAttestService` token.
        SecureEnclaveLocal,
        /// Hardware `CryptoKit.SecureEnclave.P256` + `DCAppAttestService` Apple hardware attestation.
        SecureEnclaveAppAttest,
    }
}

dual_item! {
    /// Polymorphic runtime security profile derived from Apple OS & Secure Enclave capabilities.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    #[cfg_attr(
        not(verus_keep_ghost),
        derive(Serialize, Deserialize),
        serde(rename_all = "camelCase")
    )]
    pub struct AppleSecurityProfile {
        pub platform: ApplePlatformFamily,
        pub os_major: u32,
        pub tier: AppleSecurityTier,
        pub hardware_attested: bool,
        pub eigentrust_ceiling_q32: u64,
        pub requires_this_device_only_keychain: bool,
        pub requires_screenshot_shield_on_recovery: bool,
        pub requires_privacy_manifest_enforcement: bool,
        pub skip_utun_vpn_interfaces: bool,
        pub argon2_memory_kib: u32,
        pub argon2_time_cost: u32,
        pub argon2_lanes: u32,
    }
}

dual_linear_structs! {
    /// Move-only linear hardware posture admission capability minted exclusively when an Apple
    /// device satisfies its platform OS floor (`iOS/iPadOS >= 16`, `macOS >= 13`), Argon2id floor,
    /// `ThisDeviceOnly` Keychain isolation, recovery screenshot shield, VPN exclusion, and
    /// Missing-Self EigenTrust clamping (`< TAU_TRUSTED_Q32` unless physical Secure Enclave).
    pub struct ApplePosturePermit {
        platform: ApplePlatformFamily,
        os_major: u32,
        tier: AppleSecurityTier,
        hardware_attested: bool,
        eigentrust_ceiling_q32: u64,
        node_gen: u64,
        _seal: u8,
    }

    /// Move-only linear `NWPathMonitor` network handover capability minted exclusively when the
    /// non-VPN routable interface fingerprint changes (`fp_new != fp_old`).
    pub struct AppleNwGenPermit {
        node_gen: u64,
        nw_path_gen: u64,
        path_fp: u64,
        _seal: u8,
    }

    /// Single-AST private-field Mealy machine governing the Apple C-FFI bridge (`iOS 16+`,
    /// `iPadOS 16+`, `macOS 13+`).
    pub struct VerifiedAppleBridgeMachine {
        node_gen: u64,
        nw_path_gen: u64,
        pump_gen: u64,
        nw_path_fp: u64,
        active_platform: ApplePlatformFamily,
        active_os_major: u32,
        active_tier: AppleSecurityTier,
        max_qr_bytes: usize,
        max_sonic_samples: usize,
        max_ble_bytes: usize,
        fg_visible: bool,
        impulse_ms: u64,
        l2_scan_active: bool,
    }
}

#[cfg(not(verus_keep_ghost))]
impl Default for VerifiedAppleBridgeMachine {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(verus_keep_ghost)]
verus_ghost_block! {
    pub open spec fn spec_min_apple_os_major(platform: ApplePlatformFamily) -> u32 {
        match platform {
            ApplePlatformFamily::Ios => APPLE_MIN_IOS_MAJOR,
            ApplePlatformFamily::IpadOs => APPLE_MIN_IOS_MAJOR,
            ApplePlatformFamily::MacOs => APPLE_MIN_MACOS_MAJOR,
        }
    }

    pub open spec fn apple_tier_rank_spec(tier: AppleSecurityTier) -> nat {
        match tier {
            AppleSecurityTier::UnsupportedOs => 0nat,
            AppleSecurityTier::SimulatorMissingSelf => 1nat,
            AppleSecurityTier::SecureEnclaveLocal => 2nat,
            AppleSecurityTier::SecureEnclaveAppAttest => 3nat,
        }
    }

    impl ApplePosturePermit {
        pub closed spec fn spec_platform(&self) -> ApplePlatformFamily {
            self.platform
        }

        pub closed spec fn spec_os_major(&self) -> u32 {
            self.os_major
        }

        pub closed spec fn spec_tier(&self) -> AppleSecurityTier {
            self.tier
        }

        pub closed spec fn spec_hardware_attested(&self) -> bool {
            self.hardware_attested
        }

        pub closed spec fn spec_eigentrust_ceiling_q32(&self) -> u64 {
            self.eigentrust_ceiling_q32
        }

        pub closed spec fn spec_node_gen(&self) -> u64 {
            self.node_gen
        }

        pub closed spec fn wf(&self) -> bool {
            &&& self._seal == 1u8
            &&& self.node_gen >= 1u64
            &&& self.os_major >= spec_min_apple_os_major(self.platform)
            &&& self.tier != AppleSecurityTier::UnsupportedOs
            &&& (self.hardware_attested <==> (
                self.tier == AppleSecurityTier::SecureEnclaveLocal
                || self.tier == AppleSecurityTier::SecureEnclaveAppAttest
            ))
            &&& (self.hardware_attested ==> self.eigentrust_ceiling_q32 == Q32_ONE)
            &&& (!self.hardware_attested ==> (
                self.tier == AppleSecurityTier::SimulatorMissingSelf
                && self.eigentrust_ceiling_q32 == MISSING_SELF_CEILING_Q32
                && self.eigentrust_ceiling_q32 < TAU_TRUSTED_Q32
            ))
        }
    }

    impl AppleNwGenPermit {
        pub closed spec fn spec_node_gen(&self) -> u64 {
            self.node_gen
        }

        pub closed spec fn spec_nw_path_gen(&self) -> u64 {
            self.nw_path_gen
        }

        pub closed spec fn spec_path_fp(&self) -> u64 {
            self.path_fp
        }

        pub closed spec fn wf(&self) -> bool {
            &&& self._seal == 1u8
            &&& self.node_gen >= 1u64
            &&& self.nw_path_gen >= 1u64
        }
    }

    impl VerifiedAppleBridgeMachine {
        pub closed spec fn spec_node_gen(&self) -> u64 {
            self.node_gen
        }

        pub closed spec fn spec_nw_path_gen(&self) -> u64 {
            self.nw_path_gen
        }

        pub closed spec fn spec_pump_gen(&self) -> u64 {
            self.pump_gen
        }

        pub closed spec fn spec_nw_path_fp(&self) -> u64 {
            self.nw_path_fp
        }

        pub closed spec fn spec_active_platform(&self) -> ApplePlatformFamily {
            self.active_platform
        }

        pub closed spec fn spec_active_os_major(&self) -> u32 {
            self.active_os_major
        }

        pub closed spec fn spec_active_tier(&self) -> AppleSecurityTier {
            self.active_tier
        }

        pub closed spec fn spec_max_qr_bytes(&self) -> usize {
            self.max_qr_bytes
        }

        pub closed spec fn spec_max_sonic_samples(&self) -> usize {
            self.max_sonic_samples
        }

        pub closed spec fn spec_max_ble_bytes(&self) -> usize {
            self.max_ble_bytes
        }

        pub closed spec fn spec_fg_visible(&self) -> bool {
            self.fg_visible
        }

        pub closed spec fn spec_impulse_ms(&self) -> u64 {
            self.impulse_ms
        }

        pub closed spec fn spec_l2_scan_active(&self) -> bool {
            self.l2_scan_active
        }

        /// Law I & Law II state-machine invariant:
        /// - Admitted nodes (`node_gen > 0`) strictly satisfy `iOS/iPadOS >= 16` and `macOS >= 13`.
        /// - Unadmitted nodes (`node_gen == 0`) hold `UnsupportedOs`, `nw_path_gen == 0`, and `!l2_scan_active`.
        /// - Buffer bounds enforce `QR <= 64 MiB`, `Sonic <= 960,000` samples, `BLE <= 64 KiB`.
        /// - Background L2 quiescence: `!fg_visible && impulse_ms == 0 ==> !l2_scan_active`.
        pub closed spec fn wf(&self) -> bool {
            &&& self.max_qr_bytes == MAX_QR_LUMINANCE_BUFFER_BYTES
            &&& self.max_qr_bytes <= 67_108_864usize
            &&& self.max_sonic_samples == MAX_SONIC_CAPTURE_SAMPLES
            &&& self.max_sonic_samples <= 960_000usize
            &&& self.max_ble_bytes == MAX_BLE_PACKET_BYTES
            &&& self.max_ble_bytes <= 65_536usize
            &&& self.impulse_ms <= APPLE_MAX_L2_IMPULSE_MS
            &&& (self.node_gen == 0u64 ==> (
                self.active_tier == AppleSecurityTier::UnsupportedOs
                && self.nw_path_gen == 0u64
                && !self.l2_scan_active
            ))
            &&& (self.node_gen > 0u64 ==> (
                self.active_tier != AppleSecurityTier::UnsupportedOs
                && self.active_os_major >= spec_min_apple_os_major(self.active_platform)
            ))
            &&& ((!self.fg_visible && self.impulse_ms == 0u64) ==> !self.l2_scan_active)
        }
    }
}

dual_impl_verified! {
    impl ApplePosturePermit {
        /// Consume the move-only posture admission permit to authorize `NodeLifecycleManager::open_dir`.
        #[inline]
        pub fn consume(self) -> (out: (AppleSecurityTier, bool, u64, u64))
            requires [self.wf(),]
            ensures [
                out.0 == self.spec_tier(),
                out.0 != AppleSecurityTier::UnsupportedOs,
                out.1 == self.spec_hardware_attested(),
                out.2 == self.spec_eigentrust_ceiling_q32(),
                out.3 == self.spec_node_gen(),
                out.3 >= 1u64,
                out.1 ==> out.2 == Q32_ONE,
                !out.1 ==> (out.0 == AppleSecurityTier::SimulatorMissingSelf && out.2 < TAU_TRUSTED_Q32),
            ]
        {
            (
                self.tier,
                self.hardware_attested,
                self.eigentrust_ceiling_q32,
                self.node_gen,
            )
        }
    }
}

dual_impl_verified! {
    impl AppleNwGenPermit {
        /// Consume the move-only `NWPathMonitor` generation permit before forwarding a network handover.
        #[inline]
        pub fn consume(self) -> (out: (u64, u64))
            requires [self.wf(),]
            ensures [
                out.0 == self.spec_nw_path_gen(),
                out.0 >= 1u64,
                out.1 == self.spec_path_fp(),
            ]
        {
            (self.nw_path_gen, self.path_fp)
        }
    }
}

dual_impl_const_verified! {
    impl VerifiedAppleBridgeMachine {
        /// Construct a clean-slate [`VerifiedAppleBridgeMachine`] (`node_gen = 0`, `nw_path_gen = 0`,
        /// `pump_gen = 0`, `QR <= 64 MiB`, `Sonic <= 960,000`, `BLE <= 64 KiB`, quiescent L2).
        #[inline] #[must_use]
        pub const fn new() -> (m: Self)
            requires []
            ensures [
                m.wf(),
                m.spec_node_gen() == 0u64,
                m.spec_nw_path_gen() == 0u64,
                m.spec_pump_gen() == 0u64,
                m.spec_nw_path_fp() == 0u64,
                m.spec_max_qr_bytes() == MAX_QR_LUMINANCE_BUFFER_BYTES,
                m.spec_max_sonic_samples() == MAX_SONIC_CAPTURE_SAMPLES,
                m.spec_max_ble_bytes() == MAX_BLE_PACKET_BYTES,
                !m.spec_l2_scan_active(),
            ]
        {
            Self {
                node_gen: 0u64,
                nw_path_gen: 0u64,
                pump_gen: 0u64,
                nw_path_fp: 0u64,
                active_platform: ApplePlatformFamily::Ios,
                active_os_major: 0u32,
                active_tier: AppleSecurityTier::UnsupportedOs,
                max_qr_bytes: MAX_QR_LUMINANCE_BUFFER_BYTES,
                max_sonic_samples: MAX_SONIC_CAPTURE_SAMPLES,
                max_ble_bytes: MAX_BLE_PACKET_BYTES,
                fg_visible: false,
                impulse_ms: 0u64,
                l2_scan_active: false,
            }
        }

        #[inline] #[must_use]
        pub const fn node_gen(&self) -> (g: u64)
            requires [self.wf(),]
            ensures [g == self.spec_node_gen()]
        {
            self.node_gen
        }

        #[inline] #[must_use]
        pub const fn nw_path_gen(&self) -> (g: u64)
            requires [self.wf(),]
            ensures [g == self.spec_nw_path_gen()]
        {
            self.nw_path_gen
        }

        #[inline] #[must_use]
        pub const fn pump_gen(&self) -> (g: u64)
            requires [self.wf(),]
            ensures [g == self.spec_pump_gen()]
        {
            self.pump_gen
        }

        #[inline] #[must_use]
        pub const fn nw_path_fp(&self) -> (fp: u64)
            requires [self.wf(),]
            ensures [fp == self.spec_nw_path_fp()]
        {
            self.nw_path_fp
        }

        #[inline] #[must_use]
        pub const fn fg_visible(&self) -> (fg: bool)
            requires [self.wf(),]
            ensures [fg == self.spec_fg_visible()]
        {
            self.fg_visible
        }

        #[inline] #[must_use]
        pub const fn impulse_ms(&self) -> (ms: u64)
            requires [self.wf(),]
            ensures [ms == self.spec_impulse_ms(), ms <= APPLE_MAX_L2_IMPULSE_MS]
        {
            self.impulse_ms
        }

        #[inline] #[must_use]
        pub const fn l2_scan_active(&self) -> (active: bool)
            requires [self.wf(),]
            ensures [
                active == self.spec_l2_scan_active(),
                (!self.spec_fg_visible() && self.spec_impulse_ms() == 0u64) ==> !active,
            ]
        {
            self.l2_scan_active
        }

        /// Map C-FFI integer tag (`0 = iOS`, `1 = iPadOS`, `2 = macOS`) to [`ApplePlatformFamily`].
        /// Unknown tags fail closed to `Ios` (enforcing the stricter `>= 16` OS major floor).
        #[inline] #[must_use]
        pub const fn platform_from_code(code: u32) -> (platform: ApplePlatformFamily)
            requires []
            ensures [
                code == 0u32 ==> platform == ApplePlatformFamily::Ios,
                code == 1u32 ==> platform == ApplePlatformFamily::IpadOs,
                code == 2u32 ==> platform == ApplePlatformFamily::MacOs,
                (code != 1u32 && code != 2u32) ==> platform == ApplePlatformFamily::Ios,
            ]
        {
            if code == 1u32 {
                ApplePlatformFamily::IpadOs
            } else if code == 2u32 {
                ApplePlatformFamily::MacOs
            } else {
                ApplePlatformFamily::Ios
            }
        }

        /// Return the minimum supported major OS version (`iOS/iPadOS >= 16`, `macOS >= 13`).
        #[inline] #[must_use]
        pub const fn min_os_major(platform: ApplePlatformFamily) -> (min_major: u32)
            requires []
            ensures [
                min_major == spec_min_apple_os_major(platform),
                match platform {
                    ApplePlatformFamily::Ios => min_major == APPLE_MIN_IOS_MAJOR,
                    ApplePlatformFamily::IpadOs => min_major == APPLE_MIN_IOS_MAJOR,
                    ApplePlatformFamily::MacOs => min_major == APPLE_MIN_MACOS_MAJOR,
                },
                min_major >= APPLE_MIN_MACOS_MAJOR,
            ]
        {
            match platform {
                ApplePlatformFamily::Ios => APPLE_MIN_IOS_MAJOR,
                ApplePlatformFamily::IpadOs => APPLE_MIN_IOS_MAJOR,
                ApplePlatformFamily::MacOs => APPLE_MIN_MACOS_MAJOR,
            }
        }

        /// Classify an Apple device (iPhone, iPad, or Mac) into its polymorphic security profile.
        #[inline] #[must_use]
        pub const fn classify_security(
            platform: ApplePlatformFamily,
            os_major: u32,
            is_simulator: bool,
            has_secure_enclave: bool,
            has_app_attest: bool,
        ) -> (profile: AppleSecurityProfile)
            requires []
            ensures [
                profile.platform == platform,
                profile.os_major == os_major,
                os_major < spec_min_apple_os_major(platform) <==> profile.tier == AppleSecurityTier::UnsupportedOs,
                os_major < spec_min_apple_os_major(platform) ==> (
                    profile.tier == AppleSecurityTier::UnsupportedOs
                    && !profile.hardware_attested
                    && profile.eigentrust_ceiling_q32 == 0u64
                ),
                (os_major >= spec_min_apple_os_major(platform)
                    && !is_simulator
                    && has_secure_enclave
                    && has_app_attest) <==> (
                    profile.tier == AppleSecurityTier::SecureEnclaveAppAttest
                ),
                (os_major >= spec_min_apple_os_major(platform)
                    && !is_simulator
                    && has_secure_enclave
                    && !has_app_attest) <==> (
                    profile.tier == AppleSecurityTier::SecureEnclaveLocal
                ),
                (os_major >= spec_min_apple_os_major(platform)
                    && (is_simulator || !has_secure_enclave)) <==> (
                    profile.tier == AppleSecurityTier::SimulatorMissingSelf
                ),
                profile.tier == AppleSecurityTier::SecureEnclaveAppAttest ==> (
                    profile.hardware_attested && profile.eigentrust_ceiling_q32 == Q32_ONE
                ),
                profile.tier == AppleSecurityTier::SecureEnclaveLocal ==> (
                    profile.hardware_attested && profile.eigentrust_ceiling_q32 == Q32_ONE
                ),
                profile.tier == AppleSecurityTier::SimulatorMissingSelf ==> (
                    !profile.hardware_attested
                    && profile.eigentrust_ceiling_q32 == MISSING_SELF_CEILING_Q32
                    && profile.eigentrust_ceiling_q32 < TAU_TRUSTED_Q32
                ),
                profile.requires_this_device_only_keychain,
                profile.requires_screenshot_shield_on_recovery,
                profile.skip_utun_vpn_interfaces,
                profile.argon2_memory_kib == (match platform {
                    ApplePlatformFamily::MacOs => APPLE_MACOS_ARGON2_MEMORY_KIB,
                    ApplePlatformFamily::Ios => APPLE_MOBILE_ARGON2_MEMORY_KIB,
                    ApplePlatformFamily::IpadOs => APPLE_MOBILE_ARGON2_MEMORY_KIB,
                }),
                profile.argon2_memory_kib >= ARGON2_MIN_MEMORY_FLOOR_KIB,
                profile.argon2_time_cost == APPLE_ARGON2_TIME_COST,
                profile.argon2_lanes == APPLE_ARGON2_LANES,
            ]
        {
            let min_major = Self::min_os_major(platform);
            let (tier, hardware_attested, eigentrust_ceiling_q32) = if os_major < min_major {
                (AppleSecurityTier::UnsupportedOs, false, 0u64)
            } else if is_simulator || !has_secure_enclave {
                (
                    AppleSecurityTier::SimulatorMissingSelf,
                    false,
                    MISSING_SELF_CEILING_Q32,
                )
            } else if has_app_attest {
                (AppleSecurityTier::SecureEnclaveAppAttest, true, Q32_ONE)
            } else {
                (AppleSecurityTier::SecureEnclaveLocal, true, Q32_ONE)
            };

            let argon2_memory_kib = match platform {
                ApplePlatformFamily::MacOs => APPLE_MACOS_ARGON2_MEMORY_KIB,
                ApplePlatformFamily::Ios => APPLE_MOBILE_ARGON2_MEMORY_KIB,
                ApplePlatformFamily::IpadOs => APPLE_MOBILE_ARGON2_MEMORY_KIB,
            };

            let requires_privacy_manifest_enforcement = match platform {
                ApplePlatformFamily::Ios => os_major >= APPLE_IOS_PRIVACY_MANIFEST_MAJOR,
                ApplePlatformFamily::IpadOs => os_major >= APPLE_IOS_PRIVACY_MANIFEST_MAJOR,
                ApplePlatformFamily::MacOs => os_major >= APPLE_MACOS_PRIVACY_MANIFEST_MAJOR,
            };

            AppleSecurityProfile {
                platform,
                os_major,
                tier,
                hardware_attested,
                eigentrust_ceiling_q32,
                requires_this_device_only_keychain: true,
                requires_screenshot_shield_on_recovery: true,
                requires_privacy_manifest_enforcement,
                skip_utun_vpn_interfaces: true,
                argon2_memory_kib,
                argon2_time_cost: APPLE_ARGON2_TIME_COST,
                argon2_lanes: APPLE_ARGON2_LANES,
            }
        }

        /// Apple BSD interface prefix exclusion gate skipping VPN tunnels (`utun*`, `ipsec*`, `ppp*`),
        /// IPv6-in-IPv4 tunnels (`gif*`, `stf*`), and loopback (`lo*`).
        #[inline] #[must_use]
        pub const fn is_vpn_or_loopback_prefix(
            b0: u8,
            b1: u8,
            b2: u8,
            b3: u8,
            name_len: usize,
        ) -> (skip: bool)
            requires []
            ensures [
                skip == (
                    name_len == 0usize
                    || (name_len >= 4usize && b0 == 117u8 && b1 == 116u8 && b2 == 117u8 && b3 == 110u8)
                    || (name_len >= 4usize && b0 == 105u8 && b1 == 112u8 && b2 == 115u8 && b3 == 101u8)
                    || (name_len >= 3usize && b0 == 112u8 && b1 == 112u8 && b2 == 112u8)
                    || (name_len >= 2usize && b0 == 108u8 && b1 == 111u8)
                    || (name_len >= 3usize && b0 == 103u8 && b1 == 105u8 && b2 == 102u8)
                    || (name_len >= 3usize && b0 == 115u8 && b1 == 116u8 && b2 == 102u8)
                ),
            ]
        {
            name_len == 0usize
                || (name_len >= 4usize && b0 == 117u8 && b1 == 116u8 && b2 == 117u8 && b3 == 110u8)
                || (name_len >= 4usize && b0 == 105u8 && b1 == 112u8 && b2 == 115u8 && b3 == 101u8)
                || (name_len >= 3usize && b0 == 112u8 && b1 == 112u8 && b2 == 112u8)
                || (name_len >= 2usize && b0 == 108u8 && b1 == 111u8)
                || (name_len >= 3usize && b0 == 103u8 && b1 == 105u8 && b2 == 102u8)
                || (name_len >= 3usize && b0 == 115u8 && b1 == 116u8 && b2 == 102u8)
        }

        /// Law I QR Y-luminance buffer ceiling (`1..=64 MiB`) and overflow-free stride admission check.
        #[inline] #[must_use]
        pub const fn check_qr_luminance_bounds(
            &self,
            buffer_len: usize,
            width: usize,
            height: usize,
            row_stride: usize,
        ) -> (ok: bool)
            requires [self.wf(),]
            ensures [
                ok == (
                    buffer_len >= 1usize
                    && buffer_len <= self.spec_max_qr_bytes()
                    && width >= 1usize
                    && height >= 1usize
                    && row_stride >= width
                    && width <= buffer_len
                    && (height == 1usize || (height - 1usize) <= (buffer_len - width) / (row_stride as int))
                ),
                ok ==> buffer_len <= MAX_QR_LUMINANCE_BUFFER_BYTES,
            ]
        {
            if buffer_len == 0usize
                || buffer_len > self.max_qr_bytes
                || width == 0usize
                || height == 0usize
                || row_stride < width
                || width > buffer_len
            {
                false
            } else if height == 1usize {
                true
            } else {
                height - 1usize <= (buffer_len - width) / row_stride
            }
        }

        /// Law I Sonic capture sample ceiling (`1..=960,000` samples, non-zero `sample_rate_hz`).
        #[inline] #[must_use]
        pub const fn check_sonic_sample_bounds(
            &self,
            sample_count: usize,
            sample_rate_hz: u32,
        ) -> (ok: bool)
            requires [self.wf(),]
            ensures [
                ok == (
                    sample_count >= 1usize
                    && sample_count <= self.spec_max_sonic_samples()
                    && sample_rate_hz > 0u32
                ),
                ok ==> sample_count <= MAX_SONIC_CAPTURE_SAMPLES,
            ]
        {
            sample_count >= 1usize
                && sample_count <= self.max_sonic_samples
                && sample_rate_hz > 0u32
        }

        /// Law I BLE proximity packet ceiling (`0..=64 KiB`).
        #[inline] #[must_use]
        pub const fn check_ble_packet_bounds(&self, packet_len: usize) -> (ok: bool)
            requires [self.wf(),]
            ensures [
                ok == (packet_len <= self.spec_max_ble_bytes()),
                ok ==> packet_len <= MAX_BLE_PACKET_BYTES,
            ]
        {
            packet_len <= self.max_ble_bytes
        }
    }
}

dual_impl_verified! {
    impl VerifiedAppleBridgeMachine {
        /// Evaluate OS floor & hardware attestation posture, monotonically advancing `(node_gen, pump_gen)`
        /// and minting a move-only [`ApplePosturePermit`] iff the platform security floor holds.
        #[inline]
        pub fn admit_posture(
            &mut self,
            platform: ApplePlatformFamily,
            os_major: u32,
            is_simulator: bool,
            has_secure_enclave: bool,
            has_app_attest: bool,
        ) -> (out: (AppleSecurityProfile, Option<ApplePosturePermit>))
            requires [old(self).wf(),]
            ensures [
                final(self).wf(),
                final(self).spec_node_gen() >= old(self).spec_node_gen(),
                final(self).spec_nw_path_gen() == old(self).spec_nw_path_gen(),
                final(self).spec_pump_gen() >= old(self).spec_pump_gen(),
                os_major < spec_min_apple_os_major(platform) <==> out.0.tier == AppleSecurityTier::UnsupportedOs,
                os_major < spec_min_apple_os_major(platform) ==> (
                    out.0.tier == AppleSecurityTier::UnsupportedOs
                    && !out.0.hardware_attested
                    && out.0.eigentrust_ceiling_q32 == 0u64
                    && out.1.is_none()
                    && final(self).spec_node_gen() == old(self).spec_node_gen()
                ),
                (os_major >= spec_min_apple_os_major(platform)
                    && !is_simulator
                    && has_secure_enclave
                    && has_app_attest) <==> out.0.tier == AppleSecurityTier::SecureEnclaveAppAttest,
                (os_major >= spec_min_apple_os_major(platform)
                    && !is_simulator
                    && has_secure_enclave
                    && !has_app_attest) <==> out.0.tier == AppleSecurityTier::SecureEnclaveLocal,
                (os_major >= spec_min_apple_os_major(platform)
                    && (is_simulator || !has_secure_enclave)) <==> out.0.tier == AppleSecurityTier::SimulatorMissingSelf,
                (out.0.tier == AppleSecurityTier::SecureEnclaveAppAttest
                    || out.0.tier == AppleSecurityTier::SecureEnclaveLocal) ==> (
                    out.0.hardware_attested && out.0.eigentrust_ceiling_q32 == Q32_ONE
                ),
                out.0.tier == AppleSecurityTier::SimulatorMissingSelf ==> (
                    !out.0.hardware_attested
                    && out.0.eigentrust_ceiling_q32 == MISSING_SELF_CEILING_Q32
                    && out.0.eigentrust_ceiling_q32 < TAU_TRUSTED_Q32
                ),
                (os_major >= spec_min_apple_os_major(platform) && old(self).spec_node_gen() < u64::MAX) ==> (
                    out.1.is_some()
                    && out.1.unwrap().wf()
                    && out.1.unwrap().spec_tier() == out.0.tier
                    && out.1.unwrap().spec_hardware_attested() == out.0.hardware_attested
                    && out.1.unwrap().spec_eigentrust_ceiling_q32() == out.0.eigentrust_ceiling_q32
                    && out.1.unwrap().spec_node_gen() == final(self).spec_node_gen()
                    && final(self).spec_node_gen() == old(self).spec_node_gen() + 1u64
                    && (old(self).spec_pump_gen() < u64::MAX ==> final(self).spec_pump_gen() == old(self).spec_pump_gen() + 1u64)
                ),
                out.1.is_some() ==> (
                    out.1.unwrap().wf()
                    && os_major >= spec_min_apple_os_major(platform)
                    && out.0.tier != AppleSecurityTier::UnsupportedOs
                ),
            ]
        {
            let profile = Self::classify_security(
                platform,
                os_major,
                is_simulator,
                has_secure_enclave,
                has_app_attest,
            );
            let min_major = Self::min_os_major(platform);
            if os_major < min_major || self.node_gen == u64::MAX {
                (profile, None)
            } else {
                self.node_gen += 1u64;
                if self.pump_gen < u64::MAX {
                    self.pump_gen += 1u64;
                }
                self.nw_path_fp = 0u64;
                self.active_platform = platform;
                self.active_os_major = os_major;
                self.active_tier = profile.tier;
                let permit = ApplePosturePermit {
                    platform,
                    os_major,
                    tier: profile.tier,
                    hardware_attested: profile.hardware_attested,
                    eigentrust_ceiling_q32: profile.eigentrust_ceiling_q32,
                    node_gen: self.node_gen,
                    _seal: 1u8,
                };
                (profile, Some(permit))
            }
        }

        /// Monotonically advance `pump_gen` across runtime swaps (`account_create` / `account_recover` / `account_backup_import`).
        #[inline]
        pub fn advance_pump_gen(&mut self) -> (next_gen: u64)
            requires [old(self).wf(),]
            ensures [
                final(self).wf(),
                next_gen == final(self).spec_pump_gen(),
                final(self).spec_pump_gen() >= old(self).spec_pump_gen(),
                old(self).spec_pump_gen() < u64::MAX ==> final(self).spec_pump_gen() == old(self).spec_pump_gen() + 1u64,
                final(self).spec_node_gen() == old(self).spec_node_gen(),
                final(self).spec_nw_path_gen() == old(self).spec_nw_path_gen(),
            ]
        {
            if self.pump_gen < u64::MAX {
                self.pump_gen += 1u64;
            }
            self.pump_gen
        }

        /// Seed the baseline `NWPathMonitor` fingerprint on initial boot without triggering a handover rebind.
        #[inline]
        pub fn seed_nw_path(&mut self, fp_boot: u64) -> (seeded: bool)
            requires [old(self).wf(),]
            ensures [
                final(self).wf(),
                seeded == (old(self).spec_node_gen() > 0u64),
                old(self).spec_node_gen() > 0u64 ==> final(self).spec_nw_path_fp() == fp_boot,
                final(self).spec_node_gen() == old(self).spec_node_gen(),
                final(self).spec_nw_path_gen() == old(self).spec_nw_path_gen(),
                final(self).spec_pump_gen() == old(self).spec_pump_gen(),
            ]
        {
            if self.node_gen > 0u64 {
                self.nw_path_fp = fp_boot;
                true
            } else {
                false
            }
        }

        /// Law II Quiescent `NWPathMonitor` Fingerprint Absorption:
        /// - When `fp_new == fp_old`, mints **`0` [`AppleNwGenPermit`]s** (`None`), preventing redundant socket rebinds.
        /// - When `node_gen > 0 && fp_new != fp_old`, advances `nw_path_gen` monotonically and mints one [`AppleNwGenPermit`].
        #[inline]
        pub fn step_nw_path(&mut self, fp_new: u64) -> (permit: Option<AppleNwGenPermit>)
            requires [old(self).wf(),]
            ensures [
                final(self).wf(),
                final(self).spec_node_gen() == old(self).spec_node_gen(),
                final(self).spec_nw_path_gen() >= old(self).spec_nw_path_gen(),
                final(self).spec_pump_gen() == old(self).spec_pump_gen(),
                fp_new == old(self).spec_nw_path_fp() ==> (
                    permit.is_none()
                    && final(self).spec_nw_path_gen() == old(self).spec_nw_path_gen()
                    && final(self).spec_nw_path_fp() == old(self).spec_nw_path_fp()
                ),
                (old(self).spec_node_gen() == 0u64 || old(self).spec_nw_path_gen() == u64::MAX) ==> permit.is_none(),
                (old(self).spec_node_gen() > 0u64
                    && fp_new != old(self).spec_nw_path_fp()
                    && old(self).spec_nw_path_gen() < u64::MAX) ==> (
                    permit.is_some()
                    && permit.unwrap().wf()
                    && permit.unwrap().spec_nw_path_gen() == final(self).spec_nw_path_gen()
                    && permit.unwrap().spec_path_fp() == fp_new
                    && final(self).spec_nw_path_gen() == old(self).spec_nw_path_gen() + 1u64
                    && final(self).spec_nw_path_fp() == fp_new
                ),
                permit.is_some() ==> (
                    permit.unwrap().wf()
                    && fp_new != old(self).spec_nw_path_fp()
                    && old(self).spec_node_gen() > 0u64
                    && final(self).spec_nw_path_gen() == old(self).spec_nw_path_gen() + 1u64
                ),
            ]
        {
            if self.node_gen == 0u64 || fp_new == self.nw_path_fp || self.nw_path_gen == u64::MAX {
                None
            } else {
                self.nw_path_gen += 1u64;
                self.nw_path_fp = fp_new;
                Some(AppleNwGenPermit {
                    node_gen: self.node_gen,
                    nw_path_gen: self.nw_path_gen,
                    path_fp: fp_new,
                    _seal: 1u8,
                })
            }
        }

        /// Law II Background L2 Scan Quiescence transition:
        /// Updates `(fg_visible, impulse_ms)` (clamped to `<= 60,000 ms`) and enforces
        /// `!fg_visible && impulse_ms == 0 ==> !l2_scan_active`.
        #[inline]
        pub fn step_l2_visibility(
            &mut self,
            fg_visible: bool,
            requested_impulse_ms: u64,
            scan_requested: bool,
        ) -> (scan_active: bool)
            requires [old(self).wf(),]
            ensures [
                final(self).wf(),
                final(self).spec_node_gen() == old(self).spec_node_gen(),
                final(self).spec_nw_path_gen() == old(self).spec_nw_path_gen(),
                final(self).spec_pump_gen() == old(self).spec_pump_gen(),
                final(self).spec_fg_visible() == fg_visible,
                final(self).spec_impulse_ms() <= APPLE_MAX_L2_IMPULSE_MS,
                requested_impulse_ms <= APPLE_MAX_L2_IMPULSE_MS ==> final(self).spec_impulse_ms() == requested_impulse_ms,
                scan_active == final(self).spec_l2_scan_active(),
                scan_active == (old(self).spec_node_gen() > 0u64 && (fg_visible || requested_impulse_ms > 0u64) && scan_requested),
                (!fg_visible && requested_impulse_ms == 0u64) ==> (
                    !scan_active
                    && !final(self).spec_l2_scan_active()
                    && final(self).spec_impulse_ms() == 0u64
                ),
                old(self).spec_node_gen() == 0u64 ==> !scan_active,
            ]
        {
            let clamped = if requested_impulse_ms > APPLE_MAX_L2_IMPULSE_MS {
                APPLE_MAX_L2_IMPULSE_MS
            } else {
                requested_impulse_ms
            };
            self.fg_visible = fg_visible;
            self.impulse_ms = clamped;
            let allow = self.node_gen > 0u64 && (fg_visible || clamped > 0u64) && scan_requested;
            self.l2_scan_active = allow;
            allow
        }

        /// Decay the L2 discovery impulse window by `elapsed_ms`, halting background L2 scanning
        /// immediately upon reaching `0 ms` while backgrounded.
        #[inline]
        pub fn decay_l2_impulse(&mut self, elapsed_ms: u64) -> (scan_active: bool)
            requires [old(self).wf(),]
            ensures [
                final(self).wf(),
                final(self).spec_node_gen() == old(self).spec_node_gen(),
                final(self).spec_nw_path_gen() == old(self).spec_nw_path_gen(),
                final(self).spec_pump_gen() == old(self).spec_pump_gen(),
                final(self).spec_fg_visible() == old(self).spec_fg_visible(),
                final(self).spec_impulse_ms() <= old(self).spec_impulse_ms(),
                elapsed_ms >= old(self).spec_impulse_ms() ==> final(self).spec_impulse_ms() == 0u64,
                (old(self).spec_impulse_ms() > 0u64 && elapsed_ms > 0u64)
                    ==> final(self).spec_impulse_ms() < old(self).spec_impulse_ms(),
                scan_active == final(self).spec_l2_scan_active(),
                (!final(self).spec_fg_visible() && final(self).spec_impulse_ms() == 0u64) ==> !scan_active,
            ]
        {
            if elapsed_ms >= self.impulse_ms {
                self.impulse_ms = 0u64;
            } else {
                self.impulse_ms -= elapsed_ms;
            }
            if !self.fg_visible && self.impulse_ms == 0u64 {
                self.l2_scan_active = false;
            }
            self.l2_scan_active
        }
    }
}

/// Evaluate whether an Apple BSD network interface name (e.g., `"en0"`, `"utun4"`, `"lo0"`)
/// is a routable non-VPN physical/Wi-Fi/cellular interface eligible for mesh endpoint advertisement.
#[must_use]
pub fn is_eligible_apple_mesh_interface(iface_name: &str) -> bool {
    let trimmed = iface_name.trim();
    let bytes = trimmed.as_bytes();
    let b0 = bytes.first().copied().unwrap_or(0);
    let b1 = bytes.get(1).copied().unwrap_or(0);
    let b2 = bytes.get(2).copied().unwrap_or(0);
    let b3 = bytes.get(3).copied().unwrap_or(0);
    !VerifiedAppleBridgeMachine::is_vpn_or_loopback_prefix(b0, b1, b2, b3, bytes.len())
}

#[cfg(verus_keep_ghost)]
verus! {

/// Theorem 1 (Law I & Law III — OS Floor Fail-Closed & Linear `ApplePosturePermit` Soundness):
/// Devices below `iOS/iPadOS 16` or `macOS 13` never obtain an [`ApplePosturePermit`], while
/// Simulator / software-only targets are strictly clamped below `TAU_TRUSTED_Q32`.
pub fn theorem_apple_os_floor_and_posture_permit_soundness(
    platform: ApplePlatformFamily,
    os_major: u32,
    is_simulator: bool,
    has_secure_enclave: bool,
    has_app_attest: bool,
)
    ensures
        MISSING_SELF_CEILING_Q32 < TAU_TRUSTED_Q32,
{
    let mut m = VerifiedAppleBridgeMachine::new();
    let (p, permit_opt) = m.admit_posture(
        platform,
        os_major,
        is_simulator,
        has_secure_enclave,
        has_app_attest,
    );
    let min_major = VerifiedAppleBridgeMachine::min_os_major(platform);
    assert(343_597_383u64 < 0x2666_6666u64);
    assert(os_major < min_major <==> p.tier == AppleSecurityTier::UnsupportedOs);
    assert(os_major < min_major ==> (
        permit_opt.is_none()
        && !p.hardware_attested
        && p.eigentrust_ceiling_q32 == 0u64
        && m.spec_node_gen() == 0u64
    ));
    assert((is_simulator || !has_secure_enclave) ==> (
        !p.hardware_attested
        && p.eigentrust_ceiling_q32 <= MISSING_SELF_CEILING_Q32
        && p.eigentrust_ceiling_q32 < TAU_TRUSTED_Q32
    ));
    assert(p.hardware_attested <==> p.eigentrust_ceiling_q32 == Q32_ONE);
    if let Some(permit) = permit_opt {
        let (tier, hw, ceil, ng) = permit.consume();
        assert(tier == p.tier && tier != AppleSecurityTier::UnsupportedOs);
        assert(hw == p.hardware_attested);
        assert(ceil == p.eigentrust_ceiling_q32);
        assert(ng == 1u64);
    }
}

/// Theorem 2 (Tier Dominance, Monotonicity & Mandatory Argon2id / Keychain Hardening):
/// `SecureEnclaveAppAttest > SecureEnclaveLocal > SimulatorMissingSelf > UnsupportedOs`
/// with monotonic OS progression and platform Argon2id security floors (`64 MiB` mobile, `256 MiB` macOS).
pub fn theorem_apple_tier_dominance_and_argon2_hardening(
    platform: ApplePlatformFamily,
    os1: u32,
    os2: u32,
    is_simulator: bool,
    has_secure_enclave: bool,
    has_app_attest: bool,
) {
    assert(343_597_383u64 < 4_294_967_296u64);
    assert(262_144u32 >= 65_536u32);
    let min_major = VerifiedAppleBridgeMachine::min_os_major(platform);
    if os1 >= min_major {
        let sim = VerifiedAppleBridgeMachine::classify_security(platform, os1, true, true, true);
        let se_local = VerifiedAppleBridgeMachine::classify_security(platform, os1, false, true, false);
        let se_attest = VerifiedAppleBridgeMachine::classify_security(platform, os1, false, true, true);
        assert(apple_tier_rank_spec(sim.tier) < apple_tier_rank_spec(se_local.tier));
        assert(apple_tier_rank_spec(se_local.tier) < apple_tier_rank_spec(se_attest.tier));
        assert(sim.eigentrust_ceiling_q32 < se_local.eigentrust_ceiling_q32);
        assert(se_local.eigentrust_ceiling_q32 == se_attest.eigentrust_ceiling_q32);
    }
    if os1 <= os2 {
        let p1 = VerifiedAppleBridgeMachine::classify_security(
            platform,
            os1,
            is_simulator,
            has_secure_enclave,
            has_app_attest,
        );
        let p2 = VerifiedAppleBridgeMachine::classify_security(
            platform,
            os2,
            is_simulator,
            has_secure_enclave,
            has_app_attest,
        );
        assert(apple_tier_rank_spec(p1.tier) <= apple_tier_rank_spec(p2.tier));
        assert(p1.eigentrust_ceiling_q32 <= p2.eigentrust_ceiling_q32);
        assert(p1.requires_this_device_only_keychain);
        assert(p1.requires_screenshot_shield_on_recovery);
        assert(p1.skip_utun_vpn_interfaces);
        assert(p1.argon2_memory_kib >= APPLE_MOBILE_ARGON2_MEMORY_KIB);
    }
}

/// Theorem 3 (Law II — Universal `NWPathMonitor` Quiescent Fingerprint Absorption & VPN Exclusion):
/// For ALL prior fingerprints `fp_old` and incoming fingerprints `fp_new`:
/// - `fp_new == fp_old` mints **`0` [`AppleNwGenPermit`]s** (`None`) and leaves `nw_path_gen` unchanged;
/// - `fp_new != fp_old` mints `1` valid [`AppleNwGenPermit`] and advances `nw_path_gen` strictly by `1`;
/// - `utun0`, `ipsec0`, `ppp0`, `lo0`, `gif0`, and `stf0` are always skipped while `en0` and `pdp_ip0` pass.
pub fn theorem_apple_nw_path_quiescence_and_vpn_exclusion(fp_old: u64, fp_new: u64) {
    let skip_utun = VerifiedAppleBridgeMachine::is_vpn_or_loopback_prefix(117u8, 116u8, 117u8, 110u8, 5usize);
    let skip_ipsec = VerifiedAppleBridgeMachine::is_vpn_or_loopback_prefix(105u8, 112u8, 115u8, 101u8, 6usize);
    let skip_ppp = VerifiedAppleBridgeMachine::is_vpn_or_loopback_prefix(112u8, 112u8, 112u8, 48u8, 4usize);
    let skip_lo = VerifiedAppleBridgeMachine::is_vpn_or_loopback_prefix(108u8, 111u8, 48u8, 0u8, 3usize);
    let skip_gif = VerifiedAppleBridgeMachine::is_vpn_or_loopback_prefix(103u8, 105u8, 102u8, 48u8, 4usize);
    let skip_stf = VerifiedAppleBridgeMachine::is_vpn_or_loopback_prefix(115u8, 116u8, 102u8, 48u8, 4usize);
    let skip_en0 = VerifiedAppleBridgeMachine::is_vpn_or_loopback_prefix(101u8, 110u8, 48u8, 0u8, 3usize);
    let skip_pdp = VerifiedAppleBridgeMachine::is_vpn_or_loopback_prefix(112u8, 100u8, 112u8, 95u8, 7usize);
    assert(skip_utun && skip_ipsec && skip_ppp && skip_lo && skip_gif && skip_stf);
    assert(!skip_en0 && !skip_pdp);

    let mut m = VerifiedAppleBridgeMachine::new();
    let (_, p_opt) = m.admit_posture(ApplePlatformFamily::Ios, 18u32, false, true, true);
    assert(p_opt.is_some());
    let _ = m.seed_nw_path(fp_old);
    assert(m.spec_nw_path_fp() == fp_old);
    let nw_opt = m.step_nw_path(fp_new);
    if fp_new == fp_old {
        assert(nw_opt.is_none());
        assert(m.spec_nw_path_gen() == 0u64);
    } else {
        assert(nw_opt.is_some());
        let (nw_g, nw_f) = nw_opt.unwrap().consume();
        assert(nw_g == 1u64 && nw_f == fp_new);
        assert(m.spec_nw_path_gen() == 1u64);
    }
}

/// Theorem 4 (Law II — Universal Background L2 Scan Quiescence):
/// For all `(fg_visible, impulse_ms, scan_requested, elapsed_ms)`, `!fg_visible && impulse_ms == 0`
/// yields `0` background L2 scan activity.
pub fn theorem_apple_background_l2_quiescence(
    fg_visible: bool,
    impulse_ms: u64,
    scan_requested: bool,
    elapsed_ms: u64,
) {
    let mut m = VerifiedAppleBridgeMachine::new();
    let _ = m.admit_posture(ApplePlatformFamily::MacOs, 14u32, false, true, false);
    let active1 = m.step_l2_visibility(fg_visible, impulse_ms, scan_requested);
    if !fg_visible && impulse_ms == 0u64 {
        assert(!active1 && !m.spec_l2_scan_active());
    }
    let active2 = m.decay_l2_impulse(elapsed_ms);
    assert((!m.spec_fg_visible() && m.spec_impulse_ms() == 0u64) ==> (!active2 && !m.spec_l2_scan_active()));
    assert(m.wf());
}

/// Theorem 5 (Law I, II & III — End-to-End Mealy Closure Non-Vacuity Witness):
/// Proves by executable trace that [`VerifiedAppleBridgeMachine`] rejects `< iOS 16`, admits
/// `iOS 18` with a linear [`ApplePosturePermit`], absorbs duplicate `fp_new == fp_old` snapshots
/// with `0` [`AppleNwGenPermit`]s, mints and consumes an [`AppleNwGenPermit`] on genuine Wi-Fi ->
/// Cellular handover, enforces `QR <= 64 MiB` / `Sonic <= 960,000` / `BLE <= 64 KiB`, and decays
/// background L2 scan impulse strictly to `0`.
pub fn witness_verified_apple_bridge_machine_closure()
{
    let mut m = VerifiedAppleBridgeMachine::new();
    assert(m.wf());
    let over_qr: usize = 67_108_865usize;
    let over_sonic: usize = 960_001usize;
    let over_ble: usize = 65_537usize;
    let deny_qr = m.check_qr_luminance_bounds(over_qr, 640usize, 480usize, 640usize);
    let ok_qr = m.check_qr_luminance_bounds(307_200usize, 640usize, 480usize, 640usize);
    let deny_sonic = m.check_sonic_sample_bounds(over_sonic, 48_000u32);
    let ok_sonic = m.check_sonic_sample_bounds(48_000usize, 48_000u32);
    let deny_ble = m.check_ble_packet_bounds(over_ble);
    let ok_ble = m.check_ble_packet_bounds(MAX_BLE_PACKET_BYTES);
    assert(!deny_qr && ok_qr && !deny_sonic && ok_sonic && !deny_ble && ok_ble);

    // 1. Unsupported iOS 15 (< 16) fails closed with 0 posture permits and node_gen == 0.
    let (denied_prof, denied_permit) = m.admit_posture(ApplePlatformFamily::Ios, 15u32, false, true, true);
    assert(denied_prof.tier == AppleSecurityTier::UnsupportedOs);
    assert(denied_permit.is_none());
    let ng0 = m.node_gen();
    assert(ng0 == 0u64);

    // 2. Supported iPhone iOS 18 with Secure Enclave + App Attest mints linear ApplePosturePermit.
    let (ok_prof, ok_permit_opt) = m.admit_posture(ApplePlatformFamily::Ios, 18u32, false, true, true);
    assert(ok_prof.tier == AppleSecurityTier::SecureEnclaveAppAttest);
    assert(ok_permit_opt.is_some());
    let posture_permit = ok_permit_opt.unwrap();
    let (consumed_tier, consumed_hw, consumed_ceil, consumed_gen) = posture_permit.consume();
    assert(consumed_tier == AppleSecurityTier::SecureEnclaveAppAttest);
    assert(consumed_hw);
    assert(consumed_ceil == Q32_ONE);
    assert(consumed_gen == 1u64);

    // 3. Seed boot NWPath fingerprint -> duplicate fp_new == fp_old mints 0 AppleNwGenPermits!
    let seeded = m.seed_nw_path(0xABCD_1234u64);
    assert(seeded);
    let dup = m.step_nw_path(0xABCD_1234u64);
    assert(dup.is_none());
    let nwg0 = m.nw_path_gen();
    assert(nwg0 == 0u64);

    // 4. Genuine path handover (fp_new != fp_old) mints exactly 1 linear AppleNwGenPermit.
    let handover_opt = m.step_nw_path(0xBEEF_5678u64);
    assert(handover_opt.is_some());
    let nw_permit = handover_opt.unwrap();
    let (nw_gen, nw_fp) = nw_permit.consume();
    assert(nw_gen == 1u64);
    assert(nw_fp == 0xBEEF_5678u64);
    let dup2 = m.step_nw_path(0xBEEF_5678u64);
    assert(dup2.is_none());

    // 5. Law II Background L2 Quiescence: backgrounded with 0 impulse -> 0 L2 scan!
    let bg_idle = m.step_l2_visibility(false, 0u64, true);
    let scan_idle = m.l2_scan_active();
    assert(!bg_idle && !scan_idle);
    let bg_imp = m.step_l2_visibility(false, 15_000u64, true);
    let decayed = m.decay_l2_impulse(15_000u64);
    let scan_after = m.l2_scan_active();
    assert(bg_imp && !decayed && !scan_after);

    let p_gen = m.advance_pump_gen();
    assert(p_gen >= 2u64);
    assert(m.wf());
}

} // verus!

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ios_below_16_and_macos_below_13_fail_closed_with_zero_posture_permits() {
        let mut machine = VerifiedAppleBridgeMachine::new();
        for ios_ver in [0, 12, 14, 15] {
            let (p, permit) =
                machine.admit_posture(ApplePlatformFamily::Ios, ios_ver, false, true, true);
            assert_eq!(p.tier, AppleSecurityTier::UnsupportedOs);
            assert!(!p.hardware_attested);
            assert_eq!(p.eigentrust_ceiling_q32, 0);
            assert!(permit.is_none());
            assert_eq!(machine.node_gen(), 0);
        }
        for ipados_ver in [0, 13, 15] {
            let (p, permit) =
                machine.admit_posture(ApplePlatformFamily::IpadOs, ipados_ver, false, true, true);
            assert_eq!(p.tier, AppleSecurityTier::UnsupportedOs);
            assert_eq!(p.eigentrust_ceiling_q32, 0);
            assert!(permit.is_none());
        }
        for macos_ver in [0, 10, 11, 12] {
            let (p, permit) =
                machine.admit_posture(ApplePlatformFamily::MacOs, macos_ver, false, true, true);
            assert_eq!(p.tier, AppleSecurityTier::UnsupportedOs);
            assert!(!p.hardware_attested);
            assert_eq!(p.eigentrust_ceiling_q32, 0);
            assert!(permit.is_none());
        }
    }

    #[test]
    fn simulator_and_software_mac_clamped_below_tau_trusted() {
        let mut machine = VerifiedAppleBridgeMachine::new();
        let (sim, sim_permit) =
            machine.admit_posture(ApplePlatformFamily::Ios, 18, true, true, true);
        assert_eq!(sim.tier, AppleSecurityTier::SimulatorMissingSelf);
        assert!(!sim.hardware_attested);
        assert_eq!(sim.eigentrust_ceiling_q32, MISSING_SELF_CEILING_Q32);
        const { assert!(MISSING_SELF_CEILING_Q32 < TAU_TRUSTED_Q32) };
        let (tier, hw, ceil, gen_id) = sim_permit.expect("simulator posture permit").consume();
        assert_eq!(tier, AppleSecurityTier::SimulatorMissingSelf);
        assert!(!hw);
        assert!(ceil < TAU_TRUSTED_Q32);
        assert_eq!(gen_id, 1);

        let (mac_vm, mac_permit) =
            machine.admit_posture(ApplePlatformFamily::MacOs, 14, false, false, false);
        assert_eq!(mac_vm.tier, AppleSecurityTier::SimulatorMissingSelf);
        assert!(!mac_vm.hardware_attested);
        let (_, _, vm_ceil, gen2) = mac_permit.expect("mac VM posture permit").consume();
        assert!(vm_ceil < TAU_TRUSTED_Q32);
        assert_eq!(gen2, 2);
    }

    #[test]
    fn secure_enclave_local_and_app_attest_hierarchy_and_nw_path_quiescence() {
        let mut machine = VerifiedAppleBridgeMachine::new();
        let (mac_se, mac_permit) =
            machine.admit_posture(ApplePlatformFamily::MacOs, 13, false, true, false);
        assert_eq!(mac_se.tier, AppleSecurityTier::SecureEnclaveLocal);
        assert!(mac_se.hardware_attested);
        assert_eq!(mac_se.eigentrust_ceiling_q32, Q32_ONE);
        assert_eq!(mac_se.argon2_memory_kib, APPLE_MACOS_ARGON2_MEMORY_KIB);
        let _ = mac_permit.expect("mac SE permit").consume();

        let (iphone_attest, ios_permit) =
            machine.admit_posture(ApplePlatformFamily::Ios, 17, false, true, true);
        assert_eq!(
            iphone_attest.tier,
            AppleSecurityTier::SecureEnclaveAppAttest
        );
        assert!(iphone_attest.hardware_attested);
        assert_eq!(iphone_attest.eigentrust_ceiling_q32, Q32_ONE);
        assert_eq!(
            iphone_attest.argon2_memory_kib,
            APPLE_MOBILE_ARGON2_MEMORY_KIB
        );
        assert!(iphone_attest.tier > mac_se.tier);
        let _ = ios_permit.expect("iPhone App Attest permit").consume();

        // NWPathMonitor quiescent fingerprint absorption (fp_new == fp_old -> 0 permits!)
        assert!(machine.seed_nw_path(0x1111_2222_3333_4444));
        assert_eq!(machine.nw_path_fp(), 0x1111_2222_3333_4444);
        assert!(machine.step_nw_path(0x1111_2222_3333_4444).is_none());
        assert_eq!(machine.nw_path_gen(), 0);

        let permit = machine
            .step_nw_path(0x9999_AAAA_BBBB_CCCC)
            .expect("distinct NWPath fingerprint must mint 1 permit");
        assert_eq!(permit.consume(), (1, 0x9999_AAAA_BBBB_CCCC));
        assert!(machine.step_nw_path(0x9999_AAAA_BBBB_CCCC).is_none());
        assert_eq!(machine.nw_path_gen(), 1);

        // Background L2 scan quiescence
        assert!(!machine.step_l2_visibility(false, 0, true));
        assert!(!machine.fg_visible());
        assert_eq!(machine.impulse_ms(), 0);
        assert!(!machine.l2_scan_active());

        assert!(machine.step_l2_visibility(false, 15_000, true));
        assert!(machine.l2_scan_active());
        assert!(machine.decay_l2_impulse(5_000));
        assert_eq!(machine.impulse_ms(), 10_000);
        assert!(!machine.decay_l2_impulse(10_000));
        assert!(!machine.l2_scan_active());

        // Law I buffer bounds
        assert!(machine.check_qr_luminance_bounds(MAX_QR_LUMINANCE_BUFFER_BYTES, 640, 480, 640));
        assert!(!machine.check_qr_luminance_bounds(
            MAX_QR_LUMINANCE_BUFFER_BYTES + 1,
            640,
            480,
            640
        ));
        assert!(!machine.check_qr_luminance_bounds(1_000, usize::MAX, usize::MAX, usize::MAX));
        assert!(machine.check_sonic_sample_bounds(MAX_SONIC_CAPTURE_SAMPLES, 48_000));
        assert!(!machine.check_sonic_sample_bounds(MAX_SONIC_CAPTURE_SAMPLES + 1, 48_000));
        assert!(machine.check_ble_packet_bounds(MAX_BLE_PACKET_BYTES));
        assert!(!machine.check_ble_packet_bounds(MAX_BLE_PACKET_BYTES + 1));

        let prev_pump = machine.pump_gen();
        assert_eq!(machine.advance_pump_gen(), prev_pump + 1);
    }

    #[test]
    fn apple_interface_filter_skips_utun_vpn_and_loopback() {
        for rejected in ["", "lo0", "utun0", "utun4", "ipsec0", "ppp0", "gif0", "stf0"] {
            assert!(
                !is_eligible_apple_mesh_interface(rejected),
                "expected `{rejected}` to be skipped"
            );
        }
        for accepted in ["en0", "en1", "en5", "pdp_ip0", "bridge100"] {
            assert!(
                is_eligible_apple_mesh_interface(accepted),
                "expected `{accepted}` to be accepted"
            );
        }
    }
}
