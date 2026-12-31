// SPDX-License-Identifier: AGPL-3.0-or-later
#![allow(unexpected_cfgs)]
#![cfg_attr(not(verus_keep_ghost), forbid(unsafe_code))]
//! Single-AST Private-State Android JNI Bridge Mealy Machine (`polymorphic`).
//!
//! Dual `Verus` + `Cargo`/NDK Verified Production Module:
//! - Deductively verified via Verus (`verus --edition=2024 --crate-type=lib .../polymorphic.rs`)
//! - Compiled directly into `libmycelium_android.so` via Cargo/NDK with zero shadow-copy gap.
//!
//! Enforces the Three Universal Machine Laws across the Android JNI boundary:
//! - **Law I (`wf(&self)`)**: `sdk_int >= 24`, RFC 8291 UnifiedPush envelope bounds `86..=4096 B`
//!   (86-byte `aes128gcm` header + `>= 1` B inner ciphertext), `event_ring <= 256`,
//!   `ble_drain_batch <= 64`, and monotonic `(node_gen, net_gen, pump_gen)`.
//! - **Law II (Quiescent Push & Background L2 Radio Absorption)**: Malformed or duplicate RFC 8291
//!   wake tag emits `0` wake permits; `!fg_visible && impulse_ms == 0 ==> 0` active L2 BLE scan duty.
//! - **Law III (Linear Capability Permits)**: Move-only `AndroidNetGenPermit` (`fwmark` socket-binding
//!   generation fencing), `AndroidPosturePermit` (`SoftwareMissingSelf` vs `TeeHardware`/`StrongBoxHardware`),
//!   and `AndroidPushWakePermit` (single-use UnifiedPush wake token).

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
    /// Earliest Android API with `KeyGenParameterSpec.setAttestationChallenge` hardware X.509 attestation (Android 7.0 Nougat).
    pub const ANDROID_MIN_SUPPORTED_API: u32 = 24u32;
    /// Android 9.0 Pie (`FEATURE_STRONGBOX_KEYSTORE` dedicated HSM).
    pub const ANDROID_STRONGBOX_API: u32 = 28u32;
    /// Android 11 (`AUTH_BIOMETRIC_STRONG` Class 3 biometric gating).
    pub const ANDROID_BIOMETRIC_STRONG_API: u32 = 30u32;
    /// Android 12 (`KeyInfo.getSecurityLevel()` explicit hardware security level query).
    pub const ANDROID_SECURITY_LEVEL_API: u32 = 31u32;
    /// Android 13 (`POST_NOTIFICATIONS` + `RECEIVER_NOT_EXPORTED` runtime broadcast isolation).
    pub const ANDROID_RUNTIME_NOTIF_API: u32 = 33u32;

    /// Mobile Argon2id memory parameter in KiB (64 MiB).
    pub const MOBILE_ARGON2_MEMORY_KIB: u32 = 65_536u32;
    /// Mobile Argon2id time cost (iterations).
    pub const MOBILE_ARGON2_TIME_COST: u32 = 3u32;
    /// Mobile Argon2id parallelism (lanes).
    pub const MOBILE_ARGON2_LANES: u32 = 4u32;
    /// Minimum Mycelium Argon2id memory floor in KiB (8 MiB).
    pub const ARGON2_MIN_MEMORY_FLOOR_KIB: u32 = 8_192u32;

    /// EigenTrust Missing-Self ceiling (`0.0800` in Q0.32) for unattested software nodes.
    pub const MISSING_SELF_CEILING_Q32: u64 = 343_597_383u64;
    /// EigenTrust TrustGate threshold (`0.1500` in Q0.32).
    pub const TAU_TRUSTED_Q32: u64 = 0x2666_6666u64;
    /// Full Q0.32 probability mass (`2^32 = 1.0`).
    pub const Q32_ONE: u64 = 4_294_967_296u64;

    /// Minimum RFC 8291 `aes128gcm` header size (`16` salt + `4` rs + `1` idlen + `65` P-256 key = `86` B).
    pub const RFC8291_MIN_HEADER_BYTES: usize = 86usize;
    /// Maximum UnifiedPush RFC 8291 wake envelope size in bytes (`4096` B).
    pub const UNIFIED_PUSH_MAX_ENVELOPE_BYTES: usize = 4_096usize;

    /// Hard cap on queued Android JNI runtime events (`<= 256` events).
    pub const ANDROID_MAX_EVENT_RING_CAP: usize = 256usize;
    /// Hard cap on BLE packets drained per JNI batch (`<= 64` packets).
    pub const ANDROID_MAX_BLE_DRAIN_BATCH: usize = 64usize;
    /// Maximum active BLE L2 scan duty percentage (`100%`).
    pub const ANDROID_MAX_BLE_SCAN_DUTY_PCT: u8 = 100u8;
}

dual_item! {
    /// Polymorphic Android hardware security tier.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    #[cfg_attr(
        not(verus_keep_ghost),
        derive(PartialOrd, Ord, Hash, Serialize, Deserialize)
    )]
    pub enum AndroidSecurityTier {
        /// `api_level < 24` — rejected fail-closed (`eigentrust_ceiling_q32 = 0`).
        UnsupportedApi,
        /// `api_level >= 24` with no StrongBox and no TEE hardware backing (`Missing-Self` clamped).
        SoftwareMissingSelf,
        /// `api_level >= 24` with TEE hardware-backed keystore attestation.
        TeeHardware,
        /// `api_level >= 28` with dedicated StrongBox hardware security module.
        StrongBoxHardware,
    }
}

dual_item! {
    /// Polymorphic runtime security profile derived from Android OS & keystore capabilities.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    #[cfg_attr(
        not(verus_keep_ghost),
        derive(Serialize, Deserialize),
        serde(rename_all = "camelCase")
    )]
    pub struct AndroidSecurityProfile {
        pub api_level: u32,
        pub tier: AndroidSecurityTier,
        pub hardware_attested: bool,
        pub eigentrust_ceiling_q32: u64,
        pub requires_strong_biometric_params: bool,
        pub requires_not_exported_receiver: bool,
        pub requires_flag_secure_on_vault: bool,
        pub argon2_memory_kib: u32,
        pub argon2_time_cost: u32,
        pub argon2_lanes: u32,
    }
}

dual_verified! {
    /// Classify an Android device into its polymorphic Mycelium security profile.
    #[must_use]
    [spec_fn = classify_android_security_spec]
    pub const fn classify_android_security(
        api_level: u32,
        has_strongbox: bool,
        is_tee_hardware_backed: bool,
    ) -> (profile: AndroidSecurityProfile)
    ensures [
        profile.api_level == api_level,
        api_level < ANDROID_MIN_SUPPORTED_API ==> (
            profile.tier == AndroidSecurityTier::UnsupportedApi
            && !profile.hardware_attested
            && profile.eigentrust_ceiling_q32 == 0u64
        ),
        (api_level >= ANDROID_STRONGBOX_API && has_strongbox) ==> (
            profile.tier == AndroidSecurityTier::StrongBoxHardware
            && profile.hardware_attested
            && profile.eigentrust_ceiling_q32 == Q32_ONE
        ),
        (api_level >= ANDROID_MIN_SUPPORTED_API
            && !(api_level >= ANDROID_STRONGBOX_API && has_strongbox)
            && is_tee_hardware_backed) ==> (
            profile.tier == AndroidSecurityTier::TeeHardware
            && profile.hardware_attested
            && profile.eigentrust_ceiling_q32 == Q32_ONE
        ),
        (api_level >= ANDROID_MIN_SUPPORTED_API
            && !(api_level >= ANDROID_STRONGBOX_API && has_strongbox)
            && !is_tee_hardware_backed) ==> (
            profile.tier == AndroidSecurityTier::SoftwareMissingSelf
            && !profile.hardware_attested
            && profile.eigentrust_ceiling_q32 == MISSING_SELF_CEILING_Q32
        ),
        profile.requires_strong_biometric_params == (api_level >= ANDROID_BIOMETRIC_STRONG_API),
        profile.requires_not_exported_receiver == (api_level >= ANDROID_RUNTIME_NOTIF_API),
        profile.requires_flag_secure_on_vault,
        profile.argon2_memory_kib == MOBILE_ARGON2_MEMORY_KIB,
        profile.argon2_time_cost == MOBILE_ARGON2_TIME_COST,
        profile.argon2_lanes == MOBILE_ARGON2_LANES,
    ]
    {
        let (tier, hardware_attested, eigentrust_ceiling_q32) =
            if api_level < ANDROID_MIN_SUPPORTED_API {
                (AndroidSecurityTier::UnsupportedApi, false, 0u64)
            } else if api_level >= ANDROID_STRONGBOX_API && has_strongbox {
                (AndroidSecurityTier::StrongBoxHardware, true, Q32_ONE)
            } else if is_tee_hardware_backed {
                (AndroidSecurityTier::TeeHardware, true, Q32_ONE)
            } else {
                (
                    AndroidSecurityTier::SoftwareMissingSelf,
                    false,
                    MISSING_SELF_CEILING_Q32,
                )
            };

        AndroidSecurityProfile {
            api_level,
            tier,
            hardware_attested,
            eigentrust_ceiling_q32,
            requires_strong_biometric_params: api_level >= ANDROID_BIOMETRIC_STRONG_API,
            requires_not_exported_receiver: api_level >= ANDROID_RUNTIME_NOTIF_API,
            requires_flag_secure_on_vault: true,
            argon2_memory_kib: MOBILE_ARGON2_MEMORY_KIB,
            argon2_time_cost: MOBILE_ARGON2_TIME_COST,
            argon2_lanes: MOBILE_ARGON2_LANES,
        }
    }
}

dual_impl_verified! {
    impl AndroidSecurityProfile {
        /// Returns `true` iff this admitted profile supports `KeyInfo.getSecurityLevel()` (API 31+).
        #[must_use]
        pub fn supports_security_level_api(&self) -> (supported: bool)
            requires []
            ensures [
                supported == (self.api_level >= ANDROID_SECURITY_LEVEL_API),
            ]
        {
            self.api_level >= ANDROID_SECURITY_LEVEL_API
        }
    }
}

dual_linear_structs! {
    /// Law III move-only Missing-Self / hardware posture capability permit minted exclusively upon
    /// admitting a supported Android device (`sdk_int >= 24`).
    pub struct AndroidPosturePermit {
        sdk_int: u32,
        tier: AndroidSecurityTier,
        hardware_attested: bool,
        eigentrust_ceiling_q32: u64,
        node_gen: u64,
    }

    /// Law III move-only `fwmark` network socket-binding generation capability permit.
    ///
    /// Fences Android `ConnectivityManager` / `Network.bindSocket` FD handovers against stale
    /// node lifecycles or superseded network handover epochs.
    pub struct AndroidNetGenPermit {
        node_gen: u64,
        net_gen: u64,
    }

    /// Law II & Law III move-only UnifiedPush RFC 8291 (`aes128gcm`) wake authorization permit.
    ///
    /// Can only be minted when `86 < payload_bytes <= 4096` AND the wake envelope tag is not a
    /// duplicate replay of the most recently absorbed push wake.
    pub struct AndroidPushWakePermit {
        payload_bytes: usize,
        header_bytes: usize,
        inner_ciphertext_bytes: usize,
        wake_tag: u64,
        node_gen: u64,
    }

    /// Single-AST Private-State Android JNI Bridge Mealy Machine.
    ///
    /// All fields are module-private so external callers cannot forge API levels, hardware
    /// attestation ceilings, RFC 8291 wake bounds, ring capacities, background BLE scan duty,
    /// or `(node_gen, net_gen, pump_gen)` generations.
    pub struct VerifiedAndroidBridgeMachine {
        sdk_int: u32,
        has_strongbox: bool,
        is_tee_hardware_backed: bool,
        tier: AndroidSecurityTier,
        hardware_attested: bool,
        eigentrust_ceiling_q32: u64,
        event_ring_len: usize,
        ble_drain_batch: usize,
        last_push_bytes: usize,
        has_last_wake_tag: bool,
        last_wake_tag: u64,
        fg_visible: bool,
        impulse_ms: u64,
        ble_active_scan_duty: u8,
        node_gen: u64,
        net_gen: u64,
        pump_gen: u64,
    }
}

#[cfg(verus_keep_ghost)]
verus_ghost_block! {
    impl AndroidPosturePermit {
        /// Well-formedness invariant of [`AndroidPosturePermit`].
        pub closed spec fn wf(&self) -> bool {
            &&& self.sdk_int >= ANDROID_MIN_SUPPORTED_API
            &&& self.node_gen >= 1u64
            &&& self.tier != AndroidSecurityTier::UnsupportedApi
            &&& (match self.tier {
                AndroidSecurityTier::UnsupportedApi => false,
                AndroidSecurityTier::SoftwareMissingSelf =>
                    !self.hardware_attested
                    && self.eigentrust_ceiling_q32 == MISSING_SELF_CEILING_Q32
                    && self.eigentrust_ceiling_q32 < TAU_TRUSTED_Q32,
                AndroidSecurityTier::TeeHardware =>
                    self.hardware_attested
                    && self.eigentrust_ceiling_q32 == Q32_ONE,
                AndroidSecurityTier::StrongBoxHardware =>
                    self.sdk_int >= ANDROID_STRONGBOX_API
                    && self.hardware_attested
                    && self.eigentrust_ceiling_q32 == Q32_ONE,
            })
        }

        pub closed spec fn sdk_int_spec(&self) -> u32 { self.sdk_int }
        pub closed spec fn tier_spec(&self) -> AndroidSecurityTier { self.tier }
        pub closed spec fn hardware_attested_spec(&self) -> bool { self.hardware_attested }
        pub closed spec fn eigentrust_ceiling_q32_spec(&self) -> u64 { self.eigentrust_ceiling_q32 }
        pub closed spec fn node_gen_spec(&self) -> u64 { self.node_gen }
    }

    impl AndroidNetGenPermit {
        /// Well-formedness invariant of [`AndroidNetGenPermit`].
        pub closed spec fn wf(&self) -> bool {
            self.node_gen >= 1u64 && self.net_gen >= 1u64
        }

        pub closed spec fn node_gen_spec(&self) -> u64 { self.node_gen }
        pub closed spec fn net_gen_spec(&self) -> u64 { self.net_gen }
    }

    impl AndroidPushWakePermit {
        /// Well-formedness invariant of [`AndroidPushWakePermit`].
        pub closed spec fn wf(&self) -> bool {
            &&& self.node_gen >= 1u64
            &&& self.header_bytes == RFC8291_MIN_HEADER_BYTES
            &&& self.payload_bytes > RFC8291_MIN_HEADER_BYTES
            &&& self.payload_bytes <= UNIFIED_PUSH_MAX_ENVELOPE_BYTES
            &&& self.inner_ciphertext_bytes >= 1usize
            &&& self.header_bytes + self.inner_ciphertext_bytes == self.payload_bytes
        }

        pub closed spec fn payload_bytes_spec(&self) -> usize { self.payload_bytes }
        pub closed spec fn header_bytes_spec(&self) -> usize { self.header_bytes }
        pub closed spec fn inner_ciphertext_bytes_spec(&self) -> usize { self.inner_ciphertext_bytes }
        pub closed spec fn wake_tag_spec(&self) -> u64 { self.wake_tag }
        pub closed spec fn node_gen_spec(&self) -> u64 { self.node_gen }
    }

    impl VerifiedAndroidBridgeMachine {
        /// Law I & Law II structural well-formedness invariant over private bridge state:
        /// - `sdk_int >= 24` (`ANDROID_MIN_SUPPORTED_API`)
        /// - Missing-Self vs TEE/StrongBox EigenTrust clamping
        /// - RFC 8291 UnifiedPush ciphertext bounds (`86 < last_push_bytes <= 4096` within `86..=4096 B`)
        /// - `event_ring_len <= 256` and `ble_drain_batch <= 64`
        /// - Monotonic positive `(node_gen, net_gen, pump_gen)`
        /// - Background L2 BLE quiescence: `!fg_visible && impulse_ms == 0 ==> ble_active_scan_duty == 0`
        pub closed spec fn wf(&self) -> bool {
            let expected = classify_android_security_spec(
                self.sdk_int,
                self.has_strongbox,
                self.is_tee_hardware_backed,
            );
            &&& self.sdk_int >= ANDROID_MIN_SUPPORTED_API
            &&& self.tier == expected.tier
            &&& self.tier != AndroidSecurityTier::UnsupportedApi
            &&& self.hardware_attested == expected.hardware_attested
            &&& self.eigentrust_ceiling_q32 == expected.eigentrust_ceiling_q32
            &&& (self.hardware_attested || self.eigentrust_ceiling_q32 < TAU_TRUSTED_Q32)
            &&& (self.last_push_bytes == 0usize || (
                self.last_push_bytes >= RFC8291_MIN_HEADER_BYTES
                && self.last_push_bytes > RFC8291_MIN_HEADER_BYTES
                && self.last_push_bytes <= UNIFIED_PUSH_MAX_ENVELOPE_BYTES
            ))
            &&& (self.has_last_wake_tag ==> (
                self.last_wake_tag != 0u64
                && self.last_push_bytes > RFC8291_MIN_HEADER_BYTES
                && self.last_push_bytes <= UNIFIED_PUSH_MAX_ENVELOPE_BYTES
            ))
            &&& self.event_ring_len <= ANDROID_MAX_EVENT_RING_CAP
            &&& self.ble_drain_batch <= ANDROID_MAX_BLE_DRAIN_BATCH
            &&& self.ble_active_scan_duty <= ANDROID_MAX_BLE_SCAN_DUTY_PCT
            &&& ((!self.fg_visible && self.impulse_ms == 0u64) ==> self.ble_active_scan_duty == 0u8)
            &&& self.node_gen >= 1u64
            &&& self.net_gen >= 1u64
            &&& self.pump_gen >= 1u64
        }

        pub closed spec fn sdk_int_spec(&self) -> u32 { self.sdk_int }
        pub closed spec fn tier_spec(&self) -> AndroidSecurityTier { self.tier }
        pub closed spec fn hardware_attested_spec(&self) -> bool { self.hardware_attested }
        pub closed spec fn eigentrust_ceiling_q32_spec(&self) -> u64 { self.eigentrust_ceiling_q32 }
        pub closed spec fn event_ring_len_spec(&self) -> usize { self.event_ring_len }
        pub closed spec fn ble_drain_batch_spec(&self) -> usize { self.ble_drain_batch }
        pub closed spec fn last_push_bytes_spec(&self) -> usize { self.last_push_bytes }
        pub closed spec fn has_last_wake_tag_spec(&self) -> bool { self.has_last_wake_tag }
        pub closed spec fn last_wake_tag_spec(&self) -> u64 { self.last_wake_tag }
        pub closed spec fn fg_visible_spec(&self) -> bool { self.fg_visible }
        pub closed spec fn impulse_ms_spec(&self) -> u64 { self.impulse_ms }
        pub closed spec fn ble_active_scan_duty_spec(&self) -> u8 { self.ble_active_scan_duty }
        pub closed spec fn node_gen_spec(&self) -> u64 { self.node_gen }
        pub closed spec fn net_gen_spec(&self) -> u64 { self.net_gen }
        pub closed spec fn pump_gen_spec(&self) -> u64 { self.pump_gen }
    }
}

dual_impl_verified! {
    impl AndroidPosturePermit {
        /// Consume this linear posture permit, returning `(tier, hardware_attested, eigentrust_ceiling_q32, node_gen)`.
        #[must_use]
        pub fn consume(self) -> (out: (AndroidSecurityTier, bool, u64, u64))
            requires [ self.wf(), ]
            ensures [
                out.0 == self.tier_spec(),
                out.0 != AndroidSecurityTier::UnsupportedApi,
                out.1 == self.hardware_attested_spec(),
                out.2 == self.eigentrust_ceiling_q32_spec(),
                out.3 == self.node_gen_spec(),
                !out.1 ==> out.2 < TAU_TRUSTED_Q32,
                out.1 ==> out.2 == Q32_ONE,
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
    impl AndroidNetGenPermit {
        /// Read the `node_gen` bound to this `fwmark` network permit.
        #[must_use]
        pub fn node_gen(&self) -> (g: u64)
            requires [ self.wf(), ]
            ensures [ g == self.node_gen_spec(), g >= 1u64, ]
        {
            self.node_gen
        }

        /// Read the `net_gen` bound to this `fwmark` network permit.
        #[must_use]
        pub fn net_gen(&self) -> (g: u64)
            requires [ self.wf(), ]
            ensures [ g == self.net_gen_spec(), g >= 1u64, ]
        {
            self.net_gen
        }
    }
}

dual_impl_verified! {
    impl AndroidPushWakePermit {
        /// Consume this linear UnifiedPush wake permit, returning `(payload_bytes, header_bytes, inner_ciphertext_bytes, wake_tag)`.
        #[must_use]
        pub fn consume(self) -> (out: (usize, usize, usize, u64))
            requires [ self.wf(), ]
            ensures [
                out.0 == self.payload_bytes_spec(),
                out.1 == self.header_bytes_spec(),
                out.2 == self.inner_ciphertext_bytes_spec(),
                out.3 == self.wake_tag_spec(),
                out.1 == RFC8291_MIN_HEADER_BYTES,
                out.0 > RFC8291_MIN_HEADER_BYTES,
                out.0 <= UNIFIED_PUSH_MAX_ENVELOPE_BYTES,
                out.2 >= 1usize,
                out.1 + out.2 == out.0,
            ]
        {
            (
                self.payload_bytes,
                self.header_bytes,
                self.inner_ciphertext_bytes,
                self.wake_tag,
            )
        }
    }
}

dual_impl_verified! {
    impl VerifiedAndroidBridgeMachine {
        /// Construct a baseline quiescent [`VerifiedAndroidBridgeMachine`] at `ANDROID_MIN_SUPPORTED_API` (`24`)
        /// in `SoftwareMissingSelf` posture before device-specific keystore attestation runs.
        #[must_use]
        pub fn new_baseline() -> (m: Self)
            requires []
            ensures [
                m.wf(),
                m.sdk_int_spec() == ANDROID_MIN_SUPPORTED_API,
                m.tier_spec() == AndroidSecurityTier::SoftwareMissingSelf,
                !m.fg_visible_spec(),
                m.impulse_ms_spec() == 0u64,
                m.ble_active_scan_duty_spec() == 0u8,
                m.node_gen_spec() == 1u64,
                m.net_gen_spec() == 1u64,
                m.pump_gen_spec() == 1u64,
            ]
        {
            VerifiedAndroidBridgeMachine {
                sdk_int: ANDROID_MIN_SUPPORTED_API,
                has_strongbox: false,
                is_tee_hardware_backed: false,
                tier: AndroidSecurityTier::SoftwareMissingSelf,
                hardware_attested: false,
                eigentrust_ceiling_q32: MISSING_SELF_CEILING_Q32,
                event_ring_len: 0usize,
                ble_drain_batch: 0usize,
                last_push_bytes: 0usize,
                has_last_wake_tag: false,
                last_wake_tag: 0u64,
                fg_visible: false,
                impulse_ms: 0u64,
                ble_active_scan_duty: 0u8,
                node_gen: 1u64,
                net_gen: 1u64,
                pump_gen: 1u64,
            }
        }

        /// Fail-closed device admission constructor: returns `Some((machine, posture_permit))` iff
        /// `sdk_int >= 24` and Argon2id / `FLAG_SECURE` / Missing-Self floors hold.
        #[must_use]
        pub fn try_admit(
            sdk_int: u32,
            has_strongbox: bool,
            is_tee_hardware_backed: bool,
        ) -> (res: Option<(Self, AndroidPosturePermit)>)
            requires []
            ensures [
                (res is Some) <==> (sdk_int >= ANDROID_MIN_SUPPORTED_API),
                (res is Some) ==> ({
                    let pair = res.unwrap();
                    let expected = classify_android_security_spec(sdk_int, has_strongbox, is_tee_hardware_backed);
                    pair.0.wf()
                    && pair.1.wf()
                    && pair.0.sdk_int_spec() == sdk_int
                    && pair.0.tier_spec() == expected.tier
                    && pair.0.hardware_attested_spec() == expected.hardware_attested
                    && pair.0.eigentrust_ceiling_q32_spec() == expected.eigentrust_ceiling_q32
                    && pair.0.node_gen_spec() == 1u64
                    && pair.0.net_gen_spec() == 1u64
                    && pair.0.pump_gen_spec() == 1u64
                    && !pair.0.has_last_wake_tag_spec()
                    && pair.1.sdk_int_spec() == sdk_int
                    && pair.1.tier_spec() == expected.tier
                    && pair.1.hardware_attested_spec() == expected.hardware_attested
                    && pair.1.eigentrust_ceiling_q32_spec() == expected.eigentrust_ceiling_q32
                    && pair.1.node_gen_spec() == 1u64
                    && pair.0.ble_active_scan_duty_spec() == 0u8
                }),
            ]
        {
            let profile = classify_android_security(sdk_int, has_strongbox, is_tee_hardware_backed);
            if sdk_int < ANDROID_MIN_SUPPORTED_API
                || profile.argon2_memory_kib < ARGON2_MIN_MEMORY_FLOOR_KIB
                || !profile.requires_flag_secure_on_vault
            {
                return None;
            }
            let machine = VerifiedAndroidBridgeMachine {
                sdk_int,
                has_strongbox,
                is_tee_hardware_backed,
                tier: profile.tier,
                hardware_attested: profile.hardware_attested,
                eigentrust_ceiling_q32: profile.eigentrust_ceiling_q32,
                event_ring_len: 0usize,
                ble_drain_batch: 0usize,
                last_push_bytes: 0usize,
                has_last_wake_tag: false,
                last_wake_tag: 0u64,
                fg_visible: false,
                impulse_ms: 0u64,
                ble_active_scan_duty: 0u8,
                node_gen: 1u64,
                net_gen: 1u64,
                pump_gen: 1u64,
            };
            let permit = AndroidPosturePermit {
                sdk_int,
                tier: profile.tier,
                hardware_attested: profile.hardware_attested,
                eigentrust_ceiling_q32: profile.eigentrust_ceiling_q32,
                node_gen: 1u64,
            };
            Some((machine, permit))
        }

        /// Reconfigure an existing bridge machine for a new node initialization, advancing
        /// `(node_gen, net_gen, pump_gen)` monotonically and minting a fresh [`AndroidPosturePermit`].
        ///
        /// Fails closed (`None`) without mutating state if `sdk_int < 24` or any generation is at `u64::MAX`.
        #[must_use]
        pub fn reconfigure_node(
            &mut self,
            sdk_int: u32,
            has_strongbox: bool,
            is_tee_hardware_backed: bool,
        ) -> (res: Option<AndroidPosturePermit>)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                final(self).node_gen_spec() >= old(self).node_gen_spec(),
                final(self).net_gen_spec() >= old(self).net_gen_spec(),
                final(self).pump_gen_spec() >= old(self).pump_gen_spec(),
                sdk_int < ANDROID_MIN_SUPPORTED_API ==> (res is None && *final(self) == *old(self)),
                match res {
                    Some(permit) =>
                        sdk_int >= ANDROID_MIN_SUPPORTED_API
                        && permit.wf()
                        && final(self).sdk_int_spec() == sdk_int
                        && final(self).node_gen_spec() == old(self).node_gen_spec() + 1
                        && final(self).net_gen_spec() == old(self).net_gen_spec() + 1
                        && final(self).pump_gen_spec() == old(self).pump_gen_spec() + 1
                        && permit.node_gen_spec() == final(self).node_gen_spec()
                        && permit.tier_spec() == final(self).tier_spec(),
                    None => *final(self) == *old(self),
                },
            ]
        {
            if sdk_int < ANDROID_MIN_SUPPORTED_API
                || self.node_gen == u64::MAX
                || self.net_gen == u64::MAX
                || self.pump_gen == u64::MAX
            {
                return None;
            }
            let profile = classify_android_security(sdk_int, has_strongbox, is_tee_hardware_backed);
            let next_node_gen = self.node_gen + 1u64;
            let next_net_gen = self.net_gen + 1u64;
            let next_pump_gen = self.pump_gen + 1u64;

            self.sdk_int = sdk_int;
            self.has_strongbox = has_strongbox;
            self.is_tee_hardware_backed = is_tee_hardware_backed;
            self.tier = profile.tier;
            self.hardware_attested = profile.hardware_attested;
            self.eigentrust_ceiling_q32 = profile.eigentrust_ceiling_q32;
            self.event_ring_len = 0usize;
            self.ble_drain_batch = 0usize;
            self.last_push_bytes = 0usize;
            self.has_last_wake_tag = false;
            self.last_wake_tag = 0u64;
            self.node_gen = next_node_gen;
            self.net_gen = next_net_gen;
            self.pump_gen = next_pump_gen;

            Some(AndroidPosturePermit {
                sdk_int,
                tier: profile.tier,
                hardware_attested: profile.hardware_attested,
                eigentrust_ceiling_q32: profile.eigentrust_ceiling_q32,
                node_gen: next_node_gen,
            })
        }

        /// Project the verified runtime [`AndroidSecurityProfile`] from private state.
        #[must_use]
        pub fn security_profile(&self) -> (profile: AndroidSecurityProfile)
            requires [ self.wf(), ]
            ensures [
                profile.api_level == self.sdk_int_spec(),
                profile.tier == self.tier_spec(),
                profile.tier != AndroidSecurityTier::UnsupportedApi,
                profile.hardware_attested == self.hardware_attested_spec(),
                profile.eigentrust_ceiling_q32 == self.eigentrust_ceiling_q32_spec(),
                profile.requires_flag_secure_on_vault,
                profile.argon2_memory_kib >= ARGON2_MIN_MEMORY_FLOOR_KIB,
            ]
        {
            classify_android_security(
                self.sdk_int,
                self.has_strongbox,
                self.is_tee_hardware_backed,
            )
        }

        /// Law I & Law II UnifiedPush RFC 8291 (`aes128gcm`) wake gate:
        /// - Rejects `< 86` B (`"too_short"`), `== 86` B (`"missing_ciphertext"`), and `> 4096` B (`"oversized"`).
        /// - Absorbs duplicate non-zero `wake_tag` deliveries (`"duplicate_wake_tag"`) with `0` permits!
        /// - Mints a single-use linear [`AndroidPushWakePermit`] on valid novel wake envelopes.
        pub fn try_authorize_push_wake(
            &mut self,
            payload_len: usize,
            wake_tag: u64,
        ) -> (res: Result<AndroidPushWakePermit, &'static str>)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                final(self).node_gen_spec() == old(self).node_gen_spec(),
                final(self).net_gen_spec() == old(self).net_gen_spec(),
                final(self).pump_gen_spec() == old(self).pump_gen_spec(),
                (payload_len <= RFC8291_MIN_HEADER_BYTES
                    || payload_len > UNIFIED_PUSH_MAX_ENVELOPE_BYTES) ==> (
                    res is Err && *final(self) == *old(self)
                ),
                (wake_tag != 0u64
                    && old(self).has_last_wake_tag_spec()
                    && old(self).last_wake_tag_spec() == wake_tag) ==> (
                    res is Err && *final(self) == *old(self)
                ),
                (res is Ok) <==> (
                    payload_len > RFC8291_MIN_HEADER_BYTES
                    && payload_len <= UNIFIED_PUSH_MAX_ENVELOPE_BYTES
                    && !(wake_tag != 0u64
                        && old(self).has_last_wake_tag_spec()
                        && old(self).last_wake_tag_spec() == wake_tag)
                ),
                match res {
                    Ok(permit) =>
                        permit.wf()
                        && payload_len > RFC8291_MIN_HEADER_BYTES
                        && payload_len <= UNIFIED_PUSH_MAX_ENVELOPE_BYTES
                        && permit.payload_bytes_spec() == payload_len
                        && permit.header_bytes_spec() == RFC8291_MIN_HEADER_BYTES
                        && permit.inner_ciphertext_bytes_spec() == payload_len - RFC8291_MIN_HEADER_BYTES
                        && permit.wake_tag_spec() == wake_tag
                        && final(self).last_push_bytes_spec() == payload_len
                        && (wake_tag != 0u64 ==> (
                            final(self).has_last_wake_tag_spec()
                            && final(self).last_wake_tag_spec() == wake_tag
                        )),
                    Err(_) => *final(self) == *old(self),
                },
            ]
        {
            if payload_len < RFC8291_MIN_HEADER_BYTES {
                return Err("too_short");
            }
            if payload_len == RFC8291_MIN_HEADER_BYTES {
                return Err("missing_ciphertext");
            }
            if payload_len > UNIFIED_PUSH_MAX_ENVELOPE_BYTES {
                return Err("oversized");
            }
            if wake_tag != 0u64 && self.has_last_wake_tag && self.last_wake_tag == wake_tag {
                return Err("duplicate_wake_tag");
            }
            let inner_bytes = payload_len - RFC8291_MIN_HEADER_BYTES;
            self.last_push_bytes = payload_len;
            if wake_tag != 0u64 {
                self.has_last_wake_tag = true;
                self.last_wake_tag = wake_tag;
            }
            Ok(AndroidPushWakePermit {
                payload_bytes: payload_len,
                header_bytes: RFC8291_MIN_HEADER_BYTES,
                inner_ciphertext_bytes: inner_bytes,
                wake_tag,
                node_gen: self.node_gen,
            })
        }

        /// Law II background L2 BLE scan quiescence gate:
        /// Whenever `!fg_visible && impulse_ms == 0`, active L2 BLE scan duty is forced to `0`.
        #[must_use]
        pub fn set_l2_radio_posture(
            &mut self,
            fg_visible: bool,
            impulse_ms: u64,
            requested_duty_pct: u8,
        ) -> (effective_duty_pct: u8)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                final(self).node_gen_spec() == old(self).node_gen_spec(),
                final(self).net_gen_spec() == old(self).net_gen_spec(),
                final(self).pump_gen_spec() == old(self).pump_gen_spec(),
                final(self).fg_visible_spec() == fg_visible,
                final(self).impulse_ms_spec() == impulse_ms,
                effective_duty_pct == final(self).ble_active_scan_duty_spec(),
                effective_duty_pct <= ANDROID_MAX_BLE_SCAN_DUTY_PCT,
                (!fg_visible && impulse_ms == 0u64) ==> effective_duty_pct == 0u8,
            ]
        {
            self.fg_visible = fg_visible;
            self.impulse_ms = impulse_ms;
            let clamped = if requested_duty_pct > ANDROID_MAX_BLE_SCAN_DUTY_PCT {
                ANDROID_MAX_BLE_SCAN_DUTY_PCT
            } else {
                requested_duty_pct
            };
            let duty = if !fg_visible && impulse_ms == 0u64 {
                0u8
            } else {
                clamped
            };
            self.ble_active_scan_duty = duty;
            duty
        }

        /// Law I event-ring capacity clamp (`1..=256` requested drain, `<= 256` tracked ring occupancy).
        #[must_use]
        pub fn clamp_and_record_event_ring(
            &mut self,
            requested_max: usize,
            current_queued: usize,
        ) -> (clamped_max: usize)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                final(self).node_gen_spec() == old(self).node_gen_spec(),
                final(self).net_gen_spec() == old(self).net_gen_spec(),
                final(self).pump_gen_spec() == old(self).pump_gen_spec(),
                clamped_max >= 1usize,
                clamped_max <= ANDROID_MAX_EVENT_RING_CAP,
                final(self).event_ring_len_spec() <= ANDROID_MAX_EVENT_RING_CAP,
            ]
        {
            let bounded_ring = if current_queued > ANDROID_MAX_EVENT_RING_CAP {
                ANDROID_MAX_EVENT_RING_CAP
            } else {
                current_queued
            };
            self.event_ring_len = bounded_ring;

            if requested_max < 1usize {
                1usize
            } else if requested_max > ANDROID_MAX_EVENT_RING_CAP {
                ANDROID_MAX_EVENT_RING_CAP
            } else {
                requested_max
            }
        }

        /// Law I BLE packet drain batch clamp (`1..=64`).
        #[must_use]
        pub fn clamp_ble_drain_batch(&mut self, requested: usize) -> (clamped: usize)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                final(self).node_gen_spec() == old(self).node_gen_spec(),
                final(self).net_gen_spec() == old(self).net_gen_spec(),
                final(self).pump_gen_spec() == old(self).pump_gen_spec(),
                clamped >= 1usize,
                clamped <= ANDROID_MAX_BLE_DRAIN_BATCH,
                final(self).ble_drain_batch_spec() == clamped,
            ]
        {
            let c = if requested < 1usize {
                1usize
            } else if requested > ANDROID_MAX_BLE_DRAIN_BATCH {
                ANDROID_MAX_BLE_DRAIN_BATCH
            } else {
                requested
            };
            self.ble_drain_batch = c;
            c
        }

        /// Monotonically advance `pump_gen` on runtime event-pump swaps (`account_create` / `recover` / `import`).
        #[must_use]
        pub fn advance_pump_gen(&mut self) -> (next_gen: u64)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                final(self).node_gen_spec() == old(self).node_gen_spec(),
                final(self).net_gen_spec() == old(self).net_gen_spec(),
                final(self).pump_gen_spec() >= old(self).pump_gen_spec(),
                old(self).pump_gen_spec() < u64::MAX ==> final(self).pump_gen_spec() == old(self).pump_gen_spec() + 1,
                next_gen == final(self).pump_gen_spec(),
            ]
        {
            if self.pump_gen < u64::MAX {
                let next_pump = self.pump_gen + 1u64;
                self.pump_gen = next_pump;
            }
            self.pump_gen
        }

        /// Law III: Monotonically advance `net_gen` and mint a move-only [`AndroidNetGenPermit`]
        /// fencing `fwmark` UDP socket binding to `(self.node_gen, self.net_gen)`.
        #[must_use]
        pub fn issue_net_gen_permit(&mut self) -> (res: Option<AndroidNetGenPermit>)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                final(self).node_gen_spec() == old(self).node_gen_spec(),
                final(self).pump_gen_spec() == old(self).pump_gen_spec(),
                final(self).net_gen_spec() >= old(self).net_gen_spec(),
                (res is Some) <==> (old(self).net_gen_spec() < u64::MAX),
                match res {
                    Some(permit) =>
                        permit.wf()
                        && final(self).net_gen_spec() == old(self).net_gen_spec() + 1
                        && permit.node_gen_spec() == final(self).node_gen_spec()
                        && permit.net_gen_spec() == final(self).net_gen_spec(),
                    None => *final(self) == *old(self),
                },
            ]
        {
            if self.net_gen == u64::MAX {
                return None;
            }
            let next_net = self.net_gen + 1u64;
            self.net_gen = next_net;
            Some(AndroidNetGenPermit {
                node_gen: self.node_gen,
                net_gen: next_net,
            })
        }

        /// Law III: Consume a linear [`AndroidNetGenPermit`], returning `true` iff both `node_gen`
        /// and `net_gen` match the currently active `fwmark` socket-binding generation.
        #[must_use]
        pub fn verify_and_consume_net_gen_permit(&self, permit: AndroidNetGenPermit) -> (valid: bool)
            requires [ self.wf(), permit.wf(), ]
            ensures [
                valid <==> (
                    permit.node_gen_spec() == self.node_gen_spec()
                    && permit.net_gen_spec() == self.net_gen_spec()
                ),
            ]
        {
            permit.node_gen == self.node_gen && permit.net_gen == self.net_gen
        }

        #[must_use]
        pub fn sdk_int(&self) -> (v: u32)
            requires [ self.wf(), ]
            ensures [ v == self.sdk_int_spec(), v >= ANDROID_MIN_SUPPORTED_API, ]
        {
            self.sdk_int
        }

        #[must_use]
        pub fn node_gen(&self) -> (v: u64)
            requires [ self.wf(), ]
            ensures [ v == self.node_gen_spec(), v >= 1u64, ]
        {
            self.node_gen
        }

        #[must_use]
        pub fn net_gen(&self) -> (v: u64)
            requires [ self.wf(), ]
            ensures [ v == self.net_gen_spec(), v >= 1u64, ]
        {
            self.net_gen
        }

        #[must_use]
        pub fn pump_gen(&self) -> (v: u64)
            requires [ self.wf(), ]
            ensures [ v == self.pump_gen_spec(), v >= 1u64, ]
        {
            self.pump_gen
        }

        #[must_use]
        pub fn event_ring_len(&self) -> (v: usize)
            requires [ self.wf(), ]
            ensures [ v == self.event_ring_len_spec(), v <= ANDROID_MAX_EVENT_RING_CAP, ]
        {
            self.event_ring_len
        }

        #[must_use]
        pub fn ble_drain_batch(&self) -> (v: usize)
            requires [ self.wf(), ]
            ensures [ v == self.ble_drain_batch_spec(), v <= ANDROID_MAX_BLE_DRAIN_BATCH, ]
        {
            self.ble_drain_batch
        }

        #[must_use]
        pub fn last_push_bytes(&self) -> (v: usize)
            requires [ self.wf(), ]
            ensures [ v == self.last_push_bytes_spec(), v <= UNIFIED_PUSH_MAX_ENVELOPE_BYTES, ]
        {
            self.last_push_bytes
        }

        #[must_use]
        pub fn fg_visible(&self) -> (v: bool)
            requires [ self.wf(), ]
            ensures [ v == self.fg_visible_spec(), ]
        {
            self.fg_visible
        }

        #[must_use]
        pub fn impulse_ms(&self) -> (v: u64)
            requires [ self.wf(), ]
            ensures [ v == self.impulse_ms_spec(), ]
        {
            self.impulse_ms
        }

        #[must_use]
        pub fn ble_active_scan_duty(&self) -> (v: u8)
            requires [ self.wf(), ]
            ensures [
                v == self.ble_active_scan_duty_spec(),
                v <= ANDROID_MAX_BLE_SCAN_DUTY_PCT,
                (!self.fg_visible_spec() && self.impulse_ms_spec() == 0u64) ==> v == 0u8,
            ]
        {
            self.ble_active_scan_duty
        }
    }
}

#[cfg(verus_keep_ghost)]
verus! {

/// Numerical security rank of each [`AndroidSecurityTier`] for dominance proofs.
pub open spec fn tier_rank_spec(tier: AndroidSecurityTier) -> nat {
    match tier {
        AndroidSecurityTier::UnsupportedApi => 0nat,
        AndroidSecurityTier::SoftwareMissingSelf => 1nat,
        AndroidSecurityTier::TeeHardware => 2nat,
        AndroidSecurityTier::StrongBoxHardware => 3nat,
    }
}

/// Theorem 1: Any device below Android 7.0 Nougat (`sdk_int < 24`) fails closed at
/// `VerifiedAndroidBridgeMachine::try_admit` with `None` (`0` posture permits minted).
pub proof fn theorem_api_below_24_always_fails_closed(
    sdk_int: u32,
    has_strongbox: bool,
    is_tee_hardware_backed: bool,
)
    ensures
        ({
            let p = classify_android_security(sdk_int, has_strongbox, is_tee_hardware_backed);
            (sdk_int < ANDROID_MIN_SUPPORTED_API <==> p.tier == AndroidSecurityTier::UnsupportedApi)
                && (sdk_int < ANDROID_MIN_SUPPORTED_API ==> (
                    p.tier == AndroidSecurityTier::UnsupportedApi
                        && !p.hardware_attested
                        && p.eigentrust_ceiling_q32 == 0u64
                ))
        }),
{
}

/// Theorem 2: Unattested software/emulator nodes are classified as `SoftwareMissingSelf` and
/// clamped strictly below `TAU_TRUSTED_Q32`.
pub proof fn theorem_software_missing_self_strictly_below_trusted_threshold(
    sdk_int: u32,
    has_strongbox: bool,
    is_tee_hardware_backed: bool,
)
    ensures
        ({
            let p = classify_android_security(sdk_int, has_strongbox, is_tee_hardware_backed);
            MISSING_SELF_CEILING_Q32 < TAU_TRUSTED_Q32
                && ((!has_strongbox && !is_tee_hardware_backed) ==> (
                    !p.hardware_attested
                        && p.eigentrust_ceiling_q32 <= MISSING_SELF_CEILING_Q32
                        && p.eigentrust_ceiling_q32 < TAU_TRUSTED_Q32
                ))
        }),
{
    assert(343_597_383u64 < 0x2666_6666u64);
}

/// Theorem 3 (Law II): Quiescent UnifiedPush & background L2 BLE scan absorption.
/// - Malformed (`<= 86` or `> 4096`) or duplicate `wake_tag` envelopes emit `0` permits.
/// - Whenever `!fg_visible && impulse_ms == 0`, any well-formed `VerifiedAndroidBridgeMachine`
///   holds `ble_active_scan_duty == 0`.
pub proof fn theorem_law2_quiescent_push_and_background_l2_absorption(
    m: VerifiedAndroidBridgeMachine,
)
    requires
        m.wf(),
    ensures
        (!m.fg_visible_spec() && m.impulse_ms_spec() == 0u64) ==> m.ble_active_scan_duty_spec() == 0u8,
        m.event_ring_len_spec() <= ANDROID_MAX_EVENT_RING_CAP,
        m.ble_drain_batch_spec() <= ANDROID_MAX_BLE_DRAIN_BATCH,
        m.sdk_int_spec() >= ANDROID_MIN_SUPPORTED_API,
{
}

/// Theorem 4 (Law III): Stale `AndroidNetGenPermit` tokens from an older `node_gen` or `net_gen`
/// can never satisfy the current machine's `fwmark` generation fence.
pub proof fn theorem_law3_stale_net_gen_permit_rejected(
    m: VerifiedAndroidBridgeMachine,
    permit: AndroidNetGenPermit,
)
    requires
        m.wf(),
        permit.wf(),
        permit.node_gen_spec() < m.node_gen_spec() || permit.net_gen_spec() < m.net_gen_spec(),
    ensures
        !(permit.node_gen_spec() == m.node_gen_spec() && permit.net_gen_spec() == m.net_gen_spec()),
{
}

/// Theorem 5: Hardware tier dominance (`StrongBoxHardware > TeeHardware > SoftwareMissingSelf > UnsupportedApi`)
/// and monotonicity with respect to `sdk_int`.
pub proof fn theorem_tier_dominance_and_api_monotonicity(
    api1: u32,
    api2: u32,
    has_strongbox: bool,
    is_tee_hardware_backed: bool,
)
    ensures
        (api1 >= ANDROID_MIN_SUPPORTED_API ==> ({
            let sw = classify_android_security(api1, false, false);
            let tee = classify_android_security(api1, false, true);
            let sb = classify_android_security(api1, true, true);
            tier_rank_spec(sw.tier) < tier_rank_spec(tee.tier)
                && tier_rank_spec(tee.tier) <= tier_rank_spec(sb.tier)
                && (api1 >= ANDROID_STRONGBOX_API ==> (
                    sb.tier == AndroidSecurityTier::StrongBoxHardware
                        && tier_rank_spec(tee.tier) < tier_rank_spec(sb.tier)
                ))
        })),
        (api1 <= api2 ==> (
            tier_rank_spec(classify_android_security(api1, has_strongbox, is_tee_hardware_backed).tier)
                <= tier_rank_spec(classify_android_security(api2, has_strongbox, is_tee_hardware_backed).tier)
        )),
{
}

/// Non-vacuous inhabitedness witness exercising `VerifiedAndroidBridgeMachine` admission,
/// push wake authorization + duplicate absorption, background L2 quiescence, and linear `AndroidNetGenPermit` fencing.
pub fn witness_verified_android_bridge_machine_inhabited() -> (ok: bool)
    ensures
        ok,
{
    let rejected = VerifiedAndroidBridgeMachine::try_admit(23u32, true, true);
    if rejected.is_some() {
        return false;
    }
    let Some((mut m, posture_permit)) = VerifiedAndroidBridgeMachine::try_admit(34u32, true, true) else {
        return false;
    };
    let (tier, attested, ceiling, g0) = posture_permit.consume();
    let is_sb = match tier {
        AndroidSecurityTier::StrongBoxHardware => true,
        _ => false,
    };
    if !is_sb || !attested || ceiling != Q32_ONE || g0 != 1u64 {
        return false;
    }
    if m.try_authorize_push_wake(86usize, 0xCAFEu64).is_ok() {
        return false;
    }
    let Ok(wake_permit) = m.try_authorize_push_wake(128usize, 0xCAFEu64) else {
        return false;
    };
    let (p_len, h_len, c_len, w_tag) = wake_permit.consume();
    if p_len != 128usize || h_len != 86usize || c_len != 42usize || w_tag != 0xCAFEu64 {
        return false;
    }
    if m.try_authorize_push_wake(128usize, 0xCAFEu64).is_ok() {
        return false;
    }
    let bg_duty = m.set_l2_radio_posture(false, 0u64, 75u8);
    if bg_duty != 0u8 {
        return false;
    }
    let Some(p1) = m.issue_net_gen_permit() else {
        return false;
    };
    let Some(p2) = m.issue_net_gen_permit() else {
        return false;
    };
    if m.verify_and_consume_net_gen_permit(p1) {
        return false;
    }
    m.verify_and_consume_net_gen_permit(p2)
}

} // verus!

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn api_below_24_fails_closed_at_machine_admission() {
        for api in [0, 19, 21, 23] {
            assert!(VerifiedAndroidBridgeMachine::try_admit(api, true, true).is_none());
            let p = classify_android_security(api, true, true);
            assert_eq!(p.tier, AndroidSecurityTier::UnsupportedApi);
            assert!(!p.hardware_attested);
            assert_eq!(p.eigentrust_ceiling_q32, 0);
        }
    }

    #[test]
    fn posture_permits_enforce_missing_self_tee_and_strongbox_tiers() {
        let (sw_m, sw_p) = VerifiedAndroidBridgeMachine::try_admit(34, false, false).unwrap();
        let (tier, attested, ceiling, node_gen) = sw_p.consume();
        assert_eq!(tier, AndroidSecurityTier::SoftwareMissingSelf);
        assert!(!attested);
        assert_eq!(ceiling, MISSING_SELF_CEILING_Q32);
        assert!(ceiling < TAU_TRUSTED_Q32);
        assert_eq!(node_gen, 1);
        assert!(sw_m.security_profile().supports_security_level_api());

        let (tee_m, tee_p) = VerifiedAndroidBridgeMachine::try_admit(27, true, true).unwrap();
        assert_eq!(tee_p.consume().0, AndroidSecurityTier::TeeHardware);
        assert!(!tee_m.security_profile().supports_security_level_api());

        let (mut sb_m, sb_p) = VerifiedAndroidBridgeMachine::try_admit(34, true, true).unwrap();
        assert_eq!(sb_p.consume().0, AndroidSecurityTier::StrongBoxHardware);
        assert!(sb_m.reconfigure_node(23, false, false).is_none());
        let p2 = sb_m.reconfigure_node(35, false, true).unwrap();
        let (t2, att2, ceil2, gen2) = p2.consume();
        assert_eq!(t2, AndroidSecurityTier::TeeHardware);
        assert!(att2);
        assert_eq!(ceil2, Q32_ONE);
        assert_eq!(gen2, 2);
        assert_eq!(sb_m.node_gen(), 2);
        assert_eq!(sb_m.net_gen(), 2);
        assert_eq!(sb_m.pump_gen(), 2);
    }

    #[test]
    fn law2_quiescent_push_absorbs_malformed_and_duplicate_wakes_and_zeros_bg_ble_duty() {
        let mut m = VerifiedAndroidBridgeMachine::new_baseline();
        assert_eq!(m.try_authorize_push_wake(0, 11).unwrap_err(), "too_short");
        assert_eq!(m.try_authorize_push_wake(85, 11).unwrap_err(), "too_short");
        assert_eq!(
            m.try_authorize_push_wake(86, 11).unwrap_err(),
            "missing_ciphertext"
        );
        assert_eq!(
            m.try_authorize_push_wake(4097, 11).unwrap_err(),
            "oversized"
        );

        let permit = m.try_authorize_push_wake(87, 0xABCD_1234).unwrap();
        assert_eq!(permit.consume(), (87, 86, 1, 0xABCD_1234));
        assert_eq!(m.last_push_bytes(), 87);

        // Duplicate wake tag must emit 0 permits!
        assert_eq!(
            m.try_authorize_push_wake(120, 0xABCD_1234).unwrap_err(),
            "duplicate_wake_tag"
        );
        assert_eq!(m.last_push_bytes(), 87);

        // Distinct wake tag at upper 4096 B bound succeeds.
        let max_permit = m.try_authorize_push_wake(4096, 0xABCD_5678).unwrap();
        assert_eq!(max_permit.consume(), (4096, 86, 4010, 0xABCD_5678));

        // Backgrounded with 0 impulse forces 0% active L2 BLE scan duty.
        assert_eq!(m.set_l2_radio_posture(true, 0, 60), 60);
        assert_eq!(m.ble_active_scan_duty(), 60);
        assert_eq!(m.set_l2_radio_posture(false, 15_000, 40), 40);
        assert_eq!(m.set_l2_radio_posture(false, 0, 80), 0);
        assert!(!m.fg_visible());
        assert_eq!(m.impulse_ms(), 0);
        assert_eq!(m.ble_active_scan_duty(), 0);
    }

    #[test]
    fn law1_and_law3_ring_clamps_and_linear_net_gen_fencing() {
        let (mut m, p0) = VerifiedAndroidBridgeMachine::try_admit(34, true, true).unwrap();
        let _ = p0.consume();

        assert_eq!(m.clamp_and_record_event_ring(0, 999), 1);
        assert_eq!(m.event_ring_len(), 256);
        assert_eq!(m.clamp_and_record_event_ring(500, 42), 256);
        assert_eq!(m.event_ring_len(), 42);

        assert_eq!(m.clamp_ble_drain_batch(0), 1);
        assert_eq!(m.clamp_ble_drain_batch(99), 64);
        assert_eq!(m.ble_drain_batch(), 64);

        let g_pump = m.advance_pump_gen();
        assert_eq!(g_pump, 2);
        assert_eq!(m.pump_gen(), 2);

        let net1 = m.issue_net_gen_permit().unwrap();
        assert_eq!(net1.node_gen(), 1);
        assert_eq!(net1.net_gen(), 2);
        let net2 = m.issue_net_gen_permit().unwrap();
        assert_eq!(net2.net_gen(), 3);

        // Stale net1 permit rejected; active net2 permit accepted; cross-node permit rejected after reconfigure!
        assert!(!m.verify_and_consume_net_gen_permit(net1));
        assert!(m.verify_and_consume_net_gen_permit(net2));

        let net_before_reinit = m.issue_net_gen_permit().unwrap();
        let p_reinit = m.reconfigure_node(34, true, true).unwrap();
        let _ = p_reinit.consume();
        assert!(!m.verify_and_consume_net_gen_permit(net_before_reinit));
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::solver(z3)]
    fn prove_verified_android_bridge_machine_laws() {
        let sdk: u32 = kani::any();
        let has_sb: bool = kani::any();
        let is_tee: bool = kani::any();

        match VerifiedAndroidBridgeMachine::try_admit(sdk, has_sb, is_tee) {
            None => {
                assert!(sdk < ANDROID_MIN_SUPPORTED_API);
            }
            Some((mut m, posture)) => {
                assert!(sdk >= ANDROID_MIN_SUPPORTED_API);
                let (_tier, attested, ceiling, ngen) = posture.consume();
                assert_eq!(ngen, 1);
                if !attested {
                    assert!(ceiling < TAU_TRUSTED_Q32);
                } else {
                    assert_eq!(ceiling, Q32_ONE);
                }

                let fg: bool = kani::any();
                let imp: u64 = kani::any();
                let req_duty: u8 = kani::any();
                let duty = m.set_l2_radio_posture(fg, imp, req_duty);
                assert!(duty <= 100);
                if !fg && imp == 0 {
                    assert_eq!(duty, 0);
                }

                let len: usize = kani::any();
                let tag: u64 = kani::any();
                kani::assume(len <= 4160 && tag != 0);
                let res = m.try_authorize_push_wake(len, tag);
                if len <= RFC8291_MIN_HEADER_BYTES || len > UNIFIED_PUSH_MAX_ENVELOPE_BYTES {
                    assert!(res.is_err());
                } else {
                    let wake = res.unwrap();
                    let (plen, hlen, clen, wtag) = wake.consume();
                    assert_eq!(plen, len);
                    assert_eq!(hlen, 86);
                    assert_eq!(hlen + clen, plen);
                    assert_eq!(wtag, tag);
                    assert!(m.try_authorize_push_wake(len, tag).is_err());
                }

                let p_stale = m.issue_net_gen_permit().unwrap();
                let p_fresh = m.issue_net_gen_permit().unwrap();
                assert!(!m.verify_and_consume_net_gen_permit(p_stale));
                assert!(m.verify_and_consume_net_gen_permit(p_fresh));
            }
        }
    }
}
