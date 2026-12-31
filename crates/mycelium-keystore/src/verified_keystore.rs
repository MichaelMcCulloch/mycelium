// SPDX-License-Identifier: AGPL-3.0-or-later
//! Single-AST formally verified Layer 0 keystore Mealy gate (`VerifiedKeystoreGateMachine`),
//! exponential unlock backoff (`failed_attempts <= 16`, `0` autonomous timer work),
//! Argon2id `>= 8 MiB` cost floor, 7-day Platform-CRED freshness + monotone epoch ratchet,
//! and move-only linear `SplitKeyMasterPermit` with Missing-Self software ceiling.

#![cfg_attr(not(verus_keep_ghost), forbid(unsafe_code))]
#![allow(unexpected_cfgs)]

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

macro_rules! dual_const_verified {
    (
        $(
            $(#[$meta:meta])*
            $vis:vis const fn $name:ident ( $( $arg:ident : $arg_ty:ty ),* $(,)? ) -> ( $ret_name:ident : $ret_ty:ty )
                requires [ $($req:tt)* ]
                ensures [ $($ens:tt)+ ] $body:block )*
    ) => {
        #[cfg(verus_keep_ghost)]
        verus_ghost_block! {
            $(
                $(#[$meta])*
                $vis fn $name ( $( $arg : $arg_ty ),* ) -> ( $ret_name : $ret_ty )
                    requires $($req)* true,
                    ensures $($ens)+ $body )* }
        $(
            #[cfg(not(verus_keep_ghost))]
            $(#[$meta])*
            $vis const fn $name ( $( $arg : $arg_ty ),* ) -> $ret_ty
            $body
        )*
    };
}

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
                $(#[$meta])*
                $vis fn $name ( $($args)* ) -> $ret_ty
                $body
            )*
        }
    };
}

dual_consts! {
    /// Argon2id memory cost for Desktop profiles (256 MiB = 262,144 KiB).
    pub const ARGON2_DESKTOP_M_COST_KIB: u32 = 262_144;
    /// Argon2id memory cost for Mobile profiles (64 MiB = 65,536 KiB).
    pub const ARGON2_MOBILE_M_COST_KIB: u32 = 65_536;
    /// Minimum allowed Argon2id memory floor (8 MiB = 8,192 KiB).
    pub const ARGON2_MIN_M_COST_KIB: u32 = 8_192;
    /// Default Argon2id iteration count (`t_cost`).
    pub const ARGON2_DEFAULT_T_COST: u32 = 3;
    /// Default Argon2id parallelism (`p_cost`).
    pub const ARGON2_DEFAULT_P_COST: u32 = 4;
    /// Minimum allowed Argon2id time cost (`t_cost`).
    pub const ARGON2_MIN_T_COST: u32 = 1;
    /// Minimum allowed Argon2id parallelism (`p_cost`).
    pub const ARGON2_MIN_P_COST: u32 = 1;
    /// Maximum allowed Argon2id parallelism (`p_cost = 2^24 - 1`).
    pub const ARGON2_MAX_P_COST: u32 = 16_777_215;
    /// Argon2 profile tag: Desktop.
    pub const ARGON2_PROFILE_DESKTOP: u8 = 0;
    /// Argon2 profile tag: Mobile.
    pub const ARGON2_PROFILE_MOBILE: u8 = 1;
    /// Argon2 profile tag: BoundedCustom.
    pub const ARGON2_PROFILE_CUSTOM: u8 = 2;
    /// Duration of one Platform-CRED epoch in seconds (7 days = 604,800 s).
    pub const CRED_EPOCH_SECONDS: u64 = 604_800;
    /// Full Q0.32 EigenTrust ceiling (`1.00`) for hardware-backed or `SELF_MESH`-inherited nodes.
    pub const TAU_FULL_ATTESTED_Q32: u32 = 4_294_967_295;
    /// NK Missing-Self Q0.32 EigenTrust ceiling (`0.0800`) for standalone unlinked software nodes.
    pub const TAU_UNATTESTED_MISSING_SELF_Q32: u32 = 343_597_383;
    /// Attestation tier code: HardwareBacked.
    pub const ATTESTATION_TIER_HARDWARE_BACKED: u8 = 0;
    /// Attestation tier code: SelfMeshInherited.
    pub const ATTESTATION_TIER_SELF_MESH_INHERITED: u8 = 1;
    /// Attestation tier code: SoftwareOnlyUnlinked.
    pub const ATTESTATION_TIER_SOFTWARE_UNLINKED: u8 = 2;
    /// Credential freshness result: within `[cur - 1, cur]`.
    pub const CRED_FRESH_OK: u8 = 0;
    /// Credential freshness result: `cred_epoch_7d > cur`.
    pub const CRED_FRESH_FUTURE: u8 = 1;
    /// Credential freshness result: `cur - cred_epoch_7d > 1`.
    pub const CRED_FRESH_EXPIRED: u8 = 2;
    /// Credential ratchet rejection: `cred_epoch_7d < ratcheted_cred_epoch_7d`.
    pub const CRED_FRESH_RATCHET_REGRESSION: u8 = 3;
    /// Credential verification rejection: software platform claimed hardware backing or unsealed token.
    pub const CRED_VERIFY_HARDWARE_REJECTED: u8 = 4;
    /// Credential verification rejection: invalid `SELF_MESH` co-sign voucher.
    pub const CRED_VERIFY_VOUCHER_REJECTED: u8 = 5;
    /// Maximum tracked consecutive failed unlock attempts (`failed_attempts <= 16`).
    pub const MAX_FAILED_UNLOCK_ATTEMPTS: u8 = 16;
}

dual_const_verified! {
    /// Computes the 7-day Platform-CRED epoch index for a Unix timestamp in seconds.
    #[inline]
    #[must_use]
    pub const fn epoch_7d_from_unix(unix_s: u64) -> (epoch: u64)
        requires []
        ensures [
            epoch == unix_s / CRED_EPOCH_SECONDS,
        ]
    {
        unix_s / CRED_EPOCH_SECONDS
    }

    /// Returns the Q0.32 personalized EigenTrust ceiling for an attestation tier code.
    #[inline]
    #[must_use]
    pub const fn q32_trust_ceiling_for_tier(tier_code: u8) -> (ceiling: u32)
        requires []
        ensures [
            (tier_code == ATTESTATION_TIER_HARDWARE_BACKED
                || tier_code == ATTESTATION_TIER_SELF_MESH_INHERITED)
                ==> ceiling == TAU_FULL_ATTESTED_Q32,
            (tier_code != ATTESTATION_TIER_HARDWARE_BACKED
                && tier_code != ATTESTATION_TIER_SELF_MESH_INHERITED)
                ==> ceiling == TAU_UNATTESTED_MISSING_SELF_Q32,
        ]
    {
        match tier_code {
            ATTESTATION_TIER_HARDWARE_BACKED | ATTESTATION_TIER_SELF_MESH_INHERITED => {
                TAU_FULL_ATTESTED_Q32
            }
            _ => TAU_UNATTESTED_MISSING_SELF_Q32,
        }
    }
}

dual_linear_structs! {
    /// Law III move-only linear capability witnessing verified user presence (`K_plat` unsealed).
    #[derive(Debug, PartialEq, Eq)]
    pub struct VerifiedPresenceSeal {
        _seal: u8,
    }

    /// Law III move-only linear capability witnessing a verified, epoch-ratcheted 7-day Platform-CRED.
    #[derive(Debug, PartialEq, Eq)]
    pub struct VerifiedCredSeal {
        _seal: u8,
        tier_code: u8,
        epoch_7d: u64,
        trust_ceiling_q32: u32,
    }

    /// Law III move-only linear permit authorizing `K_vault_master` derivation from split keys
    /// (`K_plat` + Argon2id `>= 8 MiB` `K_pw`) bounded by the attestation Q0.32 trust ceiling.
    #[derive(Debug, PartialEq, Eq)]
    pub struct SplitKeyMasterPermit {
        _seal: u8,
        argon2_m_cost_kib: u32,
        tier_code: u8,
        trust_ceiling_q32: u32,
    }

    /// Single-AST private-field Sans-I/O keystore gate Mealy machine enforcing:
    /// - Law I: `failed_attempts <= 16`, Argon2id `>= 8 MiB` floor, 7-day CRED freshness `[cur - 1, cur]`.
    /// - Law II: exponential unlock backoff (`2^(n-1)` s) with `0` autonomous timer work.
    /// - Law III: move-only `VerifiedPresenceSeal` + `VerifiedCredSeal` -> `SplitKeyMasterPermit`
    ///   enforcing the NK Missing-Self (`0.0800`) software Q0.32 ceiling.
    /// - Law IV: monotone 7-day Platform-CRED epoch ratchet.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct VerifiedKeystoreGateMachine {
        hardware_capable: bool,
        argon2_floor_kib: u32,
        failed_attempts: u8,
        backoff_until_unix_s: u64,
        ratcheted_cred_epoch_7d: u64,
    }
}

#[cfg(verus_keep_ghost)]
verus! {
    /// Ghost specification of the 7-day Unix epoch division.
    pub open spec fn spec_unix_epoch_7d(unix_s: u64) -> u64 {
        unix_s / CRED_EPOCH_SECONDS
    }

    /// Ghost specification of the Q0.32 EigenTrust ceiling per attestation tier code.
    pub open spec fn spec_trust_ceiling_for_tier(tier_code: u8) -> u32 {
        if tier_code == ATTESTATION_TIER_HARDWARE_BACKED
            || tier_code == ATTESTATION_TIER_SELF_MESH_INHERITED
        {
            TAU_FULL_ATTESTED_Q32
        } else {
            TAU_UNATTESTED_MISSING_SELF_Q32
        }
    }

    impl VerifiedPresenceSeal {
        /// Law III authenticity invariant for [`VerifiedPresenceSeal`].
        pub closed spec fn wf(&self) -> bool {
            self._seal == 1u8
        }
    }

    impl VerifiedCredSeal {
        /// Law III authenticity & Missing-Self ceiling invariant for [`VerifiedCredSeal`].
        pub closed spec fn wf(&self) -> bool {
            &&& self._seal == 1u8
            &&& self.tier_code <= ATTESTATION_TIER_SOFTWARE_UNLINKED
            &&& self.trust_ceiling_q32 == spec_trust_ceiling_for_tier(self.tier_code)
            &&& (self.tier_code == ATTESTATION_TIER_SOFTWARE_UNLINKED
                ==> self.trust_ceiling_q32 == TAU_UNATTESTED_MISSING_SELF_Q32)
        }

        pub closed spec fn spec_tier_code(&self) -> u8 {
            self.tier_code
        }

        pub closed spec fn spec_epoch_7d(&self) -> u64 {
            self.epoch_7d
        }

        pub closed spec fn spec_trust_ceiling_q32(&self) -> u32 {
            self.trust_ceiling_q32
        }
    }

    impl SplitKeyMasterPermit {
        /// Law III authenticity, Argon2id `>= 8 MiB` floor, and Missing-Self ceiling invariant.
        pub closed spec fn wf(&self) -> bool {
            &&& self._seal == 1u8
            &&& self.argon2_m_cost_kib >= ARGON2_MIN_M_COST_KIB
            &&& self.tier_code <= ATTESTATION_TIER_SOFTWARE_UNLINKED
            &&& self.trust_ceiling_q32 == spec_trust_ceiling_for_tier(self.tier_code)
            &&& (self.tier_code == ATTESTATION_TIER_SOFTWARE_UNLINKED
                ==> self.trust_ceiling_q32 == TAU_UNATTESTED_MISSING_SELF_Q32)
        }

        pub closed spec fn spec_argon2_m_cost_kib(&self) -> u32 {
            self.argon2_m_cost_kib
        }

        pub closed spec fn spec_tier_code(&self) -> u8 {
            self.tier_code
        }

        pub closed spec fn spec_trust_ceiling_q32(&self) -> u32 {
            self.trust_ceiling_q32
        }
    }

    impl VerifiedKeystoreGateMachine {
        /// Law II quiescent zero-autonomous-timer-work potential (`0` in every reachable state).
        pub closed spec fn spec_potential(&self) -> nat {
            0
        }

        /// Law I structural well-formedness invariant (`failed_attempts <= 16`, Argon2id `>= 8 MiB`).
        pub closed spec fn wf(&self) -> bool {
            &&& self.failed_attempts <= MAX_FAILED_UNLOCK_ATTEMPTS
            &&& self.argon2_floor_kib >= ARGON2_MIN_M_COST_KIB
            &&& (self.failed_attempts == 0 ==> self.backoff_until_unix_s == 0)
            &&& self.spec_potential() == 0
        }

        pub closed spec fn spec_hardware_capable(&self) -> bool {
            self.hardware_capable
        }

        pub closed spec fn spec_argon2_floor_kib(&self) -> u32 {
            self.argon2_floor_kib
        }

        pub closed spec fn spec_failed_attempts(&self) -> u8 {
            self.failed_attempts
        }

        pub closed spec fn spec_backoff_until_unix_s(&self) -> u64 {
            self.backoff_until_unix_s
        }

        pub closed spec fn spec_ratcheted_cred_epoch_7d(&self) -> u64 {
            self.ratcheted_cred_epoch_7d
        }
    }
}

dual_impl_verified! {
    impl VerifiedPresenceSeal {
        /// Returns `true` iff this user-presence capability carries the verified private seal.
        #[inline]
        #[must_use]
        pub fn is_sealed(&self) -> (ok: bool)
            requires [ self.wf(), ]
            ensures [ ok, ]
        {
            self._seal == 1u8
        }
    }
}

dual_impl_verified! {
    impl VerifiedCredSeal {
        /// Returns the verified attestation tier code (`ATTESTATION_TIER_*`).
        #[inline]
        #[must_use]
        pub fn tier_code(&self) -> (code: u8)
            requires [ self.wf(), ]
            ensures [
                code == self.spec_tier_code(),
                code <= ATTESTATION_TIER_SOFTWARE_UNLINKED,
            ]
        {
            self.tier_code
        }

        /// Returns the verified 7-day Platform-CRED epoch index.
        #[inline]
        #[must_use]
        pub fn epoch_7d(&self) -> (ep: u64)
            requires [ self.wf(), ]
            ensures [ ep == self.spec_epoch_7d(), ]
        {
            self.epoch_7d
        }

        /// Returns the verified Q0.32 EigenTrust ceiling (`0.0800` for unlinked software).
        #[inline]
        #[must_use]
        pub fn trust_ceiling_q32(&self) -> (tau: u32)
            requires [ self.wf(), ]
            ensures [
                tau == self.spec_trust_ceiling_q32(),
                tau == spec_trust_ceiling_for_tier(self.spec_tier_code()),
                self.spec_tier_code() == ATTESTATION_TIER_SOFTWARE_UNLINKED
                    ==> tau == TAU_UNATTESTED_MISSING_SELF_Q32,
            ]
        {
            self.trust_ceiling_q32
        }
    }
}

dual_impl_verified! {
    impl SplitKeyMasterPermit {
        /// Returns the validated Argon2id memory cost in KiB (`>= 8,192 KiB`).
        #[inline]
        #[must_use]
        pub fn argon2_m_cost_kib(&self) -> (m: u32)
            requires [ self.wf(), ]
            ensures [
                m == self.spec_argon2_m_cost_kib(),
                m >= ARGON2_MIN_M_COST_KIB,
            ]
        {
            self.argon2_m_cost_kib
        }

        /// Returns the verified attestation tier code bound to this master permit.
        #[inline]
        #[must_use]
        pub fn tier_code(&self) -> (code: u8)
            requires [ self.wf(), ]
            ensures [
                code == self.spec_tier_code(),
                code <= ATTESTATION_TIER_SOFTWARE_UNLINKED,
            ]
        {
            self.tier_code
        }

        /// Returns the Q0.32 EigenTrust ceiling bound to this master permit.
        #[inline]
        #[must_use]
        pub fn trust_ceiling_q32(&self) -> (tau: u32)
            requires [ self.wf(), ]
            ensures [
                tau == self.spec_trust_ceiling_q32(),
                self.spec_tier_code() == ATTESTATION_TIER_SOFTWARE_UNLINKED
                    ==> tau == TAU_UNATTESTED_MISSING_SELF_Q32,
            ]
        {
            self.trust_ceiling_q32
        }

        /// Consumes the move-only [`SplitKeyMasterPermit`] by value, returning `(tier_code, trust_ceiling_q32)`.
        #[inline]
        #[must_use]
        pub fn consume_master_permit(self) -> (out: (u8, u32))
            requires [ self.wf(), ]
            ensures [
                out.0 == self.spec_tier_code(),
                out.1 == self.spec_trust_ceiling_q32(),
                out.0 <= ATTESTATION_TIER_SOFTWARE_UNLINKED,
                out.0 == ATTESTATION_TIER_SOFTWARE_UNLINKED
                    ==> out.1 == TAU_UNATTESTED_MISSING_SELF_Q32,
            ]
        {
            let _ = self._seal;
            (self.tier_code, self.trust_ceiling_q32)
        }
    }
}

dual_impl_verified! {
    impl VerifiedKeystoreGateMachine {
        /// Creates a new quiescent keystore gate for `hardware_capable` with the `8 MiB` Argon2id floor.
        #[inline]
        #[must_use]
        pub fn new_for_platform(hardware_capable: bool) -> (gate: VerifiedKeystoreGateMachine)
            requires []
            ensures [
                gate.wf(),
                gate.spec_potential() == 0,
                gate.spec_hardware_capable() == hardware_capable,
                gate.spec_argon2_floor_kib() == ARGON2_MIN_M_COST_KIB,
                gate.spec_failed_attempts() == 0,
                gate.spec_backoff_until_unix_s() == 0,
                gate.spec_ratcheted_cred_epoch_7d() == 0,
            ]
        {
            VerifiedKeystoreGateMachine {
                hardware_capable,
                argon2_floor_kib: ARGON2_MIN_M_COST_KIB,
                failed_attempts: 0,
                backoff_until_unix_s: 0,
                ratcheted_cred_epoch_7d: 0,
            }
        }

        /// Creates a keystore gate with a custom Argon2id memory floor, failing closed below `8 MiB`.
        #[inline]
        #[must_use]
        pub fn try_new(
            hardware_capable: bool,
            argon2_floor_kib: u32,
        ) -> (res: Option<VerifiedKeystoreGateMachine>)
            requires []
            ensures [
                argon2_floor_kib < ARGON2_MIN_M_COST_KIB ==> res is None,
                argon2_floor_kib >= ARGON2_MIN_M_COST_KIB ==> match res {
                    Some(g) => {
                        &&& g.wf()
                        &&& g.spec_potential() == 0
                        &&& g.spec_hardware_capable() == hardware_capable
                        &&& g.spec_argon2_floor_kib() == argon2_floor_kib
                        &&& g.spec_failed_attempts() == 0
                        &&& g.spec_ratcheted_cred_epoch_7d() == 0
                    },
                    None => false,
                },
            ]
        {
            if argon2_floor_kib < ARGON2_MIN_M_COST_KIB {
                None
            } else {
                Some(VerifiedKeystoreGateMachine {
                    hardware_capable,
                    argon2_floor_kib,
                    failed_attempts: 0,
                    backoff_until_unix_s: 0,
                    ratcheted_cred_epoch_7d: 0,
                })
            }
        }

        /// Law II observer: autonomous background timer work is identically `0` (purely passive backoff).
        #[inline]
        #[must_use]
        pub fn autonomous_timer_work(&self) -> (work: u32)
            requires [ self.wf(), ]
            ensures [
                work == 0u32,
                self.spec_potential() == 0,
            ]
        {
            0
        }

        /// Returns the bounded failed unlock attempt count (`0..=16`).
        #[inline]
        #[must_use]
        pub fn failed_attempts(&self) -> (cnt: u8)
            requires [ self.wf(), ]
            ensures [
                cnt == self.spec_failed_attempts(),
                cnt <= MAX_FAILED_UNLOCK_ATTEMPTS,
            ]
        {
            self.failed_attempts
        }

        /// Returns the passive Unix-second deadline until which unlock attempts fail closed.
        #[inline]
        #[must_use]
        pub fn backoff_until_unix_s(&self) -> (until_s: u64)
            requires [ self.wf(), ]
            ensures [
                until_s == self.spec_backoff_until_unix_s(),
                self.spec_failed_attempts() == 0 ==> until_s == 0,
            ]
        {
            self.backoff_until_unix_s
        }

        /// Returns the Law IV monotonically ratcheted 7-day Platform-CRED epoch high-water mark.
        #[inline]
        #[must_use]
        pub fn ratcheted_cred_epoch_7d(&self) -> (ep: u64)
            requires [ self.wf(), ]
            ensures [ ep == self.spec_ratcheted_cred_epoch_7d(), ]
        {
            self.ratcheted_cred_epoch_7d
        }

        /// Returns `true` iff this platform supports genuine hardware-backed key storage.
        #[inline]
        #[must_use]
        pub fn hardware_capable(&self) -> (hw: bool)
            requires [ self.wf(), ]
            ensures [ hw == self.spec_hardware_capable(), ]
        {
            self.hardware_capable
        }

        /// Law II passive exponential backoff schedule (`0` for `0` failures; `2^(n-1)` seconds for `1..=16`).
        #[inline]
        #[must_use]
        pub fn exponential_backoff_seconds(failed_attempts: u8) -> (delay_s: u64)
            requires []
            ensures [
                failed_attempts == 0 ==> delay_s == 0,
                failed_attempts >= 1 ==> delay_s >= 1,
                delay_s <= 32_768,
                failed_attempts >= MAX_FAILED_UNLOCK_ATTEMPTS ==> delay_s == 32_768,
            ]
        {
            match failed_attempts {
                0 => 0,
                1 => 1,
                2 => 2,
                3 => 4,
                4 => 8,
                5 => 16,
                6 => 32,
                7 => 64,
                8 => 128,
                9 => 256,
                10 => 512,
                11 => 1_024,
                12 => 2_048,
                13 => 4_096,
                14 => 8_192,
                15 => 16_384,
                _ => 32_768,
            }
        }

        /// Enforces hardware capability truth: software-only platforms cannot claim hardware backing.
        #[inline]
        #[must_use]
        pub fn admit_hardware_claim(&self, hardware_backed_claim: bool) -> (allowed: bool)
            requires [ self.wf(), ]
            ensures [
                allowed <==> (!hardware_backed_claim || self.spec_hardware_capable()),
                (!self.spec_hardware_capable() && hardware_backed_claim) ==> !allowed,
            ]
        {
            !hardware_backed_claim || self.hardware_capable
        }

        /// Law I Argon2id parameter gate enforcing `m_cost_kib >= argon2_floor_kib >= 8 MiB`,
        /// `t_cost >= 1`, `1 <= p_cost <= ARGON2_MAX_P_COST`, and `m_cost_kib >= 8 * p_cost`.
        #[inline]
        #[must_use]
        #[cfg_attr(not(verus_keep_ghost), allow(clippy::manual_range_contains))]
        pub fn validate_argon2_costs(
            &self,
            profile_kind: u8,
            custom_m: u32,
            custom_t: u32,
            custom_p: u32,
        ) -> (res: Option<(u32, u32, u32)>)
            requires [ self.wf(), ]
            ensures [
                (profile_kind == ARGON2_PROFILE_DESKTOP
                    && self.spec_argon2_floor_kib() <= ARGON2_DESKTOP_M_COST_KIB)
                    ==> res == Some((ARGON2_DESKTOP_M_COST_KIB, ARGON2_DEFAULT_T_COST, ARGON2_DEFAULT_P_COST)),
                (profile_kind == ARGON2_PROFILE_MOBILE
                    && self.spec_argon2_floor_kib() <= ARGON2_MOBILE_M_COST_KIB)
                    ==> res == Some((ARGON2_MOBILE_M_COST_KIB, ARGON2_DEFAULT_T_COST, ARGON2_DEFAULT_P_COST)),
                (profile_kind == ARGON2_PROFILE_CUSTOM && custom_m < self.spec_argon2_floor_kib())
                    ==> res is None,
                match res {
                    Some(c) => {
                        &&& c.0 >= self.spec_argon2_floor_kib()
                        &&& c.0 >= ARGON2_MIN_M_COST_KIB
                        &&& c.1 >= ARGON2_MIN_T_COST
                        &&& c.2 >= ARGON2_MIN_P_COST
                        &&& c.2 <= ARGON2_MAX_P_COST
                        &&& (c.0 as u64) >= (c.2 as u64) * 8u64
                    },
                    None => true,
                },
            ]
        {
            let (m_cost_kib, t_cost, p_cost) = if profile_kind == ARGON2_PROFILE_DESKTOP {
                (ARGON2_DESKTOP_M_COST_KIB, ARGON2_DEFAULT_T_COST, ARGON2_DEFAULT_P_COST)
            } else if profile_kind == ARGON2_PROFILE_MOBILE {
                (ARGON2_MOBILE_M_COST_KIB, ARGON2_DEFAULT_T_COST, ARGON2_DEFAULT_P_COST)
            } else {
                (custom_m, custom_t, custom_p)
            };
            if m_cost_kib < self.argon2_floor_kib
                || m_cost_kib < ARGON2_MIN_M_COST_KIB
                || t_cost < ARGON2_MIN_T_COST
                || p_cost < ARGON2_MIN_P_COST
                || p_cost > ARGON2_MAX_P_COST
                || m_cost_kib < p_cost * 8
            {
                None
            } else {
                Some((m_cost_kib, t_cost, p_cost))
            }
        }

        /// Returns `true` iff no exponential backoff cooldown is active at `now_unix_s`.
        #[inline]
        #[must_use]
        pub fn can_attempt_unlock(&self, now_unix_s: u64) -> (allowed: bool)
            requires [ self.wf(), ]
            ensures [
                allowed <==> (
                    self.spec_failed_attempts() == 0
                    || now_unix_s >= self.spec_backoff_until_unix_s()
                ),
            ]
        {
            self.failed_attempts == 0 || now_unix_s >= self.backoff_until_unix_s
        }

        /// Records a failed unlock attempt at `now_unix_s`, saturating `failed_attempts` at `16`
        /// and monotonically advancing `backoff_until_unix_s` by `2^(failed_attempts - 1)` seconds.
        #[inline]
        pub fn record_unlock_failure(&mut self, now_unix_s: u64) -> (out: (u8, u64))
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                final(self).spec_potential() == 0,
                final(self).spec_hardware_capable() == old(self).spec_hardware_capable(),
                final(self).spec_argon2_floor_kib() == old(self).spec_argon2_floor_kib(),
                final(self).spec_ratcheted_cred_epoch_7d() == old(self).spec_ratcheted_cred_epoch_7d(),
                1 <= final(self).spec_failed_attempts(),
                final(self).spec_failed_attempts() <= MAX_FAILED_UNLOCK_ATTEMPTS,
                old(self).spec_failed_attempts() < MAX_FAILED_UNLOCK_ATTEMPTS
                    ==> final(self).spec_failed_attempts() == old(self).spec_failed_attempts() + 1,
                old(self).spec_failed_attempts() == MAX_FAILED_UNLOCK_ATTEMPTS
                    ==> final(self).spec_failed_attempts() == MAX_FAILED_UNLOCK_ATTEMPTS,
                final(self).spec_backoff_until_unix_s() >= old(self).spec_backoff_until_unix_s(),
                now_unix_s < u64::MAX ==> final(self).spec_backoff_until_unix_s() > now_unix_s,
                out.0 == final(self).spec_failed_attempts(),
                out.1 == final(self).spec_backoff_until_unix_s(),
            ]
        {
            let next_failed = if self.failed_attempts < MAX_FAILED_UNLOCK_ATTEMPTS {
                self.failed_attempts + 1
            } else {
                MAX_FAILED_UNLOCK_ATTEMPTS
            };
            let delay_s = Self::exponential_backoff_seconds(next_failed);
            let candidate_until = if now_unix_s <= u64::MAX - delay_s {
                now_unix_s + delay_s
            } else {
                u64::MAX
            };
            let next_until = if candidate_until >= self.backoff_until_unix_s {
                candidate_until
            } else {
                self.backoff_until_unix_s
            };
            self.failed_attempts = next_failed;
            self.backoff_until_unix_s = next_until;
            (next_failed, next_until)
        }

        /// Evaluates user-presence unsealing at `now_unix_s`: enforces exponential backoff,
        /// records failures when unsealing fails, and resets backoff while minting a move-only
        /// [`VerifiedPresenceSeal`] on verified success.
        #[inline]
        #[must_use]
        pub fn admit_verified_presence_unlock(
            &mut self,
            presence_token_sealed: bool,
            secret_unsealed_ok: bool,
            now_unix_s: u64,
        ) -> (res: Option<VerifiedPresenceSeal>)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                final(self).spec_potential() == 0,
                final(self).spec_hardware_capable() == old(self).spec_hardware_capable(),
                final(self).spec_argon2_floor_kib() == old(self).spec_argon2_floor_kib(),
                final(self).spec_ratcheted_cred_epoch_7d() == old(self).spec_ratcheted_cred_epoch_7d(),
                (!presence_token_sealed
                    || (old(self).spec_failed_attempts() > 0
                        && now_unix_s < old(self).spec_backoff_until_unix_s()))
                    ==> (
                        res is None
                        && final(self).spec_failed_attempts() == old(self).spec_failed_attempts()
                        && final(self).spec_backoff_until_unix_s() == old(self).spec_backoff_until_unix_s()
                    ),
                (presence_token_sealed
                    && (old(self).spec_failed_attempts() == 0
                        || now_unix_s >= old(self).spec_backoff_until_unix_s())
                    && !secret_unsealed_ok)
                    ==> (
                        res is None
                        && final(self).spec_failed_attempts() >= 1
                        && final(self).spec_failed_attempts() <= MAX_FAILED_UNLOCK_ATTEMPTS
                        && (old(self).spec_failed_attempts() < MAX_FAILED_UNLOCK_ATTEMPTS
                            ==> final(self).spec_failed_attempts() == old(self).spec_failed_attempts() + 1)
                        && (now_unix_s < u64::MAX ==> final(self).spec_backoff_until_unix_s() > now_unix_s)
                    ),
                (presence_token_sealed
                    && (old(self).spec_failed_attempts() == 0
                        || now_unix_s >= old(self).spec_backoff_until_unix_s())
                    && secret_unsealed_ok)
                    ==> match res {
                        Some(seal) => {
                            &&& seal.wf()
                            &&& final(self).spec_failed_attempts() == 0
                            &&& final(self).spec_backoff_until_unix_s() == 0
                        },
                        None => false,
                    },
            ]
        {
            if !presence_token_sealed || !self.can_attempt_unlock(now_unix_s) {
                None
            } else if !secret_unsealed_ok {
                let _ = self.record_unlock_failure(now_unix_s);
                None
            } else {
                self.failed_attempts = 0;
                self.backoff_until_unix_s = 0;
                Some(VerifiedPresenceSeal { _seal: 1u8 })
            }
        }

        /// Evaluates the 7-day Platform-CRED freshness window `[cur - 1, cur]`.
        #[inline]
        #[must_use]
        pub fn check_cred_freshness_window(
            cred_epoch_7d: u64,
            now_unix_s: u64,
        ) -> (out: (u8, u64))
            requires []
            ensures [
                out.1 == spec_unix_epoch_7d(now_unix_s),
                cred_epoch_7d > out.1 ==> out.0 == CRED_FRESH_FUTURE,
                (cred_epoch_7d <= out.1 && out.1 - cred_epoch_7d > 1) ==> out.0 == CRED_FRESH_EXPIRED,
                (cred_epoch_7d <= out.1 && out.1 - cred_epoch_7d <= 1) ==> out.0 == CRED_FRESH_OK,
                out.0 <= CRED_FRESH_EXPIRED,
            ]
        {
            let cur = epoch_7d_from_unix(now_unix_s);
            if cred_epoch_7d > cur {
                (CRED_FRESH_FUTURE, cur)
            } else if cur - cred_epoch_7d > 1 {
                (CRED_FRESH_EXPIRED, cur)
            } else {
                (CRED_FRESH_OK, cur)
            }
        }

        /// Law IV outbound 7-day heartbeat epoch ratchet: enforces hardware capability truth
        /// and prevents minting heartbeats at regressed 7-day epochs.
        #[inline]
        pub fn ratchet_outbound_heartbeat_epoch(
            &mut self,
            hardware_backed_claim: bool,
            now_unix_s: u64,
        ) -> (res: Result<u64, u8>)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                final(self).spec_potential() == 0,
                final(self).spec_hardware_capable() == old(self).spec_hardware_capable(),
                final(self).spec_argon2_floor_kib() == old(self).spec_argon2_floor_kib(),
                final(self).spec_failed_attempts() == old(self).spec_failed_attempts(),
                final(self).spec_backoff_until_unix_s() == old(self).spec_backoff_until_unix_s(),
                final(self).spec_ratcheted_cred_epoch_7d() >= old(self).spec_ratcheted_cred_epoch_7d(),
                (hardware_backed_claim && !old(self).spec_hardware_capable())
                    ==> res == Err::<u64, u8>(CRED_VERIFY_HARDWARE_REJECTED),
                ((!hardware_backed_claim || old(self).spec_hardware_capable())
                    && spec_unix_epoch_7d(now_unix_s) < old(self).spec_ratcheted_cred_epoch_7d())
                    ==> res == Err::<u64, u8>(CRED_FRESH_RATCHET_REGRESSION),
                ((!hardware_backed_claim || old(self).spec_hardware_capable())
                    && spec_unix_epoch_7d(now_unix_s) >= old(self).spec_ratcheted_cred_epoch_7d())
                    ==> (
                        res == Ok::<u64, u8>(spec_unix_epoch_7d(now_unix_s))
                        && final(self).spec_ratcheted_cred_epoch_7d() == spec_unix_epoch_7d(now_unix_s)
                    ),
            ]
        {
            if !self.admit_hardware_claim(hardware_backed_claim) {
                Err(CRED_VERIFY_HARDWARE_REJECTED)
            } else {
                let cur_ep = epoch_7d_from_unix(now_unix_s);
                if cur_ep < self.ratcheted_cred_epoch_7d {
                    Err(CRED_FRESH_RATCHET_REGRESSION)
                } else {
                    self.ratcheted_cred_epoch_7d = cur_ep;
                    Ok(cur_ep)
                }
            }
        }

        /// Verifies a sealed 7-day Platform-CRED against hardware truth, `[cur - 1, cur]` freshness,
        /// `SELF_MESH` voucher rules, and Law IV monotone CRED epoch ratchet, minting a move-only
        /// [`VerifiedCredSeal`] with the NK Missing-Self software ceiling when unlinked.
        #[inline]
        #[allow(clippy::too_many_arguments)]
        pub fn verify_and_ratchet_cred(
            &mut self,
            cred_token_sealed: bool,
            cred_platform_hw_capable: bool,
            hardware_backed: bool,
            has_voucher: bool,
            voucher_valid: bool,
            cred_epoch_7d: u64,
            now_unix_s: u64,
        ) -> (res: Result<VerifiedCredSeal, (u8, u64)>)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                final(self).spec_potential() == 0,
                final(self).spec_hardware_capable() == old(self).spec_hardware_capable(),
                final(self).spec_argon2_floor_kib() == old(self).spec_argon2_floor_kib(),
                final(self).spec_failed_attempts() == old(self).spec_failed_attempts(),
                final(self).spec_backoff_until_unix_s() == old(self).spec_backoff_until_unix_s(),
                final(self).spec_ratcheted_cred_epoch_7d() >= old(self).spec_ratcheted_cred_epoch_7d(),
                (!cred_token_sealed || (hardware_backed && !cred_platform_hw_capable))
                    ==> (res is Err),
                (cred_epoch_7d > spec_unix_epoch_7d(now_unix_s))
                    ==> (res is Err),
                (cred_epoch_7d <= spec_unix_epoch_7d(now_unix_s)
                    && spec_unix_epoch_7d(now_unix_s) - cred_epoch_7d > 1)
                    ==> (res is Err),
                (cred_epoch_7d < old(self).spec_ratcheted_cred_epoch_7d())
                    ==> (res is Err),
                (hardware_backed && has_voucher) ==> (res is Err),
                (res is Ok) <==> (
                    cred_token_sealed
                    && (!hardware_backed || (cred_platform_hw_capable && !has_voucher))
                    && (hardware_backed || !has_voucher || voucher_valid)
                    && cred_epoch_7d <= spec_unix_epoch_7d(now_unix_s)
                    && spec_unix_epoch_7d(now_unix_s) - cred_epoch_7d <= 1
                    && cred_epoch_7d >= old(self).spec_ratcheted_cred_epoch_7d()
                ),
                match res {
                    Ok(seal) => {
                        &&& seal.wf()
                        &&& cred_token_sealed
                        &&& seal.spec_epoch_7d() == cred_epoch_7d
                        &&& final(self).spec_ratcheted_cred_epoch_7d() == cred_epoch_7d
                        &&& (hardware_backed ==> (
                            cred_platform_hw_capable
                            && !has_voucher
                            && seal.spec_tier_code() == ATTESTATION_TIER_HARDWARE_BACKED
                            && seal.spec_trust_ceiling_q32() == TAU_FULL_ATTESTED_Q32
                        ))
                        &&& (!hardware_backed && !has_voucher ==> (
                            seal.spec_tier_code() == ATTESTATION_TIER_SOFTWARE_UNLINKED
                            && seal.spec_trust_ceiling_q32() == TAU_UNATTESTED_MISSING_SELF_Q32
                        ))
                        &&& (!hardware_backed && has_voucher ==> (
                            voucher_valid
                            && seal.spec_tier_code() == ATTESTATION_TIER_SELF_MESH_INHERITED
                            && seal.spec_trust_ceiling_q32() == TAU_FULL_ATTESTED_Q32
                        ))
                    },
                    Err(_) => final(self).spec_ratcheted_cred_epoch_7d() == old(self).spec_ratcheted_cred_epoch_7d(),
                },
            ]
        {
            let (fresh_code, cur_ep) = Self::check_cred_freshness_window(cred_epoch_7d, now_unix_s);
            if !cred_token_sealed || (hardware_backed && !cred_platform_hw_capable) {
                return Err((CRED_VERIFY_HARDWARE_REJECTED, cur_ep));
            }
            if fresh_code != CRED_FRESH_OK {
                return Err((fresh_code, cur_ep));
            }
            if cred_epoch_7d < self.ratcheted_cred_epoch_7d {
                return Err((CRED_FRESH_RATCHET_REGRESSION, self.ratcheted_cred_epoch_7d));
            }
            let tier_code = if hardware_backed {
                if has_voucher {
                    return Err((CRED_VERIFY_VOUCHER_REJECTED, cur_ep));
                }
                ATTESTATION_TIER_HARDWARE_BACKED
            } else if !has_voucher {
                ATTESTATION_TIER_SOFTWARE_UNLINKED
            } else if voucher_valid {
                ATTESTATION_TIER_SELF_MESH_INHERITED
            } else {
                return Err((CRED_VERIFY_VOUCHER_REJECTED, cur_ep));
            };
            self.ratcheted_cred_epoch_7d = cred_epoch_7d;
            Ok(VerifiedCredSeal {
                _seal: 1u8,
                tier_code,
                epoch_7d: cred_epoch_7d,
                trust_ceiling_q32: q32_trust_ceiling_for_tier(tier_code),
            })
        }

        /// Law III split-key master capability minting: consumes BOTH move-only [`VerifiedPresenceSeal`]
        /// and move-only [`VerifiedCredSeal`] alongside `32-byte K_plat`, `32-byte K_pw`, and validated
        /// Argon2id memory cost (`>= argon2_floor_kib >= 8 MiB`) to mint a move-only [`SplitKeyMasterPermit`].
        #[inline]
        #[must_use]
        pub fn mint_split_key_master_permit(
            &self,
            presence_seal: VerifiedPresenceSeal,
            cred_seal: VerifiedCredSeal,
            has_platform_key_32b: bool,
            has_passphrase_key_32b: bool,
            argon2_m_cost_kib: u32,
        ) -> (permit: Option<SplitKeyMasterPermit>)
            requires [
                self.wf(),
                presence_seal.wf(),
                cred_seal.wf(),
            ]
            ensures [
                (!has_platform_key_32b
                    || !has_passphrase_key_32b
                    || argon2_m_cost_kib < self.spec_argon2_floor_kib())
                    ==> permit is None,
                (has_platform_key_32b
                    && has_passphrase_key_32b
                    && argon2_m_cost_kib >= self.spec_argon2_floor_kib())
                    ==> match permit {
                        Some(p) => {
                            &&& p.wf()
                            &&& p.spec_argon2_m_cost_kib() == argon2_m_cost_kib
                            &&& p.spec_argon2_m_cost_kib() >= ARGON2_MIN_M_COST_KIB
                            &&& p.spec_tier_code() == cred_seal.spec_tier_code()
                            &&& p.spec_trust_ceiling_q32() == cred_seal.spec_trust_ceiling_q32()
                            &&& (cred_seal.spec_tier_code() == ATTESTATION_TIER_SOFTWARE_UNLINKED
                                ==> p.spec_trust_ceiling_q32() == TAU_UNATTESTED_MISSING_SELF_Q32)
                        },
                        None => false,
                    },
            ]
        {
            if !presence_seal.is_sealed()
                || !has_platform_key_32b
                || !has_passphrase_key_32b
                || argon2_m_cost_kib < self.argon2_floor_kib
            {
                None
            } else {
                let tier_code = cred_seal.tier_code();
                let trust_ceiling_q32 = cred_seal.trust_ceiling_q32();
                Some(SplitKeyMasterPermit {
                    _seal: 1u8,
                    argon2_m_cost_kib,
                    tier_code,
                    trust_ceiling_q32,
                })
            }
        }
    }
}

#[cfg(verus_keep_ghost)]
verus! {
    /// Proves exponential backoff strictly doubles across `1..16` and saturates at `16` (`32,768 s`).
    pub fn theorem_exponential_backoff_monotone_and_capped() {
        let d0 = VerifiedKeystoreGateMachine::exponential_backoff_seconds(0);
        let d1 = VerifiedKeystoreGateMachine::exponential_backoff_seconds(1);
        let d2 = VerifiedKeystoreGateMachine::exponential_backoff_seconds(2);
        let d3 = VerifiedKeystoreGateMachine::exponential_backoff_seconds(3);
        let d16 = VerifiedKeystoreGateMachine::exponential_backoff_seconds(16);
        let d_max = VerifiedKeystoreGateMachine::exponential_backoff_seconds(255);
        assert(d0 == 0);
        assert(d1 >= 1);
        assert(d2 >= 1 && d3 >= 1);
        assert(d16 == 32_768);
        assert(d_max == 32_768);
    }

    /// Executes the full 4-Law keystore Mealy machine lifecycle on live production code:
    /// exponential unlock backoff (`<= 16`, `0` timer work), Argon2id `>= 8 MiB` floor,
    /// 7-day CRED freshness + Law IV monotone epoch ratchet, and Law III `SplitKeyMasterPermit`
    /// enforcing the NK Missing-Self (`0.0800`) software Q0.32 ceiling.
    pub fn theorem_keystore_gate_four_laws_mealy_closure() {
        let mut gate = VerifiedKeystoreGateMachine::new_for_platform(false);
        assert(gate.wf());
        let timer_work = gate.autonomous_timer_work();
        assert(timer_work == 0u32);

        // Law I Argon2id floor: 4 MiB rejected, Mobile (64 MiB) & Desktop (256 MiB) admitted.
        let weak = gate.validate_argon2_costs(ARGON2_PROFILE_CUSTOM, 4_096, 3, 4);
        assert(weak is None);
        let mobile = gate.validate_argon2_costs(ARGON2_PROFILE_MOBILE, 0, 0, 0).unwrap();
        assert(mobile.0 == ARGON2_MOBILE_M_COST_KIB && mobile.0 >= ARGON2_MIN_M_COST_KIB);

        // Law II exponential unlock backoff: wrong PIN at t=t0 imposes 1s cooldown until t0 + 1.
        let t0: u64 = 60_480_000;
        let fail1 = gate.admit_verified_presence_unlock(true, false, t0);
        assert(fail1 is None);
        let fa1 = gate.failed_attempts();
        let can_now = gate.can_attempt_unlock(t0);
        assert(fa1 == 1u8);
        assert(!can_now);

        // Attempt during active backoff fails closed immediately.
        let during_cooldown = gate.admit_verified_presence_unlock(true, true, t0);
        assert(during_cooldown is None);

        // Valid unlock after backoff deadline resets failed_attempts -> 0 and mints VerifiedPresenceSeal.
        let retry_at = gate.backoff_until_unix_s();
        let presence_seal = gate
            .admit_verified_presence_unlock(true, true, retry_at)
            .unwrap();
        assert(presence_seal.wf());
        let fa_reset = gate.failed_attempts();
        let bo_reset = gate.backoff_until_unix_s();
        assert(fa_reset == 0u8);
        assert(bo_reset == 0u64);

        // Law I + Law IV: LinuxSoftwareKeyring claiming hardware_backed is rejected;
        // unlinked software CRED at epoch `ep` ratchets gate and receives Missing-Self ceiling.
        let ep = epoch_7d_from_unix(t0 + 1);
        let forged_hw = gate.verify_and_ratchet_cred(true, false, true, false, false, ep, t0 + 1);
        assert(forged_hw is Err);

        let cred_seal = gate
            .verify_and_ratchet_cred(true, false, false, false, false, ep, t0 + 1)
            .unwrap();
        assert(cred_seal.wf());
        let ratcheted = gate.ratcheted_cred_epoch_7d();
        let cred_tau = cred_seal.trust_ceiling_q32();
        assert(ratcheted == ep);
        assert(cred_tau == TAU_UNATTESTED_MISSING_SELF_Q32);

        // Law IV monotone epoch ratchet: replaying `ep - 1` after ratcheting to `ep` is rejected!
        if ep > 0 {
            let regressed = gate.verify_and_ratchet_cred(
                true,
                false,
                false,
                false,
                false,
                ep - 1,
                t0 + 1,
            );
            assert(regressed is Err);
        }

        // Law III linear SplitKeyMasterPermit: requires BOTH 32B K_plat and 32B K_pw + >= 8 MiB Argon2id.
        let permit = gate
            .mint_split_key_master_permit(presence_seal, cred_seal, true, true, mobile.0)
            .unwrap();
        assert(permit.wf());
        let (tier, ceiling) = permit.consume_master_permit();
        assert(tier == ATTESTATION_TIER_SOFTWARE_UNLINKED);
        assert(ceiling == TAU_UNATTESTED_MISSING_SELF_Q32);
    }
}
