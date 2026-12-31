#![cfg_attr(not(verus_keep_ghost), forbid(unsafe_code))]
#![allow(unexpected_cfgs)]
// SPDX-License-Identifier: AGPL-3.0-or-later
//! Single-AST Verus-Verified Production Kernels & Circadian Mealy Machine for `mycelium-node`.
//!
//! Every constant, private-field [`VerifiedDeviceAsMachine`] state machine, move-only
//! [`DaemonUnlockWitness`], single-shot linear [`ProbeUdpEmitPermit`], CLI parser bound,
//! and relay readiness gate in this module compiles from a **single shared AST** under both
//! Verus (`verus --edition=2024 --crate-type=lib`) and Cargo (`rustc`), with zero shadow copies.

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
        $(
            $(#[$meta:meta])*
            [spec_fn = $spec_name:ident]
            $vis:vis const fn $name:ident ( $( $arg:ident : $arg_ty:ty ),* $(,)? ) -> ( $ret:ident : $ret_ty:ty )
                requires [ $($req:tt)* ]
                ensures [ $($ens:tt)+ ]
            { $($body:tt)* }
        )*
    ) => {
        #[cfg(verus_keep_ghost)]
        verus_ghost_block! {
            $(
                $vis open spec fn $spec_name ( $($arg : $arg_ty),* ) -> $ret_ty {
                    $($body)*
                }

                $(#[$meta])*
                #[verifier::when_used_as_spec($spec_name)]
                $vis const fn $name ( $($arg : $arg_ty),* ) -> ( $ret : $ret_ty )
                    requires $($req)* true,
                    ensures
                        $ret == $spec_name ( $($arg),* ),
                        $($ens)+
                {
                    $($body)*
                }
            )*
        }
        $(
            #[cfg(not(verus_keep_ghost))]
            $(#[$meta])*
            $vis const fn $name ( $($arg : $arg_ty),* ) -> $ret_ty {
                $($body)*
            }
        )*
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
                    clippy::implicit_saturating_add
                )]
                $(#[$meta])*
                $vis fn $mname ( $($params)* ) -> $ret_ty
                $body
            )*
        }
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
                    $vis const fn $mname ( $($params)* ) -> ( $ret_name : $ret_ty )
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
                    clippy::match_like_matches_macro
                )]
                $(#[$meta])*
                $vis const fn $mname ( $($params)* ) -> $ret_ty
                $body
            )*
        }
    };
}

dual_consts! {
    /// Hard finite capacity ceiling on `MyceliumDeviceAs` per-resource `CapControlLog` entries.
    pub const MAX_NODE_CAP_LOGS: usize = 256usize;
    /// Maximum argument count accepted by `parse_cli_args` (`<= 32`).
    pub const MAX_CLI_ARGS: usize = 32usize;
    /// Maximum byte length for any single CLI token (`64 KiB`, accommodating PQ invite URIs).
    pub const MAX_CLI_ARG_LEN: usize = 65_536usize;
    /// Maximum decimal digits in an unsigned 32-bit integer (`4_294_967_295`).
    pub const CLI_MAX_U32_DIGITS: usize = 10usize;
    /// Maximum decimal digits in an unsigned 64-bit integer (`18_446_744_073_709_551_615`).
    pub const CLI_MAX_U64_DIGITS: usize = 20usize;
    /// Default cohort invite maximum redemptions.
    pub const DEFAULT_COHORT_MAX_REDEMPTIONS: u32 = 8u32;
    /// Default unified UDP mesh port for Device-AS nodes.
    pub const DEFAULT_NODE_UDP_PORT: u16 = 51_820u16;
    /// Default autonomic daemon tick floor in seconds.
    pub const DAEMON_TICK_INTERVAL_SECS: u64 = 5u64;
    /// Maximum accepted length of a relay HMAC access key (`4 KiB`).
    pub const RELAY_MAX_KEY_LEN: usize = 4_096usize;
    /// Minimum bounded timeout for `mycelium probe-udp` (`100 ms`).
    pub const MIN_UDP_PROBE_TIMEOUT_MS: u64 = 100u64;
    /// Default bounded timeout for `mycelium probe-udp` (`1,500 ms`).
    pub const DEFAULT_UDP_PROBE_TIMEOUT_MS: u64 = 1_500u64;
    /// Maximum bounded timeout for `mycelium probe-udp` (`10,000 ms`).
    pub const MAX_UDP_PROBE_TIMEOUT_MS: u64 = 10_000u64;
    /// Single-shot packet ceiling for `mycelium probe-udp` (`1` packet per CLI invocation).
    pub const MAX_UDP_PROBE_PACKETS: u8 = 1u8;
}

dual_item! {
    /// Circadian power & lock lifecycle phase of a unified Device-AS node.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    #[cfg_attr(not(verus_keep_ghost), derive(Serialize, Deserialize))]
    pub enum CircadianPhase {
        BootDaemonOnly,
        ScreenOffLocked,
        InteractiveUnlocked,
    }
}

dual_item! {
    /// The five Zone-3 autonomic duties that run 24/7 with zero human ceremony.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    #[cfg_attr(not(verus_keep_ghost), derive(Serialize, Deserialize))]
    pub enum Zone3AutonomicDuty {
        SomaticHandshakeGate,
        SybilControlHeartbeat,
        SymbiosomeEcvrfAuditResponder,
        SealedInboxSpooler,
        SelfMeshRelay,
    }
}

dual_item! {
    /// The three personal social state zones protected behind user unlock.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    #[cfg_attr(not(verus_keep_ghost), derive(Serialize, Deserialize))]
    pub enum PersonalZone {
        Zone0Enclave,
        Zone1Db,
        Zone2Cas,
    }
}

dual_item! {
    /// The ONLY three human-initiated security ceremony triggers permitted in Mycelium.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    #[cfg_attr(not(verus_keep_ghost), derive(Serialize, Deserialize))]
    pub enum HumanCeremonyTrigger {
        VaultUnlock,
        SocialPairOrRevoke,
        QuarantinedDefectorDialogClick,
    }
}

dual_item! {
    /// Autonomic background actions (Zero-Ceremony Delegation: `0` human prompts).
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    #[cfg_attr(not(verus_keep_ghost), derive(Serialize, Deserialize))]
    pub enum AutonomicAction {
        RunZone3Duty(Zone3AutonomicDuty),
        BgpRouteAndRelay,
        EigenTrustEpochStep,
        MbmlAutoSettlement,
        ScreenOffLock,
    }
}

dual_linear_structs! {
    /// Move-only unlock witness proving both Four-Zone vault unlock and keystore CAS
    /// identity secret staging succeeded before `VerifiedDeviceAsMachine` can enter
    /// [`CircadianPhase::InteractiveUnlocked`].
    pub struct DaemonUnlockWitness {
        _seal: u8,
    }

    /// Single-shot move-only emission permit for `mycelium probe-udp`, bounding wire emission
    /// strictly to `1` UDP packet and clamping the timeout into `[100 ms, 10_000 ms]`.
    pub struct ProbeUdpEmitPermit {
        remaining_packets: u8,
        clamped_timeout_ms: u64,
        _seal: u8,
    }

    /// Single-AST private-field Circadian Mealy machine governing `MyceliumDeviceAs`.
    pub struct VerifiedDeviceAsMachine {
        phase: CircadianPhase,
        vault_interactive_unlocked: bool,
        has_unlocked_secrets: bool,
        zone3_spool_count: u64,
        cap_logs_len: usize,
        cli_argc: usize,
        cli_max_arg_len: usize,
        human_ceremony_count: u64,
        ceremony_pending: bool,
        manual_chores: u64,
    }
}

dual_verified! {
    /// Bounded CLI argument count gate (`argc <= MAX_CLI_ARGS`).
    #[must_use]
    [spec_fn = spec_cli_arg_count_within_bounds]
    pub const fn cli_arg_count_within_bounds(argc: usize) -> (ok: bool)
        requires []
        ensures [ok == (argc <= MAX_CLI_ARGS)]
    {
        argc <= MAX_CLI_ARGS
    }

    /// Bounded CLI token length gate (`arg_len <= MAX_CLI_ARG_LEN`).
    #[must_use]
    [spec_fn = spec_cli_arg_len_within_bounds]
    pub const fn cli_arg_len_within_bounds(arg_len: usize) -> (ok: bool)
        requires []
        ensures [ok == (arg_len <= MAX_CLI_ARG_LEN)]
    {
        arg_len <= MAX_CLI_ARG_LEN
    }

    /// Bounded CLI unsigned 32-bit decimal byte-slice length check (`1..=10` digits).
    #[must_use]
    [spec_fn = spec_cli_u32_len_valid]
    pub const fn cli_u32_len_valid(len: usize) -> (ok: bool)
        requires []
        ensures [ok == (len >= 1usize && len <= CLI_MAX_U32_DIGITS)]
    {
        len >= 1usize && len <= CLI_MAX_U32_DIGITS
    }

    /// Overflow-free, panic-free ASCII decimal `u32` digit accumulation step.
    #[allow(clippy::unnecessary_cast)]
    #[must_use]
    [spec_fn = spec_cli_u32_decimal_digit_step]
    pub const fn cli_u32_decimal_digit_step(acc: u32, ascii_byte: u8) -> (next: Option<u32>)
        requires []
        ensures [
            (next is Some) <==> (
                ascii_byte >= 48u8
                && ascii_byte <= 57u8
                && (acc as nat) * 10nat + ((ascii_byte - 48u8) as nat) <= (u32::MAX as nat)
            ),
            match next {
                Some(v) => (v as nat) == (acc as nat) * 10nat + ((ascii_byte - 48u8) as nat),
                None => true,
            },
        ]
    {
        if ascii_byte < 48u8 || ascii_byte > 57u8 {
            None
        } else {
            let digit = (ascii_byte - 48u8) as u32;
            if acc > 429_496_729u32 || (acc == 429_496_729u32 && digit > 5u32) {
                None
            } else {
                Some((acc * 10u32 + digit) as u32)
            }
        }
    }

    /// Bounded CLI unsigned 64-bit decimal byte-slice length check (`1..=20` digits).
    #[must_use]
    [spec_fn = spec_cli_u64_len_valid]
    pub const fn cli_u64_len_valid(len: usize) -> (ok: bool)
        requires []
        ensures [ok == (len >= 1usize && len <= CLI_MAX_U64_DIGITS)]
    {
        len >= 1usize && len <= CLI_MAX_U64_DIGITS
    }

    /// Overflow-free, panic-free ASCII decimal `u64` digit accumulation step.
    #[allow(clippy::unnecessary_cast)]
    #[must_use]
    [spec_fn = spec_cli_u64_decimal_digit_step]
    pub const fn cli_u64_decimal_digit_step(acc: u64, ascii_byte: u8) -> (next: Option<u64>)
        requires []
        ensures [
            (next is Some) <==> (
                ascii_byte >= 48u8
                && ascii_byte <= 57u8
                && (acc as nat) * 10nat + ((ascii_byte - 48u8) as nat) <= (u64::MAX as nat)
            ),
            match next {
                Some(v) => (v as nat) == (acc as nat) * 10nat + ((ascii_byte - 48u8) as nat),
                None => true,
            },
        ]
    {
        if ascii_byte < 48u8 || ascii_byte > 57u8 {
            None
        } else {
            let digit = (ascii_byte - 48u8) as u64;
            if acc > 1_844_674_407_370_955_161u64
                || (acc == 1_844_674_407_370_955_161u64 && digit > 5u64)
            {
                None
            } else {
                Some((acc * 10u64 + digit) as u64)
            }
        }
    }

    /// Cohort invite `--max-redemptions` lower bound check (`>= 1`).
    #[must_use]
    [spec_fn = spec_cohort_max_redemptions_valid]
    pub const fn cohort_max_redemptions_valid(max_redemptions: u32) -> (ok: bool)
        requires []
        ensures [ok == (max_redemptions >= 1u32)]
    {
        max_redemptions >= 1u32
    }

    /// Resolve effective UDP port with fail-safe non-zero fallback (`port == 0 => fallback`).
    #[must_use]
    [spec_fn = spec_resolve_effective_udp_port]
    pub const fn resolve_effective_udp_port(port: u16, fallback: u16) -> (effective: u16)
        requires []
        ensures [
            port != 0u16 ==> effective == port,
            port == 0u16 ==> effective == fallback,
            fallback != 0u16 ==> effective != 0u16,
        ]
    {
        if port == 0u16 { fallback } else { port }
    }

    /// Resolve daemon heartbeat tick interval (`>= 1` second, falling back to `DAEMON_TICK_INTERVAL_SECS`).
    #[must_use]
    [spec_fn = spec_admit_daemon_tick_interval_secs]
    pub const fn admit_daemon_tick_interval_secs(secs: u64) -> (effective: u64)
        requires []
        ensures [
            effective >= 1u64,
            secs == 0u64 ==> effective == DAEMON_TICK_INTERVAL_SECS,
            secs != 0u64 ==> effective == secs,
        ]
    {
        if secs == 0u64 { DAEMON_TICK_INTERVAL_SECS } else { secs }
    }

    /// Relay daemon admission & bounded key limit gate.
    #[must_use]
    [spec_fn = spec_admit_relay_daemon_config]
    pub const fn admit_relay_daemon_config(
        has_data_dir: bool,
        has_udp_bind: bool,
        has_health_listen: bool,
        relay_key_len: Option<usize>,
    ) -> (admitted: bool)
        requires []
        ensures [
            admitted ==> (has_data_dir && has_udp_bind && has_health_listen),
            match relay_key_len {
                Some(len) => ((len == 0usize || len > RELAY_MAX_KEY_LEN) ==> !admitted),
                None => true,
            },
        ]
    {
        let key_ok = match relay_key_len {
            Some(len) => len >= 1usize && len <= RELAY_MAX_KEY_LEN,
            None => true,
        };
        has_data_dir && has_udp_bind && has_health_listen && key_ok
    }

    /// Clamp a requested UDP probe timeout into `[MIN_UDP_PROBE_TIMEOUT_MS, MAX_UDP_PROBE_TIMEOUT_MS]`
    /// (`100..=10_000 ms`) so a CLI reachability probe can never hang indefinitely.
    #[allow(clippy::manual_clamp)]
    #[must_use]
    [spec_fn = spec_clamp_udp_probe_timeout_ms]
    pub const fn clamp_udp_probe_timeout_ms(requested_ms: u64) -> (clamped: u64)
        requires []
        ensures [
            clamped >= MIN_UDP_PROBE_TIMEOUT_MS,
            clamped <= MAX_UDP_PROBE_TIMEOUT_MS,
            requested_ms < MIN_UDP_PROBE_TIMEOUT_MS ==> clamped == MIN_UDP_PROBE_TIMEOUT_MS,
            requested_ms > MAX_UDP_PROBE_TIMEOUT_MS ==> clamped == MAX_UDP_PROBE_TIMEOUT_MS,
            (requested_ms >= MIN_UDP_PROBE_TIMEOUT_MS && requested_ms <= MAX_UDP_PROBE_TIMEOUT_MS)
                ==> clamped == requested_ms,
        ]
    {
        if requested_ms < MIN_UDP_PROBE_TIMEOUT_MS {
            MIN_UDP_PROBE_TIMEOUT_MS
        } else if requested_ms > MAX_UDP_PROBE_TIMEOUT_MS {
            MAX_UDP_PROBE_TIMEOUT_MS
        } else {
            requested_ms
        }
    }

    /// Relay `/readyz` and `/metrics` UDP socket readiness predicate: requires a bound socket with a non-zero port.
    #[must_use]
    [spec_fn = spec_is_relay_udp_socket_ready]
    pub const fn is_relay_udp_socket_ready(has_local_addr: bool, bound_port: u16) -> (ready: bool)
        requires []
        ensures [
            ready == (has_local_addr && bound_port != 0u16),
            ready ==> bound_port >= 1u16,
        ]
    {
        has_local_addr && bound_port != 0u16
    }
}

#[cfg(verus_keep_ghost)]
verus! {
    impl DaemonUnlockWitness {
        pub closed spec fn wf(&self) -> bool {
            self._seal == 1u8
        }
    }

    impl ProbeUdpEmitPermit {
        pub closed spec fn spec_remaining_packets(&self) -> u8 {
            self.remaining_packets
        }

        pub closed spec fn spec_clamped_timeout_ms(&self) -> u64 {
            self.clamped_timeout_ms
        }

        pub closed spec fn wf(&self) -> bool {
            &&& self.remaining_packets == MAX_UDP_PROBE_PACKETS
            &&& MIN_UDP_PROBE_TIMEOUT_MS <= self.clamped_timeout_ms
            &&& self.clamped_timeout_ms <= MAX_UDP_PROBE_TIMEOUT_MS
            &&& self._seal == 1u8
        }
    }

    impl VerifiedDeviceAsMachine {
        pub closed spec fn spec_phase(&self) -> CircadianPhase {
            self.phase
        }

        pub closed spec fn spec_vault_interactive_unlocked(&self) -> bool {
            self.vault_interactive_unlocked
        }

        pub closed spec fn spec_has_unlocked_secrets(&self) -> bool {
            self.has_unlocked_secrets
        }

        pub closed spec fn spec_zone3_spool_count(&self) -> u64 {
            self.zone3_spool_count
        }

        pub closed spec fn spec_cap_logs_len(&self) -> usize {
            self.cap_logs_len
        }

        pub closed spec fn spec_cli_argc(&self) -> usize {
            self.cli_argc
        }

        pub closed spec fn spec_cli_max_arg_len(&self) -> usize {
            self.cli_max_arg_len
        }

        pub closed spec fn spec_human_ceremony_count(&self) -> u64 {
            self.human_ceremony_count
        }

        pub closed spec fn spec_ceremony_pending(&self) -> bool {
            self.ceremony_pending
        }

        pub closed spec fn spec_manual_chores(&self) -> u64 {
            self.manual_chores
        }

        /// Law I: Structural well-formedness invariant coupling CircadianPhase
        /// (`BootDaemonOnly`, `ScreenOffLocked`, `InteractiveUnlocked`) with vault/secret
        /// presence (`phase != InteractiveUnlocked <==> !has_unlocked_secrets && !vault_interactive_unlocked`),
        /// `cap_logs_len <= MAX_NODE_CAP_LOGS`, `cli_args <= 32` (`<= 64 KiB`), and Law II `manual_chores == 0`.
        pub closed spec fn wf(&self) -> bool {
            &&& ((self.phase == CircadianPhase::InteractiveUnlocked) <==> self.has_unlocked_secrets)
            &&& ((self.phase == CircadianPhase::InteractiveUnlocked) <==> self.vault_interactive_unlocked)
            &&& ((self.phase != CircadianPhase::InteractiveUnlocked)
                <==> (!self.has_unlocked_secrets && !self.vault_interactive_unlocked))
            &&& (self.phase == CircadianPhase::InteractiveUnlocked ==> (
                self.zone3_spool_count == 0u64 && !self.ceremony_pending
            ))
            &&& self.cap_logs_len <= MAX_NODE_CAP_LOGS
            &&& self.cli_argc <= MAX_CLI_ARGS
            &&& self.cli_max_arg_len <= MAX_CLI_ARG_LEN
            &&& self.manual_chores == 0u64
        }
    }
}

dual_impl_const_verified! {
    impl ProbeUdpEmitPermit {
        /// Inspect the clamped timeout (`[100 ms, 10_000 ms]`) bound to this probe permit.
        #[inline]
        #[must_use]
        pub const fn clamped_timeout_ms(&self) -> (ms: u64)
            requires [ self.wf(), ]
            ensures [
                ms == self.spec_clamped_timeout_ms(),
                MIN_UDP_PROBE_TIMEOUT_MS <= ms,
                ms <= MAX_UDP_PROBE_TIMEOUT_MS,
            ]
        {
            self.clamped_timeout_ms
        }

        /// Inspect the single-shot packet budget (`1` packet) bound to this probe permit.
        #[inline]
        #[must_use]
        pub const fn packet_budget(&self) -> (pkts: u8)
            requires [ self.wf(), ]
            ensures [
                pkts == self.spec_remaining_packets(),
                pkts == MAX_UDP_PROBE_PACKETS,
            ]
        {
            self.remaining_packets
        }

        /// Consume this move-only single-shot permit upon emitting the `1` permitted UDP probe packet.
        #[inline]
        #[must_use]
        pub const fn consume_single_packet(self) -> (ms: u64)
            requires [ self.wf(), ]
            ensures [
                ms == self.spec_clamped_timeout_ms(),
                MIN_UDP_PROBE_TIMEOUT_MS <= ms,
                ms <= MAX_UDP_PROBE_TIMEOUT_MS,
                self.spec_remaining_packets() == MAX_UDP_PROBE_PACKETS,
            ]
        {
            self.clamped_timeout_ms
        }
    }
}

dual_impl_verified! {
    impl ProbeUdpEmitPermit {
        /// Law II: Mint a single-shot linear [`ProbeUdpEmitPermit`] bounded strictly to `1` UDP
        /// packet with `requested_timeout_ms` clamped into `[100 ms, 10_000 ms]`.
        #[inline]
        #[must_use]
        pub fn issue(requested_timeout_ms: u64) -> (permit: Self)
            requires []
            ensures [
                permit.wf(),
                permit.spec_remaining_packets() == MAX_UDP_PROBE_PACKETS,
                permit.spec_clamped_timeout_ms() == spec_clamp_udp_probe_timeout_ms(requested_timeout_ms),
                MIN_UDP_PROBE_TIMEOUT_MS <= permit.spec_clamped_timeout_ms(),
                permit.spec_clamped_timeout_ms() <= MAX_UDP_PROBE_TIMEOUT_MS,
            ]
        {
            let clamped = clamp_udp_probe_timeout_ms(requested_timeout_ms);
            Self {
                remaining_packets: MAX_UDP_PROBE_PACKETS,
                clamped_timeout_ms: clamped,
                _seal: 1,
            }
        }
    }
}

dual_impl_const_verified! {
    impl VerifiedDeviceAsMachine {
        /// Inspect the current [`CircadianPhase`].
        #[inline]
        #[must_use]
        pub const fn phase(&self) -> (p: CircadianPhase)
            requires [ self.wf(), ]
            ensures [ p == self.spec_phase(), ]
        {
            self.phase
        }

        /// Return `true` iff the node is in [`CircadianPhase::InteractiveUnlocked`].
        #[inline]
        #[must_use]
        pub const fn is_unlocked(&self) -> (unlocked: bool)
            requires [ self.wf(), ]
            ensures [
                unlocked <==> (self.spec_phase() == CircadianPhase::InteractiveUnlocked),
                unlocked <==> (self.spec_has_unlocked_secrets() && self.spec_vault_interactive_unlocked()),
                (!unlocked) <==> (!self.spec_has_unlocked_secrets() && !self.spec_vault_interactive_unlocked()),
            ]
        {
            match self.phase {
                CircadianPhase::InteractiveUnlocked => true,
                CircadianPhase::BootDaemonOnly | CircadianPhase::ScreenOffLocked => false,
            }
        }

        /// Derived predicate: returns `true` iff volatile Zone-0 enclave keys are zeroized.
        #[inline]
        #[must_use]
        pub const fn is_zone0_zeroized(&self) -> (zeroized: bool)
            requires [ self.wf(), ]
            ensures [
                zeroized <==> !self.spec_has_unlocked_secrets(),
                zeroized <==> (self.spec_phase() != CircadianPhase::InteractiveUnlocked),
            ]
        {
            !self.has_unlocked_secrets
        }

        /// Derived predicate: returns `true` iff Zone-1 database is mounted.
        #[inline]
        #[must_use]
        pub const fn is_zone1_mounted(&self) -> (mounted: bool)
            requires [ self.wf(), ]
            ensures [
                mounted <==> self.spec_vault_interactive_unlocked(),
                mounted <==> (self.spec_phase() == CircadianPhase::InteractiveUnlocked),
            ]
        {
            self.vault_interactive_unlocked
        }

        /// Derived predicate: returns `true` iff Zone-2 CAS is mounted.
        #[inline]
        #[must_use]
        pub const fn is_zone2_mounted(&self) -> (mounted: bool)
            requires [ self.wf(), ]
            ensures [
                mounted <==> self.spec_vault_interactive_unlocked(),
                mounted <==> (self.spec_phase() == CircadianPhase::InteractiveUnlocked),
            ]
        {
            self.vault_interactive_unlocked
        }

        /// Derived predicate: Zone-3 autonomic daemon store is online across all circadian phases.
        #[inline]
        #[must_use]
        pub const fn is_zone3_online(&self) -> (online: bool)
            requires [ self.wf(), ]
            ensures [ online, ]
        {
            true
        }

        /// Returns `true` iff all five Zone-3 autonomic duties are online.
        #[inline]
        #[must_use]
        pub const fn all_zone3_duties_online(&self) -> (online: bool)
            requires [ self.wf(), ]
            ensures [ online, ]
        {
            self.is_zone3_online()
        }

        /// Returns `true` iff a specific Zone-3 autonomic duty is currently operational.
        #[inline]
        #[must_use]
        pub const fn is_duty_operational(&self, duty: Zone3AutonomicDuty) -> (op: bool)
            requires [ self.wf(), ]
            ensures [ op, ]
        {
            let duty_active = match duty {
                Zone3AutonomicDuty::SomaticHandshakeGate => true,
                Zone3AutonomicDuty::SybilControlHeartbeat => true,
                Zone3AutonomicDuty::SymbiosomeEcvrfAuditResponder => true,
                Zone3AutonomicDuty::SealedInboxSpooler => true,
                Zone3AutonomicDuty::SelfMeshRelay => true,
            };
            self.is_zone3_online() && duty_active
        }

        /// Returns `true` iff a personal zone (`Zone0Enclave`, `Zone1Db`, `Zone2Cas`) is accessible.
        #[inline]
        #[must_use]
        pub const fn is_personal_zone_accessible(&self, zone: PersonalZone) -> (accessible: bool)
            requires [ self.wf(), ]
            ensures [
                accessible <==> (self.spec_phase() == CircadianPhase::InteractiveUnlocked),
            ]
        {
            match zone {
                PersonalZone::Zone0Enclave => self.is_unlocked() && !self.is_zone0_zeroized(),
                PersonalZone::Zone1Db => self.is_unlocked() && self.is_zone1_mounted(),
                PersonalZone::Zone2Cas => self.is_unlocked() && self.is_zone2_mounted(),
            }
        }

        /// Inspect the tracked Zone-3 spooled sealed-inbox count.
        #[inline]
        #[must_use]
        pub const fn zone3_spool_count(&self) -> (cnt: u64)
            requires [ self.wf(), ]
            ensures [
                cnt == self.spec_zone3_spool_count(),
                self.spec_phase() == CircadianPhase::InteractiveUnlocked ==> cnt == 0u64,
            ]
        {
            self.zone3_spool_count
        }

        /// Inspect the tracked `cap_logs` resource count (`<= MAX_NODE_CAP_LOGS`).
        #[inline]
        #[must_use]
        pub const fn cap_logs_len(&self) -> (len: usize)
            requires [ self.wf(), ]
            ensures [
                len == self.spec_cap_logs_len(),
                len <= MAX_NODE_CAP_LOGS,
            ]
        {
            self.cap_logs_len
        }

        /// Inspect the last admitted CLI argument count (`<= MAX_CLI_ARGS`).
        #[inline]
        #[must_use]
        pub const fn cli_argc(&self) -> (argc: usize)
            requires [ self.wf(), ]
            ensures [
                argc == self.spec_cli_argc(),
                argc <= MAX_CLI_ARGS,
            ]
        {
            self.cli_argc
        }

        /// Inspect the last admitted maximum CLI argument byte length (`<= MAX_CLI_ARG_LEN`).
        #[inline]
        #[must_use]
        pub const fn cli_max_arg_len(&self) -> (len: usize)
            requires [ self.wf(), ]
            ensures [
                len == self.spec_cli_max_arg_len(),
                len <= MAX_CLI_ARG_LEN,
            ]
        {
            self.cli_max_arg_len
        }

        /// Inspect the cumulative count of human-initiated security ceremonies.
        #[inline]
        #[must_use]
        pub const fn human_ceremony_count(&self) -> (cnt: u64)
            requires [ self.wf(), ]
            ensures [ cnt == self.spec_human_ceremony_count(), ]
        {
            self.human_ceremony_count
        }

        /// Return `true` iff an interactive unlock ceremony is currently in progress.
        #[inline]
        #[must_use]
        pub const fn ceremony_pending(&self) -> (pending: bool)
            requires [ self.wf(), ]
            ensures [ pending == self.spec_ceremony_pending(), ]
        {
            self.ceremony_pending
        }

        /// Law II: Manual routing, EigenTrust, and MBML settlement chores remain strictly `0`.
        #[inline]
        #[must_use]
        pub const fn manual_chores(&self) -> (chores: u64)
            requires [ self.wf(), ]
            ensures [
                chores == self.spec_manual_chores(),
                chores == 0u64,
            ]
        {
            self.manual_chores
        }

        /// Law II (Quiescent Passivity): evaluate autonomous daemon tick work units.
        /// When `zone3_spool_count == 0 && !ceremony_pending`, strictly `0` autonomous work units execute.
        #[inline]
        #[must_use]
        pub const fn poll_daemon_tick_work(&self) -> (autonomous_work_units: u64)
            requires [ self.wf(), ]
            ensures [
                (self.spec_zone3_spool_count() == 0u64 && !self.spec_ceremony_pending())
                    ==> autonomous_work_units == 0u64,
                (!self.spec_ceremony_pending())
                    ==> autonomous_work_units == self.spec_zone3_spool_count(),
                self.spec_ceremony_pending() ==> autonomous_work_units == 1u64,
                autonomous_work_units > 0u64
                    ==> (self.spec_zone3_spool_count() > 0u64 || self.spec_ceremony_pending()),
            ]
        {
            if self.zone3_spool_count == 0u64 && !self.ceremony_pending {
                0u64
            } else if self.ceremony_pending {
                1u64
            } else {
                self.zone3_spool_count
            }
        }

        /// Verify runtime coupling between `VerifiedDeviceAsMachine` and the private fields of `MyceliumDeviceAs`.
        #[inline]
        #[must_use]
        pub const fn check_runtime_coupling(
            &self,
            actual_vault_unlocked: bool,
            actual_has_secrets: bool,
            actual_cap_logs_len: usize,
        ) -> (ok: bool)
            requires [ self.wf(), ]
            ensures [
                ok <==> (
                    actual_vault_unlocked == self.spec_vault_interactive_unlocked()
                    && actual_has_secrets == self.spec_has_unlocked_secrets()
                    && actual_cap_logs_len == self.spec_cap_logs_len()
                ),
                ok ==> (
                    ((self.spec_phase() != CircadianPhase::InteractiveUnlocked)
                        <==> (!actual_has_secrets && !actual_vault_unlocked))
                    && actual_cap_logs_len <= MAX_NODE_CAP_LOGS
                    && self.spec_manual_chores() == 0u64
                ),
            ]
        {
            actual_vault_unlocked == self.vault_interactive_unlocked
                && actual_has_secrets == self.has_unlocked_secrets
                && actual_cap_logs_len == self.cap_logs_len
                && self.cap_logs_len <= MAX_NODE_CAP_LOGS
                && self.manual_chores == 0u64
        }
    }
}

dual_impl_verified! {
    impl VerifiedDeviceAsMachine {
        /// Boot in `BootDaemonOnly` mode with Zones 0–2 locked/zeroized and all five Zone-3 duties online.
        #[inline]
        #[must_use]
        pub fn boot_daemon_only(initial_spooled_count: u64) -> (m: Self)
            requires []
            ensures [
                m.wf(),
                m.spec_phase() == CircadianPhase::BootDaemonOnly,
                !m.spec_vault_interactive_unlocked(),
                !m.spec_has_unlocked_secrets(),
                m.spec_zone3_spool_count() == initial_spooled_count,
                m.spec_cap_logs_len() == 0usize,
                m.spec_cli_argc() == 0usize,
                m.spec_cli_max_arg_len() == 0usize,
                m.spec_human_ceremony_count() == 0u64,
                !m.spec_ceremony_pending(),
                m.spec_manual_chores() == 0u64,
            ]
        {
            Self {
                phase: CircadianPhase::BootDaemonOnly,
                vault_interactive_unlocked: false,
                has_unlocked_secrets: false,
                zone3_spool_count: initial_spooled_count,
                cap_logs_len: 0usize,
                cli_argc: 0usize,
                cli_max_arg_len: 0usize,
                human_ceremony_count: 0u64,
                ceremony_pending: false,
                manual_chores: 0u64,
            }
        }

        /// Mark the start of an interactive `VaultUnlock` ceremony from `BootDaemonOnly` or `ScreenOffLocked`.
        #[inline]
        pub fn begin_unlock_ceremony(&mut self) -> (admitted: bool)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                admitted <==> (
                    old(self).spec_phase() != CircadianPhase::InteractiveUnlocked
                    && old(self).spec_human_ceremony_count() < u64::MAX
                ),
                admitted ==> (
                    final(self).spec_ceremony_pending()
                    && final(self).spec_phase() == old(self).spec_phase()
                    && !final(self).spec_vault_interactive_unlocked()
                    && !final(self).spec_has_unlocked_secrets()
                    && final(self).spec_zone3_spool_count() == old(self).spec_zone3_spool_count()
                    && final(self).spec_human_ceremony_count() == old(self).spec_human_ceremony_count()
                    && final(self).spec_cap_logs_len() == old(self).spec_cap_logs_len()
                    && final(self).spec_manual_chores() == 0u64
                ),
                !admitted ==> *final(self) == *old(self),
            ]
        {
            if matches!(self.phase, CircadianPhase::InteractiveUnlocked)
                || self.human_ceremony_count == u64::MAX
            {
                return false;
            }
            self.ceremony_pending = true;
            true
        }

        /// Roll back a pending `VaultUnlock` ceremony on vault or CAS verification failure.
        #[inline]
        pub fn abort_unlock_ceremony(&mut self) -> (was_pending: bool)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                was_pending == old(self).spec_ceremony_pending(),
                !final(self).spec_ceremony_pending(),
                final(self).spec_phase() == old(self).spec_phase(),
                final(self).spec_vault_interactive_unlocked() == old(self).spec_vault_interactive_unlocked(),
                final(self).spec_has_unlocked_secrets() == old(self).spec_has_unlocked_secrets(),
                final(self).spec_zone3_spool_count() == old(self).spec_zone3_spool_count(),
                final(self).spec_human_ceremony_count() == old(self).spec_human_ceremony_count(),
                final(self).spec_cap_logs_len() == old(self).spec_cap_logs_len(),
                final(self).spec_manual_chores() == 0u64,
            ]
        {
            let prev = self.ceremony_pending;
            self.ceremony_pending = false;
            prev
        }

        /// Law III: Mint a move-only [`DaemonUnlockWitness`] iff Four-Zone vault unlock and
        /// keystore CAS private-key staging both succeeded.
        #[inline]
        #[must_use]
        pub fn mint_unlock_witness(
            vault_unlocked: bool,
            keystore_secrets_staged: bool,
        ) -> (res: Option<DaemonUnlockWitness>)
            requires []
            ensures [
                (res is Some) <==> (vault_unlocked && keystore_secrets_staged),
                match res {
                    Some(w) => w.wf(),
                    None => true,
                },
            ]
        {
            if vault_unlocked && keystore_secrets_staged {
                Some(DaemonUnlockWitness { _seal: 1 })
            } else {
                None
            }
        }

        /// Law III: Transition from `BootDaemonOnly` or `ScreenOffLocked` into `InteractiveUnlocked`
        /// by consuming a move-only [`DaemonUnlockWitness`].
        #[inline]
        pub fn transition_unlock(&mut self, witness: DaemonUnlockWitness) -> (ok: bool)
            requires [
                old(self).wf(),
                witness.wf(),
            ]
            ensures [
                final(self).wf(),
                ok <==> (
                    old(self).spec_phase() != CircadianPhase::InteractiveUnlocked
                    && old(self).spec_human_ceremony_count() < u64::MAX
                ),
                ok ==> (
                    final(self).spec_phase() == CircadianPhase::InteractiveUnlocked
                    && final(self).spec_vault_interactive_unlocked()
                    && final(self).spec_has_unlocked_secrets()
                    && final(self).spec_zone3_spool_count() == 0u64
                    && final(self).spec_human_ceremony_count() == old(self).spec_human_ceremony_count() + 1
                    && !final(self).spec_ceremony_pending()
                    && final(self).spec_cap_logs_len() == old(self).spec_cap_logs_len()
                    && final(self).spec_manual_chores() == 0u64
                ),
                !ok ==> *final(self) == *old(self),
            ]
        {
            let _ = witness._seal;
            if matches!(self.phase, CircadianPhase::InteractiveUnlocked)
                || self.human_ceremony_count == u64::MAX
            {
                return false;
            }
            self.phase = CircadianPhase::InteractiveUnlocked;
            self.vault_interactive_unlocked = true;
            self.has_unlocked_secrets = true;
            self.zone3_spool_count = 0u64;
            self.human_ceremony_count += 1u64;
            self.ceremony_pending = false;
            true
        }

        /// Law III: Transition from `InteractiveUnlocked` back to `ScreenOffLocked` only after
        /// `unlocked_secrets` is zeroized (`secrets_zeroized`) and `vault` is locked (`vault_locked`).
        #[inline]
        pub fn transition_lock_screen_off(
            &mut self,
            secrets_zeroized: bool,
            vault_locked: bool,
        ) -> (ok: bool)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                ok <==> (
                    old(self).spec_phase() == CircadianPhase::InteractiveUnlocked
                    && secrets_zeroized
                    && vault_locked
                ),
                ok ==> (
                    final(self).spec_phase() == CircadianPhase::ScreenOffLocked
                    && !final(self).spec_vault_interactive_unlocked()
                    && !final(self).spec_has_unlocked_secrets()
                    && final(self).spec_zone3_spool_count() == 0u64
                    && final(self).spec_human_ceremony_count() == old(self).spec_human_ceremony_count()
                    && !final(self).spec_ceremony_pending()
                    && final(self).spec_cap_logs_len() == old(self).spec_cap_logs_len()
                    && final(self).spec_manual_chores() == 0u64
                ),
                !ok ==> *final(self) == *old(self),
            ]
        {
            if !matches!(self.phase, CircadianPhase::InteractiveUnlocked)
                || !secrets_zeroized
                || !vault_locked
            {
                return false;
            }
            self.phase = CircadianPhase::ScreenOffLocked;
            self.vault_interactive_unlocked = false;
            self.has_unlocked_secrets = false;
            self.ceremony_pending = false;
            true
        }

        /// Execute a zero-ceremony autonomic background action (`RunZone3Duty`, `BgpRouteAndRelay`,
        /// `EigenTrustEpochStep`, `MbmlAutoSettlement`) without phantom spool-counter drift.
        /// `ScreenOffLock` must go through [`Self::transition_lock_screen_off`].
        #[inline]
        pub fn step_autonomic(&mut self, action: AutonomicAction) -> (ok: bool)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                ok <==> (action != AutonomicAction::ScreenOffLock),
                *final(self) == *old(self),
                final(self).spec_human_ceremony_count() == old(self).spec_human_ceremony_count(),
                final(self).spec_manual_chores() == 0u64,
            ]
        {
            match action {
                AutonomicAction::ScreenOffLock => false,
                AutonomicAction::RunZone3Duty(_)
                | AutonomicAction::BgpRouteAndRelay
                | AutonomicAction::EigenTrustEpochStep
                | AutonomicAction::MbmlAutoSettlement => true,
            }
        }

        /// Synchronize the Zone-3 spooled envelope count while locked (`BootDaemonOnly` or `ScreenOffLocked`).
        #[inline]
        pub fn sync_locked_spool_count(&mut self, spooled_count: u64) -> (ok: bool)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                ok <==> (old(self).spec_phase() != CircadianPhase::InteractiveUnlocked),
                ok ==> (
                    final(self).spec_zone3_spool_count() == spooled_count
                    && final(self).spec_phase() == old(self).spec_phase()
                    && final(self).spec_vault_interactive_unlocked() == old(self).spec_vault_interactive_unlocked()
                    && final(self).spec_has_unlocked_secrets() == old(self).spec_has_unlocked_secrets()
                    && final(self).spec_human_ceremony_count() == old(self).spec_human_ceremony_count()
                    && final(self).spec_ceremony_pending() == old(self).spec_ceremony_pending()
                    && final(self).spec_cap_logs_len() == old(self).spec_cap_logs_len()
                    && final(self).spec_manual_chores() == 0u64
                ),
                !ok ==> *final(self) == *old(self),
            ]
        {
            if matches!(self.phase, CircadianPhase::InteractiveUnlocked) {
                return false;
            }
            self.zone3_spool_count = spooled_count;
            true
        }

        /// Record an interactive post-unlock human ceremony (`SocialPairOrRevoke` or
        /// `QuarantinedDefectorDialogClick`). `VaultUnlock` is rejected here because it
        /// strictly requires [`Self::transition_unlock`] with a [`DaemonUnlockWitness`].
        #[inline]
        pub fn record_human_ceremony(&mut self, trigger: HumanCeremonyTrigger) -> (ok: bool)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                (trigger == HumanCeremonyTrigger::VaultUnlock) ==> (!ok && *final(self) == *old(self)),
                ok <==> (
                    trigger != HumanCeremonyTrigger::VaultUnlock
                    && old(self).spec_phase() == CircadianPhase::InteractiveUnlocked
                    && old(self).spec_human_ceremony_count() < u64::MAX
                ),
                ok ==> (
                    final(self).spec_phase() == CircadianPhase::InteractiveUnlocked
                    && final(self).spec_vault_interactive_unlocked()
                    && final(self).spec_has_unlocked_secrets()
                    && final(self).spec_zone3_spool_count() == 0u64
                    && final(self).spec_human_ceremony_count() == old(self).spec_human_ceremony_count() + 1
                    && final(self).spec_cap_logs_len() == old(self).spec_cap_logs_len()
                    && final(self).spec_manual_chores() == 0u64
                ),
                !ok ==> *final(self) == *old(self),
            ]
        {
            match trigger {
                HumanCeremonyTrigger::VaultUnlock => false,
                HumanCeremonyTrigger::SocialPairOrRevoke
                | HumanCeremonyTrigger::QuarantinedDefectorDialogClick => {
                    if !matches!(self.phase, CircadianPhase::InteractiveUnlocked)
                        || self.human_ceremony_count == u64::MAX
                    {
                        return false;
                    }
                    self.human_ceremony_count += 1u64;
                    true
                }
            }
        }

        /// Law I: Hard-cap `MyceliumDeviceAs` `cap_logs` insertions at [`MAX_NODE_CAP_LOGS`] (`256`).
        #[inline]
        pub fn admit_cap_log_insert(&mut self, already_present: bool) -> (admitted: bool)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                admitted <==> (already_present || old(self).spec_cap_logs_len() < MAX_NODE_CAP_LOGS),
                (admitted && already_present)
                    ==> final(self).spec_cap_logs_len() == old(self).spec_cap_logs_len(),
                (admitted && !already_present)
                    ==> final(self).spec_cap_logs_len() == old(self).spec_cap_logs_len() + 1,
                admitted ==> (
                    final(self).spec_phase() == old(self).spec_phase()
                    && final(self).spec_vault_interactive_unlocked() == old(self).spec_vault_interactive_unlocked()
                    && final(self).spec_has_unlocked_secrets() == old(self).spec_has_unlocked_secrets()
                    && final(self).spec_zone3_spool_count() == old(self).spec_zone3_spool_count()
                    && final(self).spec_human_ceremony_count() == old(self).spec_human_ceremony_count()
                    && final(self).spec_ceremony_pending() == old(self).spec_ceremony_pending()
                ),
                !admitted ==> *final(self) == *old(self),
                final(self).spec_cap_logs_len() <= MAX_NODE_CAP_LOGS,
            ]
        {
            if already_present {
                true
            } else if self.cap_logs_len < MAX_NODE_CAP_LOGS {
                self.cap_logs_len += 1usize;
                true
            } else {
                false
            }
        }

        /// Update tracked `cap_logs_len` when removing an existing resource capability log.
        #[inline]
        pub fn record_cap_log_remove(&mut self, was_present: bool) -> (new_len: usize)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                new_len == final(self).spec_cap_logs_len(),
                new_len <= MAX_NODE_CAP_LOGS,
                (was_present && old(self).spec_cap_logs_len() > 0usize)
                    ==> new_len == old(self).spec_cap_logs_len() - 1,
                (!was_present || old(self).spec_cap_logs_len() == 0usize)
                    ==> new_len == old(self).spec_cap_logs_len(),
                final(self).spec_phase() == old(self).spec_phase(),
                final(self).spec_vault_interactive_unlocked() == old(self).spec_vault_interactive_unlocked(),
                final(self).spec_has_unlocked_secrets() == old(self).spec_has_unlocked_secrets(),
                final(self).spec_zone3_spool_count() == old(self).spec_zone3_spool_count(),
                final(self).spec_human_ceremony_count() == old(self).spec_human_ceremony_count(),
                final(self).spec_ceremony_pending() == old(self).spec_ceremony_pending(),
            ]
        {
            if was_present && self.cap_logs_len > 0usize {
                self.cap_logs_len -= 1usize;
            }
            self.cap_logs_len
        }

        /// Law I: Validate and record CLI invocation argument bounds (`argc <= 32`, `max_arg_len <= 64 KiB`).
        #[inline]
        pub fn record_cli_invocation(&mut self, argc: usize, max_arg_len: usize) -> (admitted: bool)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                admitted <==> (argc <= MAX_CLI_ARGS && max_arg_len <= MAX_CLI_ARG_LEN),
                admitted ==> (
                    final(self).spec_cli_argc() == argc
                    && final(self).spec_cli_max_arg_len() == max_arg_len
                    && final(self).spec_phase() == old(self).spec_phase()
                    && final(self).spec_vault_interactive_unlocked() == old(self).spec_vault_interactive_unlocked()
                    && final(self).spec_has_unlocked_secrets() == old(self).spec_has_unlocked_secrets()
                    && final(self).spec_zone3_spool_count() == old(self).spec_zone3_spool_count()
                    && final(self).spec_human_ceremony_count() == old(self).spec_human_ceremony_count()
                    && final(self).spec_ceremony_pending() == old(self).spec_ceremony_pending()
                    && final(self).spec_cap_logs_len() == old(self).spec_cap_logs_len()
                ),
                !admitted ==> *final(self) == *old(self),
            ]
        {
            if cli_arg_count_within_bounds(argc) && cli_arg_len_within_bounds(max_arg_len) {
                self.cli_argc = argc;
                self.cli_max_arg_len = max_arg_len;
                true
            } else {
                false
            }
        }
    }
}

#[cfg(verus_keep_ghost)]
verus! {

/// Law I & Law III deductive lemma: circadian phase couples bijectively with vault and
/// unlocked-secret presence, and non-witness ceremonies or autonomic ticks can never forge
/// a transition into `InteractiveUnlocked`.
pub proof fn lemma_circadian_phase_secret_coupling_and_bounds(
    m: &VerifiedDeviceAsMachine,
)
    requires
        m.wf(),
    ensures
        (m.spec_phase() != CircadianPhase::InteractiveUnlocked)
            <==> (!m.spec_has_unlocked_secrets() && !m.spec_vault_interactive_unlocked()),
        (m.spec_phase() == CircadianPhase::InteractiveUnlocked)
            <==> (m.spec_has_unlocked_secrets() && m.spec_vault_interactive_unlocked()),
        m.spec_cap_logs_len() <= MAX_NODE_CAP_LOGS,
        m.spec_cli_argc() <= MAX_CLI_ARGS,
        m.spec_cli_max_arg_len() <= MAX_CLI_ARG_LEN,
        m.spec_manual_chores() == 0u64,
{
}

/// Law II deductive lemma: CLI argument bounds, relay key admission, decimal parsing,
/// single-shot UDP probe timeout clamping, and `/readyz` readiness predicates hold across all inputs.
pub proof fn lemma_cli_relay_and_probe_passivity_bounds(
    argc: usize,
    arg_len: usize,
    acc32: u32,
    acc64: u64,
    b: u8,
    key_len: usize,
    requested_ms: u64,
    has_local_addr: bool,
    bound_port: u16,
)
    ensures
        spec_cli_arg_count_within_bounds(argc) <==> argc <= MAX_CLI_ARGS,
        spec_cli_arg_len_within_bounds(arg_len) <==> arg_len <= MAX_CLI_ARG_LEN,
        (key_len == 0usize || key_len > RELAY_MAX_KEY_LEN)
            ==> !spec_admit_relay_daemon_config(true, true, true, Some(key_len)),
        spec_cli_u32_decimal_digit_step(acc32, b) is Some
            ==> ((acc32 as nat) * 10nat + ((b - 48u8) as nat)) <= (u32::MAX as nat),
        spec_cli_u64_decimal_digit_step(acc64, b) is Some
            ==> ((acc64 as nat) * 10nat + ((b - 48u8) as nat)) <= (u64::MAX as nat),
        spec_clamp_udp_probe_timeout_ms(requested_ms) >= MIN_UDP_PROBE_TIMEOUT_MS,
        spec_clamp_udp_probe_timeout_ms(requested_ms) <= MAX_UDP_PROBE_TIMEOUT_MS,
        spec_clamp_udp_probe_timeout_ms(DEFAULT_UDP_PROBE_TIMEOUT_MS) == DEFAULT_UDP_PROBE_TIMEOUT_MS,
        spec_is_relay_udp_socket_ready(has_local_addr, bound_port)
            ==> (has_local_addr && bound_port != 0u16),
{
}

/// End-to-end constructive witness exercising `VerifiedDeviceAsMachine`, `DaemonUnlockWitness`,
/// and `ProbeUdpEmitPermit` across Laws I, II, and III.
pub fn witness_verified_device_as_mealy_lifecycle() {
    let mut m = VerifiedDeviceAsMachine::boot_daemon_only(0u64);
    assert(m.wf());
    let p0 = m.phase();
    let u0 = m.is_unlocked();
    let z0 = m.is_zone0_zeroized();
    let z1 = m.is_zone1_mounted();
    let z2 = m.is_zone2_mounted();
    let z3 = m.is_zone3_online();
    let w0 = m.poll_daemon_tick_work();
    let c0 = m.check_runtime_coupling(false, false, 0usize);
    assert(p0 == CircadianPhase::BootDaemonOnly);
    assert(!u0 && z0 && !z1 && !z2 && z3 && w0 == 0u64 && c0);

    // Autonomic Zone-3 duties run while locked without human ceremony or phantom spool drift.
    let a1 = m.step_autonomic(AutonomicAction::RunZone3Duty(
        Zone3AutonomicDuty::SymbiosomeEcvrfAuditResponder,
    ));
    let a2 = m.step_autonomic(AutonomicAction::RunZone3Duty(
        Zone3AutonomicDuty::SealedInboxSpooler,
    ));
    let sp0 = m.zone3_spool_count();
    let w_idle = m.poll_daemon_tick_work();
    let synced = m.sync_locked_spool_count(1u64);
    let sp1 = m.zone3_spool_count();
    let w_spooled = m.poll_daemon_tick_work();
    let hc0 = m.human_ceremony_count();
    assert(a1 && a2 && sp0 == 0u64 && w_idle == 0u64);
    assert(synced && sp1 == 1u64 && w_spooled == 1u64 && hc0 == 0u64);

    // Non-witness VaultUnlock ceremony trigger cannot unlock the machine.
    let forged = m.record_human_ceremony(HumanCeremonyTrigger::VaultUnlock);
    assert(!forged);
    let none_w = VerifiedDeviceAsMachine::mint_unlock_witness(true, false);
    assert(none_w is None);

    // Begin unlock ceremony, mint move-only DaemonUnlockWitness, and transition to InteractiveUnlocked.
    let begun = m.begin_unlock_ceremony();
    let pend = m.ceremony_pending();
    assert(begun && pend);
    let witness = VerifiedDeviceAsMachine::mint_unlock_witness(true, true).unwrap();
    let unlocked_ok = m.transition_unlock(witness);
    let p1 = m.phase();
    let u1 = m.is_unlocked();
    let z0_u = m.is_zone0_zeroized();
    let z1_u = m.is_zone1_mounted();
    let z2_u = m.is_zone2_mounted();
    let pz0 = m.is_personal_zone_accessible(PersonalZone::Zone0Enclave);
    let pz1 = m.is_personal_zone_accessible(PersonalZone::Zone1Db);
    let pz2 = m.is_personal_zone_accessible(PersonalZone::Zone2Cas);
    let sp_u = m.zone3_spool_count();
    let w_u = m.poll_daemon_tick_work();
    let c1 = m.check_runtime_coupling(true, true, 0usize);
    assert(unlocked_ok && p1 == CircadianPhase::InteractiveUnlocked && u1);
    assert(!z0_u && z1_u && z2_u && pz0 && pz1 && pz2 && sp_u == 0u64 && w_u == 0u64 && c1);

    // Bounded cap_logs & CLI bounds & post-unlock ceremonies.
    let cap_in = m.admit_cap_log_insert(false);
    let cap_len = m.cap_logs_len();
    let cli_ok = m.record_cli_invocation(4usize, 128usize);
    let cer1 = m.record_human_ceremony(HumanCeremonyTrigger::SocialPairOrRevoke);
    let cer2 = m.record_human_ceremony(HumanCeremonyTrigger::QuarantinedDefectorDialogClick);
    let hc3 = m.human_ceremony_count();
    let chores = m.manual_chores();
    assert(cap_in && cap_len == 1usize && cli_ok && cer1 && cer2 && hc3 == 3u64 && chores == 0u64);

    // ScreenOffLock fails closed if secrets or vault are still unlocked, and succeeds once both lock.
    let bad_lock1 = m.transition_lock_screen_off(false, true);
    let bad_lock2 = m.transition_lock_screen_off(true, false);
    let good_lock = m.transition_lock_screen_off(true, true);
    let p2 = m.phase();
    let u2 = m.is_unlocked();
    let z0_l = m.is_zone0_zeroized();
    let c2 = m.check_runtime_coupling(false, false, 1usize);
    let cap_after_rm = m.record_cap_log_remove(true);
    assert(!bad_lock1 && !bad_lock2 && good_lock);
    assert(p2 == CircadianPhase::ScreenOffLocked && !u2 && z0_l && c2 && cap_after_rm == 0usize);

    // Single-shot ProbeUdpEmitPermit bounded to 1 packet and [100 ms, 10_000 ms].
    let permit = ProbeUdpEmitPermit::issue(0u64);
    let pkt_budget = permit.packet_budget();
    let clamped = permit.clamped_timeout_ms();
    let consumed_ms = permit.consume_single_packet();
    assert(pkt_budget == 1u8 && clamped == MIN_UDP_PROBE_TIMEOUT_MS && consumed_ms == MIN_UDP_PROBE_TIMEOUT_MS);
}

} // verus!
