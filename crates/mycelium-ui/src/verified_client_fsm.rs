// SPDX-License-Identifier: AGPL-3.0-or-later
#![cfg_attr(not(verus_keep_ghost), forbid(unsafe_code))]
#![allow(unexpected_cfgs)]
//! Single-AST Private-State Sans-I/O Client, AirShare, BLE/Sonic, Epoch, Notification, IPC & APK
//! Mealy Machines (`verified_client_fsm`).
//!
//! Enforces the Three Universal Machine Laws across all client-facing state machines:
//! - **Law I (Private-State Boundary)**: All Mealy state structs keep fields module-private so
//!   no external caller can forge counters, epochs, generations, watermarks, or budgets.
//! - **Law II (Finite Lyapunov Energy & Background Quiescence)**: Autonomous AirShare beacon,
//!   control-retry, sender-tail, and receiver-watchdog loops strictly decrease integer Lyapunov
//!   potential `Φ' < Φ` on every emitted `VerifiedAirShareTxPermit` (`Φ == 0` or terminal phase
//!   emits `0` permits), and `VerifiedBleRadioMealy` forbids active scanning whenever backgrounded
//!   with zero remaining discovery impulse (`!fg_visible && impulse_remaining_ms == 0`).
//! - **Law III (Move-Only Linear Capabilities)**: `VerifiedAirShareTxPermit`, `VerifiedNotifPermit`,
//!   `VerifiedWindowCapPermit`, and `Apk5LockInstallPermit` have private fields and neither `Copy`
//!   nor `Clone`, forcing single-consumption authorization proofs at every effect boundary.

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

macro_rules! dual_value_structs {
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
                #[derive(Copy, Clone, PartialEq, Eq)]
                $(#[$meta])*
                $vis struct $name {
                    $( $fvis $fname : $fty ),*
                }
            )*
        }
        $(
            #[cfg(not(verus_keep_ghost))]
            #[derive(Copy, Clone, PartialEq, Eq, Debug, Default)]
            $(#[$meta])*
            $vis struct $name {
                $( $fvis $fname : $fty ),*
            }
        )*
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
            $vis:vis fn $name:ident ( $( $arg:ident : $arg_ty:ty ),* $(,)? ) -> ( $ret_name:ident : $ret_ty:ty )
                requires [ $($req:tt)* ]
                ensures [ $($ens:tt)+ ]
            $body:block
        )*
    ) => {
        #[cfg(verus_keep_ghost)]
        verus_ghost_block! {
            $(
                $(#[$meta])*
                $vis fn $name ( $( $arg : $arg_ty ),* ) -> ( $ret_name : $ret_ty )
                    requires $($req)* true,
                    ensures $($ens)+
                $body
            )*
        }
        $(
            #[cfg(not(verus_keep_ghost))]
            #[allow(
                clippy::manual_range_contains,
                clippy::manual_clamp,
                clippy::implicit_saturating_sub,
                clippy::too_many_arguments
            )]
            $(#[$meta])*
            $vis fn $name ( $( $arg : $arg_ty ),* ) -> $ret_ty
            $body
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
                    clippy::manual_div_ceil,
                    clippy::implicit_saturating_sub,
                    clippy::implicit_saturating_add,
                    clippy::too_many_arguments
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
                    clippy::manual_div_ceil,
                    clippy::implicit_saturating_sub,
                    clippy::implicit_saturating_add,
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

dual_consts! {
    /// Hard Lyapunov ceiling on AirShare LAN receive-window beacon ticks (`120` ticks at `2,500 ms` = `300 s`).
    pub const AIRSHARE_MAX_BEACON_TICKS: u16 = 120;
    /// AirShare LAN receive-window beacon cadence (`2,500 ms`).
    pub const AIRSHARE_BEACON_INTERVAL_MS: u64 = 2_500;
    /// Hard Lyapunov ceiling on AirShare control retries (`18` retries at `250 ms` = `4,500 ms`).
    pub const AIRSHARE_MAX_CTRL_RETRIES: u16 = 18;
    /// AirShare control retry interval (`250 ms`) for KEM fetch and offer ACK.
    pub const AIRSHARE_CTRL_RETRY_INTERVAL_MS: u64 = 250;
    /// AirShare control handshake timeout ceiling (`4,500 ms`).
    pub const AIRSHARE_CTRL_TIMEOUT_MS: u64 = 4_500;
    /// Hard Lyapunov ceiling on AirShare sender tail retransmit ticks (`26` ticks at `450 ms` <= `12 s`).
    pub const AIRSHARE_MAX_TAIL_TICKS: u16 = 26;
    /// AirShare sender tail tick interval (`450 ms`).
    pub const AIRSHARE_TAIL_TICK_INTERVAL_MS: u64 = 450;
    /// Hard Lyapunov ceiling on AirShare receiver transfer watchdog ticks (`40` ticks at `380 ms` ~ `15 s`).
    pub const AIRSHARE_MAX_WATCHDOG_TICKS: u16 = 40;
    /// AirShare receiver transfer watchdog tick interval (`380 ms`).
    pub const AIRSHARE_WATCHDOG_INTERVAL_MS: u64 = 380;
    /// AirShare transfer loop states (`Idle = 0`, `Active = 1`, `Completed = 2`, `Cancelled = 3`).
    pub const AIRSHARE_FSM_IDLE: u8 = 0;
    pub const AIRSHARE_FSM_ACTIVE: u8 = 1;
    pub const AIRSHARE_FSM_COMPLETED: u8 = 2;
    pub const AIRSHARE_FSM_CANCELLED: u8 = 3;
    /// AirShare PHY hotspot & L2CAP server states (`Stopped = 0`, `Starting = 1`, `Active = 2`, `Closed = 3`).
    pub const AIRSHARE_PHY_STOPPED: u8 = 0;
    pub const AIRSHARE_PHY_STARTING: u8 = 1;
    pub const AIRSHARE_PHY_ACTIVE: u8 = 2;
    pub const AIRSHARE_PHY_CLOSED: u8 = 3;
    /// AirShare linear transmit permit discriminants (`1 = Beacon`, `2 = CtrlRetry`, `3 = TailRetx`, `4 = Watchdog`).
    pub const AIRSHARE_TX_KIND_BEACON: u8 = 1;
    pub const AIRSHARE_TX_KIND_CTRL_RETRY: u8 = 2;
    pub const AIRSHARE_TX_KIND_TAIL_RETX: u8 = 3;
    pub const AIRSHARE_TX_KIND_WATCHDOG: u8 = 4;

    /// BLE radio Mealy phases (`Stopped = 0`, `WaitingAdapterOn = 1`, `Active = 2`).
    pub const BLE_RADIO_STOPPED: u8 = 0;
    pub const BLE_RADIO_WAITING_ADAPTER_ON: u8 = 1;
    pub const BLE_RADIO_ACTIVE: u8 = 2;
    /// Consecutive GATT client write failure cap before disconnecting and cooling down peer (`2`).
    pub const MAX_GATT_FAILURES: u8 = 2;
    /// Consecutive GATT server notify failure cap before tripping dead-adapter cooldown (`3`).
    pub const MAX_NOTIFY_FAILURES: u8 = 3;
    /// Base peer retry pause cooldown on GATT failure (`10,000 ms`).
    pub const BLE_PEER_COOLDOWN_MS: u64 = 10_000;
    /// Maximum exponential peer retry pause cooldown (`120,000 ms`).
    pub const BLE_MAX_PEER_COOLDOWN_MS: u64 = 120_000;
    /// Dead-adapter circuit breaker cooldown (`30,000 ms`).
    pub const BLE_DEAD_ADAPTER_COOLDOWN_MS: u64 = 30_000;
    /// Lexicographic BLE link-ID initiator tiebreak grace window (`6,000 ms`).
    pub const BLE_ROLE_TIEBREAK_GRACE_MS: u64 = 6_000;
    /// Default foreground/user-initiated discovery impulse duration (`15,000 ms`).
    pub const BLE_DEFAULT_IMPULSE_SCAN_MS: u64 = 15_000;

    /// Sonic acoustic pairing session modes (`Idle = 0`, `Playing = 1`, `Listening = 2`).
    pub const SONIC_SESSION_IDLE: u8 = 0;
    pub const SONIC_SESSION_PLAYING: u8 = 1;
    pub const SONIC_SESSION_LISTENING: u8 = 2;
    /// Minimum rolling acoustic capture window capacity (`288,000` samples = `6.0 s` at `48 kHz`).
    pub const MIN_SONIC_ROLLING_SAMPLES: usize = 288_000;
    /// Maximum rolling acoustic capture window capacity (`960,000` samples = `10.0 s` at `96 kHz`).
    pub const MAX_SONIC_ROLLING_SAMPLES: usize = 960_000;
    /// Minimum buffered samples before running the first Reed-Solomon 16-MFSK decode (`82,000` = `1.708 s` at `48 kHz`).
    pub const SONIC_FIRST_DECODE_THRESHOLD_SAMPLES: usize = 82_000;
    /// Incremental PCM samples required between successive decode attempts (`21,600` = `450 ms` at `48 kHz`).
    pub const SONIC_DECODE_CADENCE_SAMPLES: usize = 21_600;

    /// Client single-flight epoch fence domains (`1 = Refresh`, `2 = Search`, `3 = Thread`, `4 = InviteTicket`, `5 = QrEncode`).
    pub const CLIENT_EPOCH_DOMAIN_REFRESH: u8 = 1;
    pub const CLIENT_EPOCH_DOMAIN_SEARCH: u8 = 2;
    pub const CLIENT_EPOCH_DOMAIN_THREAD: u8 = 3;
    pub const CLIENT_EPOCH_DOMAIN_INVITE_TICKET: u8 = 4;
    pub const CLIENT_EPOCH_DOMAIN_QR_ENCODE: u8 = 5;

    /// Hard cap on concurrent conversation threads retained in the notification center (`64`).
    pub const MAX_NOTIF_CONVERSATIONS: usize = 64;
    /// Hard cap on buffered messages per conversation thread in `MessagingStyle` notifications (`8`).
    pub const MAX_NOTIF_MSGS_PER_CONV: usize = 8;
    /// Monotone receipt lattice states (`Sent = 0 < Received = 1 < Read = 2`).
    pub const NOTIF_RECEIPT_SENT: u8 = 0;
    pub const NOTIF_RECEIPT_RECEIVED: u8 = 1;
    pub const NOTIF_RECEIPT_READ: u8 = 2;
    /// Highest focused-suppressed chat notification kind (`3 = ChatReaction`).
    pub const NOTIF_CHAT_MAX_KIND: u8 = 3;
    /// Broadcast post notification kind (`15`), strictly suppressed (`0` permits).
    pub const NOTIF_BROADCAST_KIND: u8 = 15;

    /// Number of IPC permissions exclusively bound to `main-shell` (`0..16`).
    pub const TAURI_MAIN_SHELL_PERM_COUNT: u8 = 16;
    /// Total distinct Tauri IPC permissions across `main-shell` and `vault-admin` (`23`).
    pub const TAURI_TOTAL_PERM_COUNT: u8 = 23;
    /// IPC window discriminants (`0 = main-shell`, `1 = vault-admin`).
    pub const IPC_WINDOW_MAIN_SHELL: u8 = 0;
    pub const IPC_WINDOW_VAULT_ADMIN: u8 = 1;

    /// Hard cap on distinct candidate APK versions tracked concurrently (`4`).
    pub const APK_FSM_MAX_VERSIONS: usize = 4;
    /// Hard cap on witness attestations stored per candidate APK version (`64`).
    pub const APK_FSM_MAX_WITNESSES_PER_VER: usize = 64;
    /// Required `2-of-3` offline `Suite 0x01` release council threshold.
    pub const APK_FSM_MIN_COUNCIL_SIGS: usize = 2;
    /// Required 4-axis disjoint quorum branches (`1 Apex Seeder + 3 Checksum Witnesses = 4`).
    pub const APK_FSM_REQUIRED_DISJOINT_BRANCHES: usize = 4;
    /// Per-axis Sybil bucket cap (`3`) preventing single-voucher, single-self-mesh, or single-`/24` quorum starvation.
    pub const APK_FSM_MAX_PER_AXIS_BUCKET: usize = 3;
    /// Minimum `Q0.32` EigenTrust score for an APK Checksum Witness (`0.1800`).
    pub const APK_FSM_TAU_WITNESS_Q32: u32 = 0x2E14_7AE1;
    /// Minimum `Q0.32` EigenTrust score for an APK Apex Seeder (`0.2500`).
    pub const APK_FSM_TAU_SEEDER_Q32: u32 = 0x4000_0000;
    /// Minimum `Q16.16` MBML bilateral reciprocity ratio (`1.00x`) for an APK Apex Seeder.
    pub const APK_FSM_MBML_ONE_Q16: u32 = 65_536;
    /// Maximum APK artifact byte length (`96 MiB`).
    pub const APK_FSM_MAX_SIZE_BYTES: u64 = 96 * 1024 * 1024;
    /// Maximum bounded tree/parent walk steps across IPC projections (`1,024`).
    pub const MAX_IPC_TREE_WALK_STEPS: usize = 1_024;
}

dual_value_structs! {
    /// Canonical outcome returned by [`VerifiedAirShareTransferAndPhyMealy::step_lan_beacon`].
    pub struct AirShareBeaconStepOutcome {
        pub remaining_window_secs: u64,
        pub should_auto_close: bool,
        pub refresh_relay_rendezvous: bool,
    }

    /// Epoch-fenced single-flight token minted by [`VerifiedClientEpochFence`].
    pub struct ClientEpochToken {
        domain: u8,
        account_epoch: u64,
        sub_epoch: u64,
    }

    /// Commutative, associative, idempotent join-semilattice over `Sent(0) < Received(1) < Read(2)`
    /// delivery/read receipts and `(hlc_ms, hlc_logical)` watermarks.
    pub struct VerifiedNotifReceiptSemilattice {
        receipt_state: u8,
        watermark_hlc_ms: u64,
        watermark_hlc_logical: u32,
    }

    /// Stateless Tauri v2 & runtime single-window capability isolation verifier minting
    /// move-only [`VerifiedWindowCapPermit`] tokens.
    pub struct VerifiedIpcCapMachine {
        _unit: u8,
    }
}

dual_linear_structs! {
    /// Move-only linear transmit capability minted exclusively when an autonomous AirShare loop
    /// decreases its integer Lyapunov energy `Φ' < Φ`.
    pub struct VerifiedAirShareTxPermit {
        tx_kind: u8,
        remaining_budget: u16,
        _seal: u8,
    }

    /// Private-field Mealy machine governing all 5 AirShare autonomous loops (`Φ_beacon <= 120`,
    /// `Φ_ctrl <= 18`, `Φ_tail <= 26`, `Φ_watchdog <= 40`) and generation-fenced PHY hotspot & L2CAP state.
    pub struct VerifiedAirShareTransferAndPhyMealy {
        phase: u8,
        expires_unix_s: u64,
        beacon_budget: u16,
        beacon_ticks_emitted: u16,
        ctrl_budget: u16,
        tail_budget: u16,
        tail_ticks_emitted: u16,
        watchdog_budget: u16,
        phy_phase: u8,
        phy_gen: u64,
        l2cap_phase: u8,
        l2cap_gen: u64,
        l2cap_psm: u16,
    }

    /// Private-field Mealy machine governing BLE proximity radio lifecycle, monotonic `generation`,
    /// GATT client/server failure circuit breakers (`2` / `3`, `10,000 ms` peer cooldown), and
    /// Law II background scan quiescence (`!fg_visible && impulse_remaining_ms == 0 ==> !scanning`).
    pub struct VerifiedBleRadioMealy {
        phase: u8,
        generation: u64,
        service_published: bool,
        advertising: bool,
        scanning: bool,
        published_psm: u16,
        fg_visible: bool,
        impulse_remaining_ms: u64,
        adapter_cooldown_until_ms: u64,
        consecutive_notify_failures: u8,
    }

    /// Private-field Mealy machine governing Sonic 16-MFSK acoustic playback & capture generations,
    /// bounded rolling PCM window (`288,000..=960,000` samples), and `82,000` / `21,600` decode cadence.
    pub struct VerifiedSonicSessionMealy {
        mode: u8,
        generation: u64,
        window_cap_samples: usize,
        buffered_samples: usize,
        samples_since_decode: usize,
        decode_in_flight: bool,
    }

    /// Private-field single-flight epoch fence owning monotonic `(account_epoch, refresh_epoch,
    /// search_epoch, thread_epoch, invite_ticket_epoch, qr_encode_epoch)`.
    pub struct VerifiedClientEpochFence {
        account_epoch: u64,
        refresh_epoch: u64,
        refresh_applied_epoch: u64,
        search_epoch: u64,
        thread_epoch: u64,
        thread_applied_epoch: u64,
        invite_ticket_epoch: u64,
        qr_encode_epoch: u64,
        invite_in_flight: bool,
    }

    /// Move-only linear notification dispatch capability minted exclusively when a unique-target,
    /// unfocused, post-watermark notification passes [`VerifiedNotifCenterMealy`].
    pub struct VerifiedNotifPermit {
        kind: u8,
        msg_hlc_ms: u64,
        msg_hlc_logical: u32,
        _seal: u8,
    }

    /// Private-field Mealy machine governing the bounded `64` conversations x `8` messages/thread
    /// notification center ring and persistent HLC watermark join-semilattice.
    pub struct VerifiedNotifCenterMealy {
        active_conversations: usize,
        total_buffered_messages: usize,
        watermark_hlc_ms: u64,
        watermark_hlc_logical: u32,
    }

    /// Move-only linear window capability permit (`main-shell` vs `vault-admin`) minted by
    /// [`VerifiedIpcCapMachine::mint_window_cap_permit`] and consumed by IPC command dispatch.
    pub struct VerifiedWindowCapPermit {
        window_code: u8,
        perm_idx: u8,
        _seal: u8,
    }

    /// Move-only linear APK installation authorization permit minted exclusively when all 5 Locks hold.
    pub struct Apk5LockInstallPermit {
        candidate_version: u64,
        installed_version: u64,
        council_sigs: usize,
        verified_branches: usize,
        _seal: u8,
    }

    /// Private-field Mealy machine enforcing `<= 4` tracked candidate versions x `<= 64` witnesses
    /// and minting [`Apk5LockInstallPermit`] iff all 5 cryptographic & social quorum locks hold.
    pub struct VerifiedApk5LockMachine {
        installed_version: u64,
        highest_seen_version: u64,
        tracked_versions: usize,
        total_tracked_witnesses: usize,
    }
}

#[cfg(not(verus_keep_ghost))]
impl Default for VerifiedAirShareTransferAndPhyMealy {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(not(verus_keep_ghost))]
impl Default for VerifiedBleRadioMealy {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(not(verus_keep_ghost))]
impl Default for VerifiedSonicSessionMealy {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(not(verus_keep_ghost))]
impl Default for VerifiedClientEpochFence {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(not(verus_keep_ghost))]
impl Default for VerifiedNotifCenterMealy {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(not(verus_keep_ghost))]
impl Default for VerifiedApk5LockMachine {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(verus_keep_ghost)]
verus_ghost_block! {
    impl VerifiedAirShareTxPermit {
        pub closed spec fn spec_tx_kind(&self) -> u8 {
            self.tx_kind
        }

        pub closed spec fn spec_remaining_budget(&self) -> u16 {
            self.remaining_budget
        }

        pub closed spec fn wf(&self) -> bool {
            &&& self._seal == 1u8
            &&& self.tx_kind >= AIRSHARE_TX_KIND_BEACON
            &&& self.tx_kind <= AIRSHARE_TX_KIND_WATCHDOG
        }
    }

    impl VerifiedAirShareTransferAndPhyMealy {
        pub closed spec fn spec_phase(&self) -> u8 {
            self.phase
        }

        pub closed spec fn spec_expires_unix_s(&self) -> u64 {
            self.expires_unix_s
        }

        pub closed spec fn spec_beacon_budget(&self) -> u16 {
            self.beacon_budget
        }

        pub closed spec fn spec_ctrl_budget(&self) -> u16 {
            self.ctrl_budget
        }

        pub closed spec fn spec_tail_budget(&self) -> u16 {
            self.tail_budget
        }

        pub closed spec fn spec_watchdog_budget(&self) -> u16 {
            self.watchdog_budget
        }

        pub closed spec fn spec_phy_phase(&self) -> u8 {
            self.phy_phase
        }

        pub closed spec fn spec_phy_gen(&self) -> u64 {
            self.phy_gen
        }

        pub closed spec fn spec_l2cap_phase(&self) -> u8 {
            self.l2cap_phase
        }

        pub closed spec fn spec_l2cap_gen(&self) -> u64 {
            self.l2cap_gen
        }

        pub closed spec fn spec_l2cap_psm(&self) -> u16 {
            self.l2cap_psm
        }

        pub open spec fn spec_total_lyapunov_energy(&self) -> nat {
            (self.spec_beacon_budget() as nat)
                + (self.spec_ctrl_budget() as nat)
                + (self.spec_tail_budget() as nat)
                + (self.spec_watchdog_budget() as nat)
        }

        /// Law I & Law II well-formedness: bounded loop budgets, zero energy in terminal phases,
        /// and positive generation tags whenever PHY hotspot or L2CAP is Starting/Active.
        pub closed spec fn wf(&self) -> bool {
            &&& self.phase <= AIRSHARE_FSM_CANCELLED
            &&& self.beacon_budget <= AIRSHARE_MAX_BEACON_TICKS
            &&& self.beacon_ticks_emitted <= AIRSHARE_MAX_BEACON_TICKS
            &&& self.ctrl_budget <= AIRSHARE_MAX_CTRL_RETRIES
            &&& self.tail_budget <= AIRSHARE_MAX_TAIL_TICKS
            &&& self.tail_ticks_emitted <= AIRSHARE_MAX_TAIL_TICKS
            &&& self.watchdog_budget <= AIRSHARE_MAX_WATCHDOG_TICKS
            &&& ((self.phase == AIRSHARE_FSM_IDLE
                || self.phase == AIRSHARE_FSM_COMPLETED
                || self.phase == AIRSHARE_FSM_CANCELLED) ==> (
                self.beacon_budget == 0
                && self.ctrl_budget == 0
                && self.tail_budget == 0
                && self.watchdog_budget == 0
            ))
            &&& self.phy_phase <= AIRSHARE_PHY_CLOSED
            &&& ((self.phy_phase == AIRSHARE_PHY_STARTING || self.phy_phase == AIRSHARE_PHY_ACTIVE)
                ==> self.phy_gen > 0)
            &&& self.l2cap_phase <= AIRSHARE_PHY_CLOSED
            &&& ((self.l2cap_phase == AIRSHARE_PHY_STARTING || self.l2cap_phase == AIRSHARE_PHY_ACTIVE)
                ==> self.l2cap_gen > 0)
            &&& (self.l2cap_phase != AIRSHARE_PHY_ACTIVE ==> self.l2cap_psm == 0)
            &&& (self.l2cap_phase == AIRSHARE_PHY_ACTIVE ==> self.l2cap_psm > 0)
        }
    }

    impl VerifiedBleRadioMealy {
        pub closed spec fn spec_phase(&self) -> u8 {
            self.phase
        }

        pub closed spec fn spec_generation(&self) -> u64 {
            self.generation
        }

        pub closed spec fn spec_service_published(&self) -> bool {
            self.service_published
        }

        pub closed spec fn spec_advertising(&self) -> bool {
            self.advertising
        }

        pub closed spec fn spec_scanning(&self) -> bool {
            self.scanning
        }

        pub closed spec fn spec_published_psm(&self) -> u16 {
            self.published_psm
        }

        pub closed spec fn spec_fg_visible(&self) -> bool {
            self.fg_visible
        }

        pub closed spec fn spec_impulse_remaining_ms(&self) -> u64 {
            self.impulse_remaining_ms
        }

        pub closed spec fn spec_adapter_cooldown_until_ms(&self) -> u64 {
            self.adapter_cooldown_until_ms
        }

        pub closed spec fn spec_notify_failures(&self) -> u8 {
            self.consecutive_notify_failures
        }

        pub open spec fn spec_active_scan_allowed(&self) -> bool {
            self.spec_phase() == BLE_RADIO_ACTIVE
                && (self.spec_fg_visible() || self.spec_impulse_remaining_ms() > 0)
        }

        /// Law I & Law II background quiescence: `!fg_visible && impulse_remaining_ms == 0 ==> !scanning`.
        pub closed spec fn wf(&self) -> bool {
            &&& self.phase <= BLE_RADIO_ACTIVE
            &&& ((self.phase == BLE_RADIO_WAITING_ADAPTER_ON || self.phase == BLE_RADIO_ACTIVE)
                ==> self.generation > 0)
            &&& (self.phase != BLE_RADIO_ACTIVE ==> (
                !self.service_published
                && !self.advertising
                && !self.scanning
                && self.published_psm == 0
            ))
            &&& ((!self.fg_visible && self.impulse_remaining_ms == 0) ==> !self.scanning)
            &&& self.consecutive_notify_failures < MAX_NOTIFY_FAILURES
        }
    }

    impl VerifiedSonicSessionMealy {
        pub closed spec fn spec_mode(&self) -> u8 {
            self.mode
        }

        pub closed spec fn spec_generation(&self) -> u64 {
            self.generation
        }

        pub closed spec fn spec_window_cap(&self) -> usize {
            self.window_cap_samples
        }

        pub closed spec fn spec_buffered_samples(&self) -> usize {
            self.buffered_samples
        }

        pub closed spec fn spec_samples_since_decode(&self) -> usize {
            self.samples_since_decode
        }

        pub closed spec fn spec_decode_in_flight(&self) -> bool {
            self.decode_in_flight
        }

        /// Law I: Rolling window capacity strictly in `288,000..=960,000` and zero retained samples outside Listening.
        pub closed spec fn wf(&self) -> bool {
            &&& self.mode <= SONIC_SESSION_LISTENING
            &&& ((self.mode == SONIC_SESSION_PLAYING || self.mode == SONIC_SESSION_LISTENING)
                ==> self.generation > 0)
            &&& MIN_SONIC_ROLLING_SAMPLES <= self.window_cap_samples
            &&& self.window_cap_samples <= MAX_SONIC_ROLLING_SAMPLES
            &&& self.buffered_samples <= self.window_cap_samples
            &&& (self.mode != SONIC_SESSION_LISTENING ==> (
                self.buffered_samples == 0
                && self.samples_since_decode == 0
                && !self.decode_in_flight
            ))
        }
    }

    impl ClientEpochToken {
        pub closed spec fn spec_domain(&self) -> u8 {
            self.domain
        }

        pub closed spec fn spec_account_epoch(&self) -> u64 {
            self.account_epoch
        }

        pub closed spec fn spec_sub_epoch(&self) -> u64 {
            self.sub_epoch
        }
    }

    impl VerifiedClientEpochFence {
        pub closed spec fn spec_account_epoch(&self) -> u64 {
            self.account_epoch
        }

        pub closed spec fn spec_refresh_epoch(&self) -> u64 {
            self.refresh_epoch
        }

        pub closed spec fn spec_refresh_applied(&self) -> u64 {
            self.refresh_applied_epoch
        }

        pub closed spec fn spec_search_epoch(&self) -> u64 {
            self.search_epoch
        }

        pub closed spec fn spec_thread_epoch(&self) -> u64 {
            self.thread_epoch
        }

        pub closed spec fn spec_thread_applied(&self) -> u64 {
            self.thread_applied_epoch
        }

        pub closed spec fn spec_invite_epoch(&self) -> u64 {
            self.invite_ticket_epoch
        }

        pub closed spec fn spec_qr_epoch(&self) -> u64 {
            self.qr_encode_epoch
        }

        pub closed spec fn spec_invite_in_flight(&self) -> bool {
            self.invite_in_flight
        }

        pub closed spec fn wf(&self) -> bool {
            &&& self.account_epoch >= 1
            &&& self.refresh_applied_epoch <= self.refresh_epoch
            &&& self.thread_applied_epoch <= self.thread_epoch
        }
    }

    impl VerifiedNotifReceiptSemilattice {
        pub closed spec fn spec_receipt_state(&self) -> u8 {
            self.receipt_state
        }

        pub closed spec fn spec_watermark_ms(&self) -> u64 {
            self.watermark_hlc_ms
        }

        pub closed spec fn spec_watermark_log(&self) -> u32 {
            self.watermark_hlc_logical
        }

        pub closed spec fn wf(&self) -> bool {
            self.receipt_state <= NOTIF_RECEIPT_READ
        }

        pub open spec fn spec_clamp_receipt(s: u8) -> u8 {
            if s >= NOTIF_RECEIPT_READ { NOTIF_RECEIPT_READ } else { s }
        }

        pub open spec fn spec_join_receipt(a: u8, b: u8) -> u8 {
            let ca = Self::spec_clamp_receipt(a);
            let cb = Self::spec_clamp_receipt(b);
            if ca >= cb { ca } else { cb }
        }

        pub open spec fn spec_hlc_leq(a_ms: u64, a_log: u32, b_ms: u64, b_log: u32) -> bool {
            a_ms < b_ms || (a_ms == b_ms && a_log <= b_log)
        }

        pub open spec fn spec_join_hlc(a_ms: u64, a_log: u32, b_ms: u64, b_log: u32) -> (u64, u32) {
            if a_ms > b_ms || (a_ms == b_ms && a_log >= b_log) {
                (a_ms, a_log)
            } else {
                (b_ms, b_log)
            }
        }
    }

    impl VerifiedNotifPermit {
        pub closed spec fn spec_kind(&self) -> u8 {
            self.kind
        }

        pub closed spec fn spec_hlc_ms(&self) -> u64 {
            self.msg_hlc_ms
        }

        pub closed spec fn spec_hlc_log(&self) -> u32 {
            self.msg_hlc_logical
        }

        pub closed spec fn wf(&self) -> bool {
            &&& self._seal == 1u8
            &&& self.kind < NOTIF_BROADCAST_KIND
        }
    }

    impl VerifiedNotifCenterMealy {
        pub closed spec fn spec_active_conversations(&self) -> usize {
            self.active_conversations
        }

        pub closed spec fn spec_total_buffered_messages(&self) -> usize {
            self.total_buffered_messages
        }

        pub closed spec fn spec_watermark_ms(&self) -> u64 {
            self.watermark_hlc_ms
        }

        pub closed spec fn spec_watermark_log(&self) -> u32 {
            self.watermark_hlc_logical
        }

        pub closed spec fn wf(&self) -> bool {
            &&& self.active_conversations <= MAX_NOTIF_CONVERSATIONS
            &&& self.total_buffered_messages <= self.active_conversations * MAX_NOTIF_MSGS_PER_CONV
        }
    }

    impl VerifiedWindowCapPermit {
        pub closed spec fn spec_window_code(&self) -> u8 {
            self.window_code
        }

        pub closed spec fn spec_perm_idx(&self) -> u8 {
            self.perm_idx
        }

        pub closed spec fn wf(&self) -> bool {
            &&& self._seal == 1u8
            &&& ((self.window_code == IPC_WINDOW_MAIN_SHELL && self.perm_idx < TAURI_MAIN_SHELL_PERM_COUNT)
                || (self.window_code == IPC_WINDOW_VAULT_ADMIN
                    && self.perm_idx >= TAURI_MAIN_SHELL_PERM_COUNT
                    && self.perm_idx < TAURI_TOTAL_PERM_COUNT))
        }
    }

    impl VerifiedIpcCapMachine {
        pub open spec fn spec_is_window_permission_authorized(
            is_vault_admin_window: bool,
            perm_idx: u8,
        ) -> bool {
            if perm_idx >= TAURI_TOTAL_PERM_COUNT {
                false
            } else if perm_idx < TAURI_MAIN_SHELL_PERM_COUNT {
                !is_vault_admin_window
            } else {
                is_vault_admin_window
            }
        }
    }

    impl Apk5LockInstallPermit {
        pub closed spec fn spec_candidate_version(&self) -> u64 {
            self.candidate_version
        }

        pub closed spec fn spec_installed_version(&self) -> u64 {
            self.installed_version
        }

        pub closed spec fn spec_council_sigs(&self) -> usize {
            self.council_sigs
        }

        pub closed spec fn spec_verified_branches(&self) -> usize {
            self.verified_branches
        }

        pub closed spec fn wf(&self) -> bool {
            &&& self._seal == 1u8
            &&& self.candidate_version > self.installed_version
            &&& self.council_sigs >= APK_FSM_MIN_COUNCIL_SIGS
            &&& self.verified_branches >= APK_FSM_REQUIRED_DISJOINT_BRANCHES
        }
    }

    impl VerifiedApk5LockMachine {
        pub closed spec fn spec_installed_version(&self) -> u64 {
            self.installed_version
        }

        pub closed spec fn spec_highest_seen_version(&self) -> u64 {
            self.highest_seen_version
        }

        pub closed spec fn spec_tracked_versions(&self) -> usize {
            self.tracked_versions
        }

        pub closed spec fn spec_total_witnesses(&self) -> usize {
            self.total_tracked_witnesses
        }

        pub closed spec fn wf(&self) -> bool {
            &&& self.tracked_versions <= APK_FSM_MAX_VERSIONS
            &&& self.total_tracked_witnesses <= APK_FSM_MAX_VERSIONS * APK_FSM_MAX_WITNESSES_PER_VER
            &&& (self.tracked_versions == 0 ==> self.total_tracked_witnesses == 0)
            &&& self.highest_seen_version >= self.installed_version
        }
    }
}

// ===========================================================================
// 1. VerifiedAirShareTransferAndPhyMealy + VerifiedAirShareTxPermit
// ===========================================================================

dual_impl_const_verified! {
    impl VerifiedAirShareTxPermit {
        /// Discriminant of the authorized autonomous AirShare transmission (`1..=4`).
        #[inline] #[must_use]
        pub const fn tx_kind(&self) -> (k: u8)
            requires [self.wf(),]
            ensures [k == self.spec_tx_kind(), k >= AIRSHARE_TX_KIND_BEACON, k <= AIRSHARE_TX_KIND_WATCHDOG]
        {
            self.tx_kind
        }

        /// Remaining Lyapunov budget in this loop immediately after minting this permit.
        #[inline] #[must_use]
        pub const fn remaining_budget(&self) -> (rem: u16)
            requires [self.wf(),]
            ensures [rem == self.spec_remaining_budget()]
        {
            self.remaining_budget
        }
    }
}

dual_impl_verified! {
    impl VerifiedAirShareTxPermit {
        /// Consume the move-only transmit permit at the network emission boundary.
        #[inline]
        pub fn consume(self) -> (kind: u8)
            requires [self.wf(),]
            ensures [kind == self.spec_tx_kind(), kind >= AIRSHARE_TX_KIND_BEACON, kind <= AIRSHARE_TX_KIND_WATCHDOG]
        {
            self.tx_kind
        }
    }
}

dual_impl_const_verified! {
    impl VerifiedAirShareTransferAndPhyMealy {
        /// Construct a quiescent [`VerifiedAirShareTransferAndPhyMealy`] with `Φ == 0` and stopped PHY.
        #[inline] #[must_use]
        pub const fn new() -> (s: Self)
            requires []
            ensures [
                s.wf(),
                s.spec_phase() == AIRSHARE_FSM_IDLE,
                s.spec_total_lyapunov_energy() == 0,
                s.spec_phy_phase() == AIRSHARE_PHY_STOPPED,
                s.spec_l2cap_phase() == AIRSHARE_PHY_STOPPED,
            ]
        {
            Self {
                phase: AIRSHARE_FSM_IDLE,
                expires_unix_s: 0,
                beacon_budget: 0,
                beacon_ticks_emitted: 0,
                ctrl_budget: 0,
                tail_budget: 0,
                tail_ticks_emitted: 0,
                watchdog_budget: 0,
                phy_phase: AIRSHARE_PHY_STOPPED,
                phy_gen: 0,
                l2cap_phase: AIRSHARE_PHY_STOPPED,
                l2cap_gen: 0,
                l2cap_psm: 0,
            }
        }

        #[inline] #[must_use]
        pub const fn phase(&self) -> (p: u8)
            requires [self.wf(),]
            ensures [p == self.spec_phase(), p <= AIRSHARE_FSM_CANCELLED]
        {
            self.phase
        }

        #[inline] #[must_use]
        pub const fn expires_unix_s(&self) -> (exp: u64)
            requires [self.wf(),]
            ensures [exp == self.spec_expires_unix_s()]
        {
            self.expires_unix_s
        }

        #[inline] #[must_use]
        pub const fn beacon_budget(&self) -> (b: u16)
            requires [self.wf(),]
            ensures [b == self.spec_beacon_budget(), b <= AIRSHARE_MAX_BEACON_TICKS]
        {
            self.beacon_budget
        }

        #[inline] #[must_use]
        pub const fn ctrl_budget(&self) -> (b: u16)
            requires [self.wf(),]
            ensures [b == self.spec_ctrl_budget(), b <= AIRSHARE_MAX_CTRL_RETRIES]
        {
            self.ctrl_budget
        }

        #[inline] #[must_use]
        pub const fn tail_budget(&self) -> (b: u16)
            requires [self.wf(),]
            ensures [b == self.spec_tail_budget(), b <= AIRSHARE_MAX_TAIL_TICKS]
        {
            self.tail_budget
        }

        #[inline] #[must_use]
        pub const fn watchdog_budget(&self) -> (b: u16)
            requires [self.wf(),]
            ensures [b == self.spec_watchdog_budget(), b <= AIRSHARE_MAX_WATCHDOG_TICKS]
        {
            self.watchdog_budget
        }

        #[inline] #[must_use]
        pub const fn phy_phase(&self) -> (p: u8)
            requires [self.wf(),]
            ensures [p == self.spec_phy_phase(), p <= AIRSHARE_PHY_CLOSED]
        {
            self.phy_phase
        }

        #[inline] #[must_use]
        pub const fn phy_gen(&self) -> (g: u64)
            requires [self.wf(),]
            ensures [g == self.spec_phy_gen()]
        {
            self.phy_gen
        }

        #[inline] #[must_use]
        pub const fn l2cap_phase(&self) -> (p: u8)
            requires [self.wf(),]
            ensures [p == self.spec_l2cap_phase(), p <= AIRSHARE_PHY_CLOSED]
        {
            self.l2cap_phase
        }

        #[inline] #[must_use]
        pub const fn l2cap_gen(&self) -> (g: u64)
            requires [self.wf(),]
            ensures [g == self.spec_l2cap_gen()]
        {
            self.l2cap_gen
        }

        #[inline] #[must_use]
        pub const fn l2cap_psm(&self) -> (psm: u16)
            requires [self.wf(),]
            ensures [psm == self.spec_l2cap_psm()]
        {
            self.l2cap_psm
        }

        /// Canonical read-only window expiry probe returning `(remaining_window_secs, should_auto_close)`.
        #[inline] #[must_use]
        pub const fn inspect_window_expiry(now_s: u64, expires_unix_s: u64) -> (out: (u64, bool))
            requires []
            ensures [
                out.1 == (now_s >= expires_unix_s),
                out.1 ==> out.0 == 0u64,
                !out.1 ==> out.0 == expires_unix_s - now_s,
            ]
        {
            if now_s >= expires_unix_s {
                (0u64, true)
            } else {
                (expires_unix_s - now_s, false)
            }
        }

        /// Outbound wire teardown gate (`OfferDeclined` / `TransferDoneAck` require matching active outbound session).
        #[inline] #[must_use]
        pub const fn authorize_outbound_wire_teardown(
            is_outbound: bool,
            is_terminal: bool,
            entry_session_matches_wire: bool,
        ) -> (allowed: bool)
            requires []
            ensures [allowed == (is_outbound && !is_terminal && entry_session_matches_wire)]
        {
            is_outbound && !is_terminal && entry_session_matches_wire
        }

        /// One-way VLAN diode direct-path verification gate (`SM-17`).
        #[inline] #[must_use]
        pub const fn authorize_direct_path_verified(
            direct_tx_sent: bool,
            rx_unrelayed_usable: bool,
            peer_confirmed_our_direct_rx: bool,
            sent_direct_only: bool,
        ) -> (verified: bool)
            requires []
            ensures [
                verified == (direct_tx_sent && rx_unrelayed_usable && (peer_confirmed_our_direct_rx || sent_direct_only)),
            ]
        {
            direct_tx_sent && rx_unrelayed_usable && (peer_confirmed_our_direct_rx || sent_direct_only)
        }
    }
}

dual_impl_verified! {
    impl VerifiedAirShareTransferAndPhyMealy {
        /// Arm the LAN receive-window beacon loop with bounded energy `Φ_beacon <= 120` ticks (`2,500 ms` cadence).
        #[inline]
        pub fn open_receive_window(&mut self, now_s: u64, expires_unix_s: u64) -> (armed: bool)
            requires [old(self).wf(),]
            ensures [
                final(self).wf(),
                final(self).spec_beacon_budget() <= AIRSHARE_MAX_BEACON_TICKS,
                now_s >= expires_unix_s ==> (!armed && final(self).spec_total_lyapunov_energy() == 0 && final(self).spec_phase() == AIRSHARE_FSM_CANCELLED),
                now_s < expires_unix_s ==> (armed && final(self).spec_phase() == AIRSHARE_FSM_ACTIVE && final(self).spec_beacon_budget() >= 1),
            ]
        {
            self.expires_unix_s = expires_unix_s;
            self.beacon_ticks_emitted = 0;
            self.ctrl_budget = 0;
            self.tail_budget = 0;
            self.tail_ticks_emitted = 0;
            self.watchdog_budget = 0;
            if now_s >= expires_unix_s {
                self.phase = AIRSHARE_FSM_CANCELLED;
                self.beacon_budget = 0;
                false
            } else {
                let rem_s = expires_unix_s - now_s;
                // Bound ticks to ceil(rem_s * 1000 / 2500) = ceil(rem_s * 2 / 5), clamped to 1..=120.
                let capped_s = if rem_s > 300 { 300 } else { rem_s };
                let computed = ((capped_s * 2) + 4) / 5;
                let ticks = if computed == 0 {
                    1u16
                } else if computed > (AIRSHARE_MAX_BEACON_TICKS as u64) {
                    AIRSHARE_MAX_BEACON_TICKS
                } else {
                    computed as u16
                };
                self.phase = AIRSHARE_FSM_ACTIVE;
                self.beacon_budget = ticks;
                true
            }
        }

        /// Step the LAN receive-window beacon loop: auto-closes with `0` permits when `now_s >= expires_unix_s`
        /// or `Φ_beacon == 0`; otherwise strictly decreases `Φ' < Φ` and mints one [`VerifiedAirShareTxPermit`].
        #[inline]
        pub fn step_lan_beacon(&mut self, now_s: u64) -> (out: (Option<VerifiedAirShareTxPermit>, AirShareBeaconStepOutcome))
            requires [old(self).wf(),]
            ensures [
                final(self).wf(),
                (old(self).spec_phase() != AIRSHARE_FSM_ACTIVE
                    || now_s >= old(self).spec_expires_unix_s()
                    || old(self).spec_beacon_budget() == 0) ==> (
                    out.0.is_none()
                    && out.1.should_auto_close
                    && out.1.remaining_window_secs == 0
                    && final(self).spec_total_lyapunov_energy() == 0
                ),
                out.0.is_some() ==> (
                    out.0.unwrap().wf()
                    && out.0.unwrap().spec_tx_kind() == AIRSHARE_TX_KIND_BEACON
                    && !out.1.should_auto_close
                    && out.1.remaining_window_secs == old(self).spec_expires_unix_s() - now_s
                    && final(self).spec_beacon_budget() < old(self).spec_beacon_budget()
                    && final(self).spec_total_lyapunov_energy() < old(self).spec_total_lyapunov_energy()
                ),
            ]
        {
            if self.phase != AIRSHARE_FSM_ACTIVE
                || now_s >= self.expires_unix_s
                || self.beacon_budget == 0
            {
                self.phase = AIRSHARE_FSM_CANCELLED;
                self.beacon_budget = 0;
                self.ctrl_budget = 0;
                self.tail_budget = 0;
                self.watchdog_budget = 0;
                (
                    None,
                    AirShareBeaconStepOutcome {
                        remaining_window_secs: 0,
                        should_auto_close: true,
                        refresh_relay_rendezvous: false,
                    },
                )
            } else {
                self.beacon_budget -= 1;
                if self.beacon_ticks_emitted < AIRSHARE_MAX_BEACON_TICKS {
                    self.beacon_ticks_emitted += 1;
                }
                let rem_secs = self.expires_unix_s - now_s;
                let refresh_relay = (self.beacon_ticks_emitted % 6) == 0;
                let permit = VerifiedAirShareTxPermit {
                    tx_kind: AIRSHARE_TX_KIND_BEACON,
                    remaining_budget: self.beacon_budget,
                    _seal: 1u8,
                };
                (
                    Some(permit),
                    AirShareBeaconStepOutcome {
                        remaining_window_secs: rem_secs,
                        should_auto_close: false,
                        refresh_relay_rendezvous: refresh_relay,
                    },
                )
            }
        }

        /// Arm the control retry budget (`Φ_ctrl = 18` retries at `250 ms` up to `4,500 ms`) for KEM fetch or offer ACK.
        #[inline]
        pub fn arm_ctrl_retry_loop(&mut self, expires_unix_s: u64) -> (budget: u16)
            requires [old(self).wf(),]
            ensures [
                final(self).wf(),
                final(self).spec_phase() == AIRSHARE_FSM_ACTIVE,
                budget == AIRSHARE_MAX_CTRL_RETRIES,
                final(self).spec_ctrl_budget() == AIRSHARE_MAX_CTRL_RETRIES,
            ]
        {
            self.phase = AIRSHARE_FSM_ACTIVE;
            self.expires_unix_s = expires_unix_s;
            self.beacon_budget = 0;
            self.beacon_ticks_emitted = 0;
            self.ctrl_budget = AIRSHARE_MAX_CTRL_RETRIES;
            self.tail_budget = 0;
            self.tail_ticks_emitted = 0;
            self.watchdog_budget = 0;
            AIRSHARE_MAX_CTRL_RETRIES
        }

        /// Step the control retry loop (`Φ' < Φ` on every permit; `0` permits when `Φ_ctrl == 0` or terminal).
        #[inline]
        pub fn step_ctrl_retry(&mut self) -> (out: Option<VerifiedAirShareTxPermit>)
            requires [old(self).wf(),]
            ensures [
                final(self).wf(),
                (old(self).spec_phase() != AIRSHARE_FSM_ACTIVE || old(self).spec_ctrl_budget() == 0)
                    ==> out.is_none(),
                out.is_some() ==> (
                    out.unwrap().wf()
                    && out.unwrap().spec_tx_kind() == AIRSHARE_TX_KIND_CTRL_RETRY
                    && final(self).spec_ctrl_budget() < old(self).spec_ctrl_budget()
                    && final(self).spec_total_lyapunov_energy() < old(self).spec_total_lyapunov_energy()
                ),
            ]
        {
            if self.phase != AIRSHARE_FSM_ACTIVE || self.ctrl_budget == 0 {
                None
            } else {
                self.ctrl_budget -= 1;
                Some(VerifiedAirShareTxPermit {
                    tx_kind: AIRSHARE_TX_KIND_CTRL_RETRY,
                    remaining_budget: self.ctrl_budget,
                    _seal: 1u8,
                })
            }
        }

        /// Arm the sender tail retransmit budget (`Φ_tail = 26` ticks at `450 ms` up to `12 s`).
        #[inline]
        pub fn arm_sender_tail_loop(&mut self, expires_unix_s: u64) -> (budget: u16)
            requires [old(self).wf(),]
            ensures [
                final(self).wf(),
                final(self).spec_phase() == AIRSHARE_FSM_ACTIVE,
                budget == AIRSHARE_MAX_TAIL_TICKS,
                final(self).spec_tail_budget() == AIRSHARE_MAX_TAIL_TICKS,
            ]
        {
            self.phase = AIRSHARE_FSM_ACTIVE;
            self.expires_unix_s = expires_unix_s;
            self.beacon_budget = 0;
            self.beacon_ticks_emitted = 0;
            self.ctrl_budget = 0;
            self.tail_budget = AIRSHARE_MAX_TAIL_TICKS;
            self.tail_ticks_emitted = 0;
            self.watchdog_budget = 0;
            AIRSHARE_MAX_TAIL_TICKS
        }

        /// Step the sender tail loop (`Φ' < Φ` on every permit; `0` permits when `Φ_tail == 0` or terminal).
        #[inline]
        pub fn step_sender_tail(&mut self) -> (out: (Option<VerifiedAirShareTxPermit>, bool))
            requires [old(self).wf(),]
            ensures [
                final(self).wf(),
                (old(self).spec_phase() != AIRSHARE_FSM_ACTIVE || old(self).spec_tail_budget() == 0)
                    ==> (out.0.is_none() && !out.1),
                out.0.is_some() ==> (
                    out.0.unwrap().wf()
                    && out.0.unwrap().spec_tx_kind() == AIRSHARE_TX_KIND_TAIL_RETX
                    && final(self).spec_tail_budget() < old(self).spec_tail_budget()
                    && final(self).spec_total_lyapunov_energy() < old(self).spec_total_lyapunov_energy()
                ),
            ]
        {
            if self.phase != AIRSHARE_FSM_ACTIVE || self.tail_budget == 0 {
                (None, false)
            } else {
                self.tail_budget -= 1;
                if self.tail_ticks_emitted < AIRSHARE_MAX_TAIL_TICKS {
                    self.tail_ticks_emitted += 1;
                }
                let retransmit_last_slice = (self.tail_ticks_emitted % 2) == 0;
                (
                    Some(VerifiedAirShareTxPermit {
                        tx_kind: AIRSHARE_TX_KIND_TAIL_RETX,
                        remaining_budget: self.tail_budget,
                        _seal: 1u8,
                    }),
                    retransmit_last_slice,
                )
            }
        }

        /// Arm the receiver transfer watchdog budget (`Φ_watchdog = 40` ticks at `380 ms` up to `15 s`).
        #[inline]
        pub fn arm_receiver_watchdog(&mut self, expires_unix_s: u64) -> (budget: u16)
            requires [old(self).wf(),]
            ensures [
                final(self).wf(),
                final(self).spec_phase() == AIRSHARE_FSM_ACTIVE,
                budget == AIRSHARE_MAX_WATCHDOG_TICKS,
                final(self).spec_watchdog_budget() == AIRSHARE_MAX_WATCHDOG_TICKS,
            ]
        {
            self.phase = AIRSHARE_FSM_ACTIVE;
            self.expires_unix_s = expires_unix_s;
            self.beacon_budget = 0;
            self.beacon_ticks_emitted = 0;
            self.ctrl_budget = 0;
            self.tail_budget = 0;
            self.tail_ticks_emitted = 0;
            self.watchdog_budget = AIRSHARE_MAX_WATCHDOG_TICKS;
            AIRSHARE_MAX_WATCHDOG_TICKS
        }

        /// Step the receiver transfer watchdog loop (`Φ' < Φ` on every permit; `0` permits when `Φ_watchdog == 0` or terminal).
        #[inline]
        pub fn step_receiver_watchdog(&mut self) -> (out: Option<VerifiedAirShareTxPermit>)
            requires [old(self).wf(),]
            ensures [
                final(self).wf(),
                (old(self).spec_phase() != AIRSHARE_FSM_ACTIVE || old(self).spec_watchdog_budget() == 0)
                    ==> out.is_none(),
                out.is_some() ==> (
                    out.unwrap().wf()
                    && out.unwrap().spec_tx_kind() == AIRSHARE_TX_KIND_WATCHDOG
                    && final(self).spec_watchdog_budget() < old(self).spec_watchdog_budget()
                    && final(self).spec_total_lyapunov_energy() < old(self).spec_total_lyapunov_energy()
                ),
            ]
        {
            if self.phase != AIRSHARE_FSM_ACTIVE || self.watchdog_budget == 0 {
                None
            } else {
                self.watchdog_budget -= 1;
                Some(VerifiedAirShareTxPermit {
                    tx_kind: AIRSHARE_TX_KIND_WATCHDOG,
                    remaining_budget: self.watchdog_budget,
                    _seal: 1u8,
                })
            }
        }

        /// Transition to `Completed`, immediately zeroing all autonomous Lyapunov budgets (`Φ == 0`).
        #[inline]
        pub fn mark_completed(&mut self) -> (done: bool)
            requires [old(self).wf(),]
            ensures [
                final(self).wf(),
                done,
                final(self).spec_phase() == AIRSHARE_FSM_COMPLETED,
                final(self).spec_total_lyapunov_energy() == 0,
            ]
        {
            self.phase = AIRSHARE_FSM_COMPLETED;
            self.beacon_budget = 0;
            self.ctrl_budget = 0;
            self.tail_budget = 0;
            self.watchdog_budget = 0;
            true
        }

        /// Transition to `Cancelled`, immediately zeroing all autonomous Lyapunov budgets (`Φ == 0`).
        #[inline]
        pub fn mark_cancelled(&mut self) -> (cancelled: bool)
            requires [old(self).wf(),]
            ensures [
                final(self).wf(),
                cancelled,
                final(self).spec_phase() == AIRSHARE_FSM_CANCELLED,
                final(self).spec_total_lyapunov_energy() == 0,
            ]
        {
            self.phase = AIRSHARE_FSM_CANCELLED;
            self.beacon_budget = 0;
            self.ctrl_budget = 0;
            self.tail_budget = 0;
            self.watchdog_budget = 0;
            true
        }

        /// Begin an ephemeral PHY hotspot start, advancing `phy_gen` monotonically (`Stopped -> Starting(gen)`).
        #[inline]
        pub fn begin_phy_hotspot_start(&mut self) -> (gen_opt: Option<u64>)
            requires [old(self).wf(),]
            ensures [
                final(self).wf(),
                old(self).spec_phy_phase() == AIRSHARE_PHY_CLOSED ==> (gen_opt.is_none() && final(self).spec_phy_phase() == AIRSHARE_PHY_CLOSED),
                gen_opt.is_some() ==> (
                    gen_opt.unwrap() > 0
                    && gen_opt.unwrap() == final(self).spec_phy_gen()
                    && (final(self).spec_phy_phase() == AIRSHARE_PHY_STARTING || final(self).spec_phy_phase() == AIRSHARE_PHY_ACTIVE)
                    && final(self).spec_phy_gen() >= old(self).spec_phy_gen()
                ),
            ]
        {
            if self.phy_phase == AIRSHARE_PHY_CLOSED {
                None
            } else if self.phy_phase == AIRSHARE_PHY_ACTIVE {
                Some(self.phy_gen)
            } else if self.phy_gen == u64::MAX {
                None
            } else {
                self.phy_gen += 1;
                self.phy_phase = AIRSHARE_PHY_STARTING;
                Some(self.phy_gen)
            }
        }

        /// Commit a started PHY hotspot reservation, rejecting stale `callback_gen` callbacks.
        #[inline]
        pub fn commit_phy_hotspot_started(&mut self, callback_gen: u64) -> (accepted: bool)
            requires [old(self).wf(),]
            ensures [
                final(self).wf(),
                accepted == (old(self).spec_phy_phase() == AIRSHARE_PHY_STARTING && callback_gen == old(self).spec_phy_gen()),
                accepted ==> (final(self).spec_phy_phase() == AIRSHARE_PHY_ACTIVE && final(self).spec_phy_gen() == callback_gen),
                !accepted ==> (final(self).spec_phy_phase() == old(self).spec_phy_phase() && final(self).spec_phy_gen() == old(self).spec_phy_gen()),
            ]
        {
            if self.phy_phase == AIRSHARE_PHY_STARTING && callback_gen == self.phy_gen {
                self.phy_phase = AIRSHARE_PHY_ACTIVE;
                true
            } else {
                false
            }
        }

        /// Handle a PHY hotspot failure/timeout/stop callback, ignoring stale `callback_gen` values.
        #[inline]
        pub fn fail_or_stop_phy_hotspot_if_gen(&mut self, callback_gen: u64) -> (matched: bool)
            requires [old(self).wf(),]
            ensures [
                final(self).wf(),
                matched == (
                    (old(self).spec_phy_phase() == AIRSHARE_PHY_STARTING || old(self).spec_phy_phase() == AIRSHARE_PHY_ACTIVE)
                    && callback_gen == old(self).spec_phy_gen()
                ),
                matched ==> final(self).spec_phy_phase() == AIRSHARE_PHY_STOPPED,
                !matched ==> (final(self).spec_phy_phase() == old(self).spec_phy_phase() && final(self).spec_phy_gen() == old(self).spec_phy_gen()),
            ]
        {
            if (self.phy_phase == AIRSHARE_PHY_STARTING || self.phy_phase == AIRSHARE_PHY_ACTIVE)
                && callback_gen == self.phy_gen
            {
                self.phy_phase = AIRSHARE_PHY_STOPPED;
                true
            } else {
                false
            }
        }

        /// Explicitly stop the PHY hotspot and advance `phy_gen` so in-flight OS callbacks are invalidated.
        #[inline]
        pub fn stop_phy_hotspot(&mut self) -> (next_gen: u64)
            requires [old(self).wf(),]
            ensures [
                final(self).wf(),
                old(self).spec_phy_phase() != AIRSHARE_PHY_CLOSED ==> final(self).spec_phy_phase() == AIRSHARE_PHY_STOPPED,
                next_gen == final(self).spec_phy_gen(),
                final(self).spec_phy_gen() >= old(self).spec_phy_gen(),
            ]
        {
            if self.phy_phase != AIRSHARE_PHY_CLOSED {
                if self.phy_gen < u64::MAX {
                    self.phy_gen += 1;
                }
                self.phy_phase = AIRSHARE_PHY_STOPPED;
            }
            self.phy_gen
        }

        /// Begin opening an AirShare BLE L2CAP server channel (`Stopped -> Starting(gen)`).
        #[inline]
        pub fn begin_phy_l2cap_listen(&mut self) -> (gen_opt: Option<u64>)
            requires [old(self).wf(),]
            ensures [
                final(self).wf(),
                old(self).spec_l2cap_phase() == AIRSHARE_PHY_CLOSED ==> gen_opt.is_none(),
                gen_opt.is_some() ==> (
                    gen_opt.unwrap() > 0
                    && gen_opt.unwrap() == final(self).spec_l2cap_gen()
                    && (final(self).spec_l2cap_phase() == AIRSHARE_PHY_STARTING || final(self).spec_l2cap_phase() == AIRSHARE_PHY_ACTIVE)
                    && final(self).spec_l2cap_gen() >= old(self).spec_l2cap_gen()
                ),
            ]
        {
            if self.l2cap_phase == AIRSHARE_PHY_CLOSED {
                None
            } else if self.l2cap_phase == AIRSHARE_PHY_ACTIVE {
                Some(self.l2cap_gen)
            } else if self.l2cap_gen == u64::MAX {
                None
            } else {
                self.l2cap_gen += 1;
                self.l2cap_phase = AIRSHARE_PHY_STARTING;
                self.l2cap_psm = 0;
                Some(self.l2cap_gen)
            }
        }

        /// Commit an opened AirShare BLE L2CAP server PSM (`psm > 0`), rejecting stale `callback_gen` values.
        #[inline]
        pub fn commit_phy_l2cap_listening(&mut self, callback_gen: u64, psm: u16) -> (accepted: bool)
            requires [old(self).wf(),]
            ensures [
                final(self).wf(),
                accepted == (old(self).spec_l2cap_phase() == AIRSHARE_PHY_STARTING && callback_gen == old(self).spec_l2cap_gen() && psm > 0u16),
                accepted ==> (final(self).spec_l2cap_phase() == AIRSHARE_PHY_ACTIVE && final(self).spec_l2cap_psm() == psm),
                !accepted ==> (final(self).spec_l2cap_phase() == old(self).spec_l2cap_phase() && final(self).spec_l2cap_gen() == old(self).spec_l2cap_gen()),
            ]
        {
            if self.l2cap_phase == AIRSHARE_PHY_STARTING && callback_gen == self.l2cap_gen && psm > 0 {
                self.l2cap_phase = AIRSHARE_PHY_ACTIVE;
                self.l2cap_psm = psm;
                true
            } else {
                false
            }
        }

        /// Handle L2CAP accept-loop exit for `callback_gen`, ignoring stale generation exits.
        #[inline]
        pub fn on_phy_l2cap_exited(&mut self, callback_gen: u64) -> (matched: bool)
            requires [old(self).wf(),]
            ensures [
                final(self).wf(),
                matched == (
                    (old(self).spec_l2cap_phase() == AIRSHARE_PHY_STARTING || old(self).spec_l2cap_phase() == AIRSHARE_PHY_ACTIVE)
                    && callback_gen == old(self).spec_l2cap_gen()
                ),
                matched ==> (final(self).spec_l2cap_phase() == AIRSHARE_PHY_STOPPED && final(self).spec_l2cap_psm() == 0),
            ]
        {
            if (self.l2cap_phase == AIRSHARE_PHY_STARTING || self.l2cap_phase == AIRSHARE_PHY_ACTIVE)
                && callback_gen == self.l2cap_gen
            {
                self.l2cap_phase = AIRSHARE_PHY_STOPPED;
                self.l2cap_psm = 0;
                true
            } else {
                false
            }
        }

        /// Explicitly stop the AirShare BLE L2CAP server and advance `l2cap_gen`.
        #[inline]
        pub fn stop_phy_l2cap(&mut self) -> (next_gen: u64)
            requires [old(self).wf(),]
            ensures [
                final(self).wf(),
                old(self).spec_l2cap_phase() != AIRSHARE_PHY_CLOSED ==> final(self).spec_l2cap_phase() == AIRSHARE_PHY_STOPPED,
                final(self).spec_l2cap_psm() == 0,
                next_gen == final(self).spec_l2cap_gen(),
                final(self).spec_l2cap_gen() >= old(self).spec_l2cap_gen(),
            ]
        {
            if self.l2cap_phase != AIRSHARE_PHY_CLOSED {
                if self.l2cap_gen < u64::MAX {
                    self.l2cap_gen += 1;
                }
                self.l2cap_phase = AIRSHARE_PHY_STOPPED;
                self.l2cap_psm = 0;
            }
            self.l2cap_gen
        }

        /// Permanently close both PHY hotspot and L2CAP state (`Closed`), invalidating all late callbacks.
        #[inline]
        pub fn close_phy(&mut self) -> (closed: bool)
            requires [old(self).wf(),]
            ensures [
                final(self).wf(),
                closed,
                final(self).spec_phy_phase() == AIRSHARE_PHY_CLOSED,
                final(self).spec_l2cap_phase() == AIRSHARE_PHY_CLOSED,
                final(self).spec_l2cap_psm() == 0,
            ]
        {
            if self.phy_gen < u64::MAX {
                self.phy_gen += 1;
            }
            if self.l2cap_gen < u64::MAX {
                self.l2cap_gen += 1;
            }
            self.phy_phase = AIRSHARE_PHY_CLOSED;
            self.l2cap_phase = AIRSHARE_PHY_CLOSED;
            self.l2cap_psm = 0;
            true
        }
    }
}

// ===========================================================================
// 2. VerifiedBleRadioMealy
// ===========================================================================

dual_impl_const_verified! {
    impl VerifiedBleRadioMealy {
        /// Construct a stopped [`VerifiedBleRadioMealy`] with foreground visibility and zero active radios.
        #[inline] #[must_use]
        pub const fn new() -> (s: Self)
            requires []
            ensures [
                s.wf(),
                s.spec_phase() == BLE_RADIO_STOPPED,
                s.spec_generation() == 0,
                !s.spec_scanning(),
            ]
        {
            Self {
                phase: BLE_RADIO_STOPPED,
                generation: 0,
                service_published: false,
                advertising: false,
                scanning: false,
                published_psm: 0,
                fg_visible: true,
                impulse_remaining_ms: 0,
                adapter_cooldown_until_ms: 0,
                consecutive_notify_failures: 0,
            }
        }

        #[inline] #[must_use]
        pub const fn phase(&self) -> (p: u8)
            requires [self.wf(),]
            ensures [p == self.spec_phase(), p <= BLE_RADIO_ACTIVE]
        {
            self.phase
        }

        #[inline] #[must_use]
        pub const fn generation(&self) -> (g: u64)
            requires [self.wf(),]
            ensures [g == self.spec_generation()]
        {
            self.generation
        }

        #[inline] #[must_use]
        pub const fn service_published(&self) -> (v: bool)
            requires [self.wf(),]
            ensures [v == self.spec_service_published()]
        {
            self.service_published
        }

        #[inline] #[must_use]
        pub const fn advertising(&self) -> (v: bool)
            requires [self.wf(),]
            ensures [v == self.spec_advertising()]
        {
            self.advertising
        }

        #[inline] #[must_use]
        pub const fn scanning(&self) -> (v: bool)
            requires [self.wf(),]
            ensures [
                v == self.spec_scanning(),
                (!self.spec_fg_visible() && self.spec_impulse_remaining_ms() == 0) ==> !v,
            ]
        {
            self.scanning
        }

        #[inline] #[must_use]
        pub const fn published_psm(&self) -> (psm: u16)
            requires [self.wf(),]
            ensures [psm == self.spec_published_psm()]
        {
            self.published_psm
        }

        #[inline] #[must_use]
        pub const fn fg_visible(&self) -> (v: bool)
            requires [self.wf(),]
            ensures [v == self.spec_fg_visible()]
        {
            self.fg_visible
        }

        #[inline] #[must_use]
        pub const fn impulse_remaining_ms(&self) -> (ms: u64)
            requires [self.wf(),]
            ensures [ms == self.spec_impulse_remaining_ms()]
        {
            self.impulse_remaining_ms
        }

        #[inline] #[must_use]
        pub const fn adapter_cooldown_until_ms(&self) -> (ms: u64)
            requires [self.wf(),]
            ensures [ms == self.spec_adapter_cooldown_until_ms()]
        {
            self.adapter_cooldown_until_ms
        }

        #[inline] #[must_use]
        pub const fn consecutive_notify_failures(&self) -> (n: u8)
            requires [self.wf(),]
            ensures [n == self.spec_notify_failures(), n < MAX_NOTIFY_FAILURES]
        {
            self.consecutive_notify_failures
        }

        /// Law II background quiescence gate: active BLE scanning is strictly forbidden when
        /// backgrounded with zero discovery impulse (`!fg_visible && impulse_remaining_ms == 0`).
        #[inline] #[must_use]
        pub const fn active_scan_allowed(&self) -> (allowed: bool)
            requires [self.wf(),]
            ensures [
                allowed == self.spec_active_scan_allowed(),
                (!self.spec_fg_visible() && self.spec_impulse_remaining_ms() == 0) ==> !allowed,
            ]
        {
            self.phase == BLE_RADIO_ACTIVE && (self.fg_visible || self.impulse_remaining_ms > 0)
        }

        /// Evaluate a per-peer GATT write/connect failure against `MAX_GATT_FAILURES = 2` and
        /// `10,000 ms` exponential cooldown (`10,000..=120,000 ms`).
        ///
        /// Returns `(next_failure_count, should_pause_peer, retry_paused_until_ms)`.
        #[inline] #[must_use]
        pub const fn evaluate_peer_gatt_failure(
            consecutive_failures: u8,
            now_ms: u64,
        ) -> (out: (u8, bool, u64))
            requires []
            ensures [
                out.0 >= 1u8,
                out.1 == (out.0 >= MAX_GATT_FAILURES),
                !out.1 ==> out.2 == 0u64,
                out.1 ==> out.2 >= now_ms,
                (out.1 && now_ms <= u64::MAX - BLE_MAX_PEER_COOLDOWN_MS) ==> (
                    out.2 >= now_ms + BLE_PEER_COOLDOWN_MS
                    && out.2 <= now_ms + BLE_MAX_PEER_COOLDOWN_MS
                ),
            ]
        {
            let next_fail = if consecutive_failures < 255u8 {
                consecutive_failures + 1u8
            } else {
                255u8
            };
            if next_fail < MAX_GATT_FAILURES {
                (next_fail, false, 0u64)
            } else {
                let exp_idx = next_fail - MAX_GATT_FAILURES;
                let mult: u64 = if exp_idx == 0u8 {
                    1u64
                } else if exp_idx == 1u8 {
                    2u64
                } else if exp_idx == 2u8 {
                    4u64
                } else if exp_idx == 3u8 {
                    8u64
                } else {
                    12u64
                };
                let raw_pause = BLE_PEER_COOLDOWN_MS * mult;
                let pause_ms = if raw_pause > BLE_MAX_PEER_COOLDOWN_MS {
                    BLE_MAX_PEER_COOLDOWN_MS
                } else {
                    raw_pause
                };
                let until_ms = if now_ms <= u64::MAX - pause_ms {
                    now_ms + pause_ms
                } else {
                    u64::MAX
                };
                (next_fail, true, until_ms)
            }
        }

        /// Deterministic per-peer GATT connect eligibility gate enforcing `10,000 ms` peer cooldown,
        /// `10,000 ms` minimum attempt spacing, and `6,000 ms` lexicographic initiator tiebreak grace.
        #[inline] #[must_use]
        pub const fn should_initiate_peer_connect(
            now_ms: u64,
            paused_until_ms: u64,
            last_attempt_ms: u64,
            first_seen_ms: u64,
            local_id_greater_than_peer: bool,
            has_inbound_transport: bool,
        ) -> (allow: bool)
            requires []
            ensures [
                has_inbound_transport ==> !allow,
                now_ms < paused_until_ms ==> !allow,
                (last_attempt_ms > 0u64 && (now_ms < last_attempt_ms || now_ms - last_attempt_ms < BLE_PEER_COOLDOWN_MS))
                    ==> !allow,
                (local_id_greater_than_peer && (now_ms < first_seen_ms || now_ms - first_seen_ms < BLE_ROLE_TIEBREAK_GRACE_MS))
                    ==> !allow,
            ]
        {
            !has_inbound_transport
                && now_ms >= paused_until_ms
                && (last_attempt_ms == 0u64
                    || (now_ms >= last_attempt_ms
                        && now_ms - last_attempt_ms >= BLE_PEER_COOLDOWN_MS))
                && (!local_id_greater_than_peer
                    || (now_ms >= first_seen_ms
                        && now_ms - first_seen_ms >= BLE_ROLE_TIEBREAK_GRACE_MS))
        }
    }
}

dual_impl_verified! {
    impl VerifiedBleRadioMealy {
        /// Request BLE radio activation, transitioning to `Active(gen)` when `adapter_on && now_ms >= cooldown`
        /// or queuing in `WaitingAdapterOn(gen)` otherwise.
        #[inline]
        pub fn request_start(&mut self, adapter_on: bool, now_ms: u64) -> (out: (u8, u64))
            requires [old(self).wf(),]
            ensures [
                final(self).wf(),
                out.0 == final(self).spec_phase(),
                out.1 == final(self).spec_generation(),
                out.1 > 0 || old(self).spec_generation() == u64::MAX,
                final(self).spec_generation() >= old(self).spec_generation(),
                (!adapter_on || now_ms < old(self).spec_adapter_cooldown_until_ms())
                    ==> final(self).spec_phase() == BLE_RADIO_WAITING_ADAPTER_ON,
            ]
        {
            if self.phase == BLE_RADIO_ACTIVE
                && adapter_on
                && now_ms >= self.adapter_cooldown_until_ms
            {
                return (self.phase, self.generation);
            }
            if self.generation < u64::MAX {
                self.generation += 1;
            }
            if self.generation == 0 {
                self.generation = 1;
            }
            self.service_published = false;
            self.advertising = false;
            self.scanning = false;
            self.published_psm = 0;
            self.consecutive_notify_failures = 0;
            if adapter_on && now_ms >= self.adapter_cooldown_until_ms {
                self.phase = BLE_RADIO_ACTIVE;
            } else {
                self.phase = BLE_RADIO_WAITING_ADAPTER_ON;
            }
            (self.phase, self.generation)
        }

        /// Promote `WaitingAdapterOn(expected_gen)` to `Active(expected_gen)` on Bluetooth adapter power-on,
        /// strictly rejecting stale generations or active dead-adapter cooldown windows.
        #[inline]
        pub fn on_adapter_powered_on(&mut self, expected_gen: u64, now_ms: u64) -> (promoted: bool)
            requires [old(self).wf(),]
            ensures [
                final(self).wf(),
                promoted == (
                    old(self).spec_phase() == BLE_RADIO_WAITING_ADAPTER_ON
                    && old(self).spec_generation() == expected_gen
                    && now_ms >= old(self).spec_adapter_cooldown_until_ms()
                ),
                promoted ==> (final(self).spec_phase() == BLE_RADIO_ACTIVE && final(self).spec_generation() == expected_gen),
                !promoted ==> (final(self).spec_phase() == old(self).spec_phase() && final(self).spec_generation() == old(self).spec_generation()),
            ]
        {
            if self.phase == BLE_RADIO_WAITING_ADAPTER_ON
                && self.generation == expected_gen
                && now_ms >= self.adapter_cooldown_until_ms
            {
                self.phase = BLE_RADIO_ACTIVE;
                self.service_published = false;
                self.advertising = false;
                self.scanning = false;
                self.published_psm = 0;
                self.consecutive_notify_failures = 0;
                true
            } else {
                false
            }
        }

        /// Update `Active` subphases (`service_published`, `advertising`, `scanning`, `psm`),
        /// rejecting stale `callback_gen` callbacks and clamping `scanning` under Law II background quiescence.
        #[inline]
        pub fn update_active_subphases(
            &mut self,
            callback_gen: u64,
            service_published: bool,
            advertising: bool,
            scanning_requested: bool,
            psm: u16,
        ) -> (accepted: bool)
            requires [old(self).wf(),]
            ensures [
                final(self).wf(),
                accepted == (old(self).spec_phase() == BLE_RADIO_ACTIVE && callback_gen == old(self).spec_generation()),
                (!final(self).spec_fg_visible() && final(self).spec_impulse_remaining_ms() == 0) ==> !final(self).spec_scanning(),
                !accepted ==> (final(self).spec_phase() == old(self).spec_phase() && final(self).spec_generation() == old(self).spec_generation()),
            ]
        {
            if self.phase != BLE_RADIO_ACTIVE || callback_gen != self.generation {
                false
            } else {
                self.service_published = service_published;
                self.advertising = advertising;
                self.scanning = scanning_requested && (self.fg_visible || self.impulse_remaining_ms > 0);
                self.published_psm = psm;
                true
            }
        }

        /// Update app foreground visibility and discovery impulse window (`ms`), immediately halting
        /// active scanning whenever `!fg_visible && impulse_ms == 0`.
        #[inline]
        pub fn set_visibility_and_impulse(&mut self, fg_visible: bool, impulse_ms: u64) -> (scan_allowed: bool)
            requires [old(self).wf(),]
            ensures [
                final(self).wf(),
                final(self).spec_fg_visible() == fg_visible,
                final(self).spec_impulse_remaining_ms() == impulse_ms,
                scan_allowed == final(self).spec_active_scan_allowed(),
                (!fg_visible && impulse_ms == 0) ==> (!scan_allowed && !final(self).spec_scanning()),
            ]
        {
            self.fg_visible = fg_visible;
            self.impulse_remaining_ms = impulse_ms;
            if !self.fg_visible && self.impulse_remaining_ms == 0 {
                self.scanning = false;
            }
            self.phase == BLE_RADIO_ACTIVE && (self.fg_visible || self.impulse_remaining_ms > 0)
        }

        /// Decay the discovery impulse timer by `elapsed_ms` (`Φ' < Φ` while `impulse_remaining_ms > 0`
        /// and `elapsed_ms > 0`), enforcing background scan quiescence upon reaching `0`.
        #[inline]
        pub fn tick_impulse_decay(&mut self, elapsed_ms: u64) -> (scan_allowed: bool)
            requires [old(self).wf(),]
            ensures [
                final(self).wf(),
                final(self).spec_impulse_remaining_ms() <= old(self).spec_impulse_remaining_ms(),
                (old(self).spec_impulse_remaining_ms() > 0 && elapsed_ms > 0)
                    ==> final(self).spec_impulse_remaining_ms() < old(self).spec_impulse_remaining_ms(),
                scan_allowed == final(self).spec_active_scan_allowed(),
                (!final(self).spec_fg_visible() && final(self).spec_impulse_remaining_ms() == 0) ==> (!scan_allowed && !final(self).spec_scanning()),
            ]
        {
            if elapsed_ms >= self.impulse_remaining_ms {
                self.impulse_remaining_ms = 0;
            } else {
                self.impulse_remaining_ms -= elapsed_ms;
            }
            if !self.fg_visible && self.impulse_remaining_ms == 0 {
                self.scanning = false;
            }
            self.phase == BLE_RADIO_ACTIVE && (self.fg_visible || self.impulse_remaining_ms > 0)
        }

        /// Record a GATT server characteristic-notify outcome; trips the `30,000 ms` dead-adapter
        /// circuit breaker upon reaching `MAX_NOTIFY_FAILURES = 3`.
        #[inline]
        pub fn record_server_notify_outcome(
            &mut self,
            callback_gen: u64,
            succeeded: bool,
            now_ms: u64,
        ) -> (tripped_circuit_breaker: bool)
            requires [old(self).wf(),]
            ensures [
                final(self).wf(),
                (old(self).spec_phase() != BLE_RADIO_ACTIVE || callback_gen != old(self).spec_generation())
                    ==> !tripped_circuit_breaker,
                tripped_circuit_breaker ==> (
                    final(self).spec_phase() == BLE_RADIO_WAITING_ADAPTER_ON
                    && !final(self).spec_scanning()
                    && !final(self).spec_advertising()
                    && final(self).spec_generation() >= old(self).spec_generation()
                ),
            ]
        {
            if self.phase != BLE_RADIO_ACTIVE || callback_gen != self.generation {
                return false;
            }
            if succeeded {
                self.consecutive_notify_failures = 0;
                return false;
            }
            let next_fail = self.consecutive_notify_failures + 1;
            if next_fail >= MAX_NOTIFY_FAILURES {
                if self.generation < u64::MAX {
                    self.generation += 1;
                }
                self.phase = BLE_RADIO_WAITING_ADAPTER_ON;
                self.service_published = false;
                self.advertising = false;
                self.scanning = false;
                self.published_psm = 0;
                self.consecutive_notify_failures = 0;
                self.adapter_cooldown_until_ms = if now_ms <= u64::MAX - BLE_DEAD_ADAPTER_COOLDOWN_MS {
                    now_ms + BLE_DEAD_ADAPTER_COOLDOWN_MS
                } else {
                    u64::MAX
                };
                true
            } else {
                self.consecutive_notify_failures = next_fail;
                false
            }
        }

        /// Trip the `30,000 ms` dead-adapter circuit breaker on `STATE_TURNING_OFF` / `DeadObjectException`.
        #[inline]
        pub fn trip_adapter_off_or_dead(&mut self, now_ms: u64, auto_restart: bool) -> (next_gen: u64)
            requires [old(self).wf(),]
            ensures [
                final(self).wf(),
                next_gen == final(self).spec_generation(),
                final(self).spec_generation() >= old(self).spec_generation(),
                auto_restart ==> final(self).spec_phase() == BLE_RADIO_WAITING_ADAPTER_ON,
                !auto_restart ==> final(self).spec_phase() == BLE_RADIO_STOPPED,
                !final(self).spec_scanning() && !final(self).spec_advertising() && !final(self).spec_service_published(),
            ]
        {
            if self.generation < u64::MAX {
                self.generation += 1;
            }
            if self.generation == 0 {
                self.generation = 1;
            }
            self.phase = if auto_restart {
                BLE_RADIO_WAITING_ADAPTER_ON
            } else {
                BLE_RADIO_STOPPED
            };
            self.service_published = false;
            self.advertising = false;
            self.scanning = false;
            self.published_psm = 0;
            self.consecutive_notify_failures = 0;
            self.adapter_cooldown_until_ms = if now_ms <= u64::MAX - BLE_DEAD_ADAPTER_COOLDOWN_MS {
                now_ms + BLE_DEAD_ADAPTER_COOLDOWN_MS
            } else {
                u64::MAX
            };
            self.generation
        }

        /// Stop the BLE radio and bump `generation` so all queued OS callbacks are fenced out.
        #[inline]
        pub fn stop(&mut self) -> (next_gen: u64)
            requires [old(self).wf(),]
            ensures [
                final(self).wf(),
                final(self).spec_phase() == BLE_RADIO_STOPPED,
                !final(self).spec_scanning() && !final(self).spec_advertising() && !final(self).spec_service_published(),
                next_gen == final(self).spec_generation(),
                final(self).spec_generation() >= old(self).spec_generation(),
            ]
        {
            if self.generation < u64::MAX {
                self.generation += 1;
            }
            self.phase = BLE_RADIO_STOPPED;
            self.service_published = false;
            self.advertising = false;
            self.scanning = false;
            self.published_psm = 0;
            self.consecutive_notify_failures = 0;
            self.generation
        }
    }
}

// ===========================================================================
// 3. VerifiedSonicSessionMealy
// ===========================================================================

dual_impl_const_verified! {
    impl VerifiedSonicSessionMealy {
        /// Construct an `Idle` [`VerifiedSonicSessionMealy`] with default `288,000`-sample rolling window (`6 s` at `48 kHz`).
        #[inline] #[must_use]
        pub const fn new() -> (s: Self)
            requires []
            ensures [
                s.wf(),
                s.spec_mode() == SONIC_SESSION_IDLE,
                s.spec_window_cap() == MIN_SONIC_ROLLING_SAMPLES,
                s.spec_buffered_samples() == 0,
            ]
        {
            Self {
                mode: SONIC_SESSION_IDLE,
                generation: 0,
                window_cap_samples: MIN_SONIC_ROLLING_SAMPLES,
                buffered_samples: 0,
                samples_since_decode: 0,
                decode_in_flight: false,
            }
        }

        /// Construct an `Idle` [`VerifiedSonicSessionMealy`] with `requested_cap` clamped into `288,000..=960,000` samples.
        #[inline] #[must_use]
        pub const fn with_window_cap(requested_cap: usize) -> (s: Self)
            requires []
            ensures [
                s.wf(),
                s.spec_mode() == SONIC_SESSION_IDLE,
                MIN_SONIC_ROLLING_SAMPLES <= s.spec_window_cap(),
                s.spec_window_cap() <= MAX_SONIC_ROLLING_SAMPLES,
            ]
        {
            let cap = if requested_cap < MIN_SONIC_ROLLING_SAMPLES {
                MIN_SONIC_ROLLING_SAMPLES
            } else if requested_cap > MAX_SONIC_ROLLING_SAMPLES {
                MAX_SONIC_ROLLING_SAMPLES
            } else {
                requested_cap
            };
            Self {
                mode: SONIC_SESSION_IDLE,
                generation: 0,
                window_cap_samples: cap,
                buffered_samples: 0,
                samples_since_decode: 0,
                decode_in_flight: false,
            }
        }

        #[inline] #[must_use]
        pub const fn mode(&self) -> (m: u8)
            requires [self.wf(),]
            ensures [m == self.spec_mode(), m <= SONIC_SESSION_LISTENING]
        {
            self.mode
        }

        #[inline] #[must_use]
        pub const fn generation(&self) -> (g: u64)
            requires [self.wf(),]
            ensures [g == self.spec_generation()]
        {
            self.generation
        }

        #[inline] #[must_use]
        pub const fn window_cap_samples(&self) -> (cap: usize)
            requires [self.wf(),]
            ensures [
                cap == self.spec_window_cap(),
                MIN_SONIC_ROLLING_SAMPLES <= cap && cap <= MAX_SONIC_ROLLING_SAMPLES,
            ]
        {
            self.window_cap_samples
        }

        #[inline] #[must_use]
        pub const fn buffered_samples(&self) -> (n: usize)
            requires [self.wf(),]
            ensures [n == self.spec_buffered_samples(), n <= self.spec_window_cap()]
        {
            self.buffered_samples
        }

        #[inline] #[must_use]
        pub const fn samples_since_decode(&self) -> (n: usize)
            requires [self.wf(),]
            ensures [n == self.spec_samples_since_decode()]
        {
            self.samples_since_decode
        }

        #[inline] #[must_use]
        pub const fn decode_in_flight(&self) -> (v: bool)
            requires [self.wf(),]
            ensures [v == self.spec_decode_in_flight()]
        {
            self.decode_in_flight
        }
    }
}

dual_impl_verified! {
    impl VerifiedSonicSessionMealy {
        /// Transition into `Playing(gen)`, advancing `generation` monotonically and clearing any rolling capture state.
        #[inline]
        pub fn start_playing(&mut self) -> (gen_id: u64)
            requires [old(self).wf(),]
            ensures [
                final(self).wf(),
                final(self).spec_mode() == SONIC_SESSION_PLAYING,
                gen_id == final(self).spec_generation(),
                gen_id > 0,
                final(self).spec_generation() >= old(self).spec_generation(),
                old(self).spec_generation() < u64::MAX ==> final(self).spec_generation() > old(self).spec_generation(),
            ]
        {
            if self.generation < u64::MAX {
                self.generation += 1;
            }
            if self.generation == 0 {
                self.generation = 1;
            }
            self.mode = SONIC_SESSION_PLAYING;
            self.buffered_samples = 0;
            self.samples_since_decode = 0;
            self.decode_in_flight = false;
            self.generation
        }

        /// Transition into `Listening(gen)`, advancing `generation` monotonically and zeroing rolling counters.
        #[inline]
        pub fn start_listening(&mut self) -> (gen_id: u64)
            requires [old(self).wf(),]
            ensures [
                final(self).wf(),
                final(self).spec_mode() == SONIC_SESSION_LISTENING,
                gen_id == final(self).spec_generation(),
                gen_id > 0,
                final(self).spec_buffered_samples() == 0,
                final(self).spec_generation() >= old(self).spec_generation(),
                old(self).spec_generation() < u64::MAX ==> final(self).spec_generation() > old(self).spec_generation(),
            ]
        {
            if self.generation < u64::MAX {
                self.generation += 1;
            }
            if self.generation == 0 {
                self.generation = 1;
            }
            self.mode = SONIC_SESSION_LISTENING;
            self.buffered_samples = 0;
            self.samples_since_decode = 0;
            self.decode_in_flight = false;
            self.generation
        }

        /// Ingest an audio capture chunk of `incoming_samples`, rejecting stale `callback_gen` callbacks,
        /// sliding the bounded `288,000..=960,000` rolling window, and gating Reed-Solomon MFSK decode
        /// on `first_threshold = 82,000` and `cadence = 21,600`.
        ///
        /// Returns `(accepted, drop_oldest_existing_samples, should_trigger_decode)`.
        #[inline]
        pub fn on_pcm_chunk(
            &mut self,
            callback_gen: u64,
            incoming_samples: usize,
        ) -> (out: (bool, usize, bool))
            requires [old(self).wf(),]
            ensures [
                final(self).wf(),
                out.0 == (
                    old(self).spec_mode() == SONIC_SESSION_LISTENING
                    && callback_gen == old(self).spec_generation()
                    && incoming_samples > 0usize
                ),
                (out.0 == false) ==> (out.1 == 0usize && (out.2 == false) && final(self).spec_buffered_samples() == old(self).spec_buffered_samples()),
                out.0 ==> (
                    out.1 <= old(self).spec_buffered_samples()
                    && final(self).spec_buffered_samples() <= final(self).spec_window_cap()
                ),
                out.2 ==> (
                    out.0
                    && (old(self).spec_decode_in_flight() == false)
                    && final(self).spec_buffered_samples() >= SONIC_FIRST_DECODE_THRESHOLD_SAMPLES
                    && final(self).spec_decode_in_flight()
                    && final(self).spec_samples_since_decode() == 0
                ),
            ]
        {
            if self.mode != SONIC_SESSION_LISTENING
                || callback_gen != self.generation
                || incoming_samples == 0
            {
                return (false, 0, false);
            }
            let cap = self.window_cap_samples;
            let drop_existing: usize;
            let next_buffered: usize;
            if incoming_samples >= cap {
                drop_existing = self.buffered_samples;
                next_buffered = cap;
            } else if self.buffered_samples <= cap - incoming_samples {
                drop_existing = 0;
                next_buffered = self.buffered_samples + incoming_samples;
            } else {
                let keep_existing = cap - incoming_samples;
                drop_existing = self.buffered_samples - keep_existing;
                next_buffered = cap;
            }
            self.buffered_samples = next_buffered;
            let kept_new = if incoming_samples > cap { cap } else { incoming_samples };
            if self.samples_since_decode <= usize::MAX - kept_new {
                self.samples_since_decode += kept_new;
            } else {
                self.samples_since_decode = usize::MAX;
            }

            let should_decode = !self.decode_in_flight
                && self.buffered_samples >= SONIC_FIRST_DECODE_THRESHOLD_SAMPLES
                && self.samples_since_decode >= SONIC_DECODE_CADENCE_SAMPLES;
            if should_decode {
                self.samples_since_decode = 0;
                self.decode_in_flight = true;
            }
            (true, drop_existing, should_decode)
        }

        /// Complete an in-flight decode attempt for `callback_gen`; if `invite_detected`, transitions
        /// atomically to `Idle` BEFORE the caller invokes `onInviteDetected` so any replacement session
        /// started by the callback is never clobbered.
        #[inline]
        pub fn complete_decode_attempt(&mut self, callback_gen: u64, invite_detected: bool) -> (accepted: bool)
            requires [old(self).wf(),]
            ensures [
                final(self).wf(),
                accepted == (old(self).spec_mode() == SONIC_SESSION_LISTENING && callback_gen == old(self).spec_generation()),
                (accepted && invite_detected) ==> (
                    final(self).spec_mode() == SONIC_SESSION_IDLE
                    && final(self).spec_buffered_samples() == 0
                    && !final(self).spec_decode_in_flight()
                ),
                (accepted && !invite_detected) ==> (
                    final(self).spec_mode() == SONIC_SESSION_LISTENING
                    && !final(self).spec_decode_in_flight()
                ),
            ]
        {
            if self.mode != SONIC_SESSION_LISTENING || callback_gen != self.generation {
                false
            } else if invite_detected {
                self.mode = SONIC_SESSION_IDLE;
                self.buffered_samples = 0;
                self.samples_since_decode = 0;
                self.decode_in_flight = false;
                true
            } else {
                self.decode_in_flight = false;
                true
            }
        }

        /// Stop the active session iff `expected_gen` still matches `self.generation` (safe `finally` cleanup).
        #[inline]
        pub fn stop_if_gen(&mut self, expected_gen: u64) -> (stopped: bool)
            requires [old(self).wf(),]
            ensures [
                final(self).wf(),
                stopped == (old(self).spec_mode() != SONIC_SESSION_IDLE && old(self).spec_generation() == expected_gen),
                stopped ==> (final(self).spec_mode() == SONIC_SESSION_IDLE && final(self).spec_buffered_samples() == 0),
                !stopped ==> (final(self).spec_mode() == old(self).spec_mode() && final(self).spec_generation() == old(self).spec_generation()),
            ]
        {
            if self.mode != SONIC_SESSION_IDLE && self.generation == expected_gen {
                self.mode = SONIC_SESSION_IDLE;
                self.buffered_samples = 0;
                self.samples_since_decode = 0;
                self.decode_in_flight = false;
                true
            } else {
                false
            }
        }

        /// Unconditionally stop playback/listening and bump `generation` so all queued audio callbacks abort.
        #[inline]
        pub fn stop_all(&mut self) -> (next_gen: u64)
            requires [old(self).wf(),]
            ensures [
                final(self).wf(),
                final(self).spec_mode() == SONIC_SESSION_IDLE,
                final(self).spec_buffered_samples() == 0,
                !final(self).spec_decode_in_flight(),
                next_gen == final(self).spec_generation(),
                final(self).spec_generation() >= old(self).spec_generation(),
            ]
        {
            if self.generation < u64::MAX {
                self.generation += 1;
            }
            self.mode = SONIC_SESSION_IDLE;
            self.buffered_samples = 0;
            self.samples_since_decode = 0;
            self.decode_in_flight = false;
            self.generation
        }
    }
}

// ===========================================================================
// 4. VerifiedClientEpochFence + ClientEpochToken
// ===========================================================================

dual_impl_const_verified! {
    impl ClientEpochToken {
        #[inline] #[must_use]
        pub const fn domain(&self) -> (d: u8)
            requires []
            ensures [d == self.spec_domain()]
        {
            self.domain
        }

        #[inline] #[must_use]
        pub const fn account_epoch(&self) -> (e: u64)
            requires []
            ensures [e == self.spec_account_epoch()]
        {
            self.account_epoch
        }

        #[inline] #[must_use]
        pub const fn sub_epoch(&self) -> (e: u64)
            requires []
            ensures [e == self.spec_sub_epoch()]
        {
            self.sub_epoch
        }
    }
}

dual_impl_const_verified! {
    impl VerifiedClientEpochFence {
        /// Construct a fresh [`VerifiedClientEpochFence`] at `account_epoch = 1`.
        #[inline] #[must_use]
        pub const fn new() -> (s: Self)
            requires []
            ensures [
                s.wf(),
                s.spec_account_epoch() == 1,
                s.spec_refresh_epoch() == 0,
                s.spec_search_epoch() == 0,
                s.spec_thread_epoch() == 0,
                s.spec_invite_epoch() == 0,
                s.spec_qr_epoch() == 0,
                !s.spec_invite_in_flight(),
            ]
        {
            Self {
                account_epoch: 1,
                refresh_epoch: 0,
                refresh_applied_epoch: 0,
                search_epoch: 0,
                thread_epoch: 0,
                thread_applied_epoch: 0,
                invite_ticket_epoch: 0,
                qr_encode_epoch: 0,
                invite_in_flight: false,
            }
        }

        #[inline] #[must_use]
        pub const fn account_epoch(&self) -> (e: u64)
            requires [self.wf(),]
            ensures [e == self.spec_account_epoch(), e >= 1]
        {
            self.account_epoch
        }

        #[inline] #[must_use]
        pub const fn refresh_epoch(&self) -> (e: u64)
            requires [self.wf(),]
            ensures [e == self.spec_refresh_epoch()]
        {
            self.refresh_epoch
        }

        #[inline] #[must_use]
        pub const fn search_epoch(&self) -> (e: u64)
            requires [self.wf(),]
            ensures [e == self.spec_search_epoch()]
        {
            self.search_epoch
        }

        #[inline] #[must_use]
        pub const fn thread_epoch(&self) -> (e: u64)
            requires [self.wf(),]
            ensures [e == self.spec_thread_epoch()]
        {
            self.thread_epoch
        }

        #[inline] #[must_use]
        pub const fn invite_ticket_epoch(&self) -> (e: u64)
            requires [self.wf(),]
            ensures [e == self.spec_invite_epoch()]
        {
            self.invite_ticket_epoch
        }

        #[inline] #[must_use]
        pub const fn qr_encode_epoch(&self) -> (e: u64)
            requires [self.wf(),]
            ensures [e == self.spec_qr_epoch()]
        {
            self.qr_encode_epoch
        }

        #[inline] #[must_use]
        pub const fn invite_in_flight(&self) -> (v: bool)
            requires [self.wf(),]
            ensures [v == self.spec_invite_in_flight()]
        {
            self.invite_in_flight
        }

        /// Read-only check verifying whether `token` is still current under `self.account_epoch`
        /// and its subordinate domain watermark.
        #[inline] #[must_use]
        pub const fn is_token_current(&self, token: ClientEpochToken) -> (current: bool)
            requires [self.wf(),]
            ensures [
                token.spec_account_epoch() != self.spec_account_epoch() ==> !current,
                token.spec_sub_epoch() == 0 ==> !current,
            ]
        {
            if token.account_epoch != self.account_epoch || token.sub_epoch == 0 {
                false
            } else if token.domain == CLIENT_EPOCH_DOMAIN_REFRESH {
                token.sub_epoch > self.refresh_applied_epoch && token.sub_epoch <= self.refresh_epoch
            } else if token.domain == CLIENT_EPOCH_DOMAIN_SEARCH {
                token.sub_epoch == self.search_epoch
            } else if token.domain == CLIENT_EPOCH_DOMAIN_THREAD {
                token.sub_epoch > self.thread_applied_epoch && token.sub_epoch <= self.thread_epoch
            } else if token.domain == CLIENT_EPOCH_DOMAIN_INVITE_TICKET {
                token.sub_epoch == self.invite_ticket_epoch
            } else if token.domain == CLIENT_EPOCH_DOMAIN_QR_ENCODE {
                token.sub_epoch == self.qr_encode_epoch
            } else {
                false
            }
        }
    }
}

dual_impl_verified! {
    impl VerifiedClientEpochFence {
        /// Atomically advance `account_epoch`, invalidating all subordinate in-flight tokens
        /// (`Refresh`, `Search`, `Thread`, `InviteTicket`, `QrEncode`) in one step!
        #[inline]
        pub fn advance_account_epoch(&mut self) -> (next_account_epoch: u64)
            requires [old(self).wf(),]
            ensures [
                final(self).wf(),
                next_account_epoch == final(self).spec_account_epoch(),
                old(self).spec_account_epoch() < u64::MAX ==> final(self).spec_account_epoch() == old(self).spec_account_epoch() + 1,
                !final(self).spec_invite_in_flight(),
                final(self).spec_refresh_applied() == final(self).spec_refresh_epoch(),
                final(self).spec_thread_applied() == final(self).spec_thread_epoch(),
            ]
        {
            if self.account_epoch < u64::MAX {
                self.account_epoch += 1;
            }
            if self.refresh_epoch < u64::MAX {
                self.refresh_epoch += 1;
            }
            self.refresh_applied_epoch = self.refresh_epoch;
            if self.search_epoch < u64::MAX {
                self.search_epoch += 1;
            }
            if self.thread_epoch < u64::MAX {
                self.thread_epoch += 1;
            }
            self.thread_applied_epoch = self.thread_epoch;
            if self.invite_ticket_epoch < u64::MAX {
                self.invite_ticket_epoch += 1;
            }
            if self.qr_encode_epoch < u64::MAX {
                self.qr_encode_epoch += 1;
            }
            self.invite_in_flight = false;
            self.account_epoch
        }

        /// Issue a monotonic single-flight [`ClientEpochToken`] for `domain` (`1..=5`).
        #[inline]
        pub fn issue_token(&mut self, domain: u8) -> (tok_opt: Option<ClientEpochToken>)
            requires [old(self).wf(),]
            ensures [
                final(self).wf(),
                final(self).spec_account_epoch() == old(self).spec_account_epoch(),
                (domain == CLIENT_EPOCH_DOMAIN_INVITE_TICKET && old(self).spec_invite_in_flight()) ==> tok_opt.is_none(),
                (domain < CLIENT_EPOCH_DOMAIN_REFRESH || domain > CLIENT_EPOCH_DOMAIN_QR_ENCODE) ==> tok_opt.is_none(),
                tok_opt.is_some() ==> (
                    tok_opt.unwrap().spec_domain() == domain
                    && tok_opt.unwrap().spec_account_epoch() == final(self).spec_account_epoch()
                    && tok_opt.unwrap().spec_sub_epoch() > 0
                ),
            ]
        {
            if domain == CLIENT_EPOCH_DOMAIN_REFRESH {
                if self.refresh_epoch == u64::MAX {
                    return None;
                }
                self.refresh_epoch += 1;
                Some(ClientEpochToken {
                    domain,
                    account_epoch: self.account_epoch,
                    sub_epoch: self.refresh_epoch,
                })
            } else if domain == CLIENT_EPOCH_DOMAIN_SEARCH {
                if self.search_epoch == u64::MAX {
                    return None;
                }
                self.search_epoch += 1;
                Some(ClientEpochToken {
                    domain,
                    account_epoch: self.account_epoch,
                    sub_epoch: self.search_epoch,
                })
            } else if domain == CLIENT_EPOCH_DOMAIN_THREAD {
                if self.thread_epoch == u64::MAX {
                    return None;
                }
                self.thread_epoch += 1;
                Some(ClientEpochToken {
                    domain,
                    account_epoch: self.account_epoch,
                    sub_epoch: self.thread_epoch,
                })
            } else if domain == CLIENT_EPOCH_DOMAIN_INVITE_TICKET {
                if self.invite_in_flight || self.invite_ticket_epoch == u64::MAX {
                    return None;
                }
                self.invite_ticket_epoch += 1;
                self.invite_in_flight = true;
                Some(ClientEpochToken {
                    domain,
                    account_epoch: self.account_epoch,
                    sub_epoch: self.invite_ticket_epoch,
                })
            } else if domain == CLIENT_EPOCH_DOMAIN_QR_ENCODE {
                if self.qr_encode_epoch == u64::MAX {
                    return None;
                }
                self.qr_encode_epoch += 1;
                Some(ClientEpochToken {
                    domain,
                    account_epoch: self.account_epoch,
                    sub_epoch: self.qr_encode_epoch,
                })
            } else {
                None
            }
        }

        /// Attempt to commit the result of an async client operation guarded by `token`,
        /// rejecting any stale `account_epoch` or superseded subordinate epoch.
        #[inline]
        pub fn try_commit_token(&mut self, token: ClientEpochToken) -> (committed: bool)
            requires [old(self).wf(),]
            ensures [
                final(self).wf(),
                token.spec_account_epoch() != old(self).spec_account_epoch() ==> !committed,
                token.spec_sub_epoch() == 0 ==> !committed,
            ]
        {
            if token.account_epoch != self.account_epoch || token.sub_epoch == 0 {
                return false;
            }
            if token.domain == CLIENT_EPOCH_DOMAIN_REFRESH {
                if token.sub_epoch > self.refresh_applied_epoch && token.sub_epoch <= self.refresh_epoch {
                    self.refresh_applied_epoch = token.sub_epoch;
                    true
                } else {
                    false
                }
            } else if token.domain == CLIENT_EPOCH_DOMAIN_SEARCH {
                token.sub_epoch == self.search_epoch
            } else if token.domain == CLIENT_EPOCH_DOMAIN_THREAD {
                if token.sub_epoch > self.thread_applied_epoch && token.sub_epoch <= self.thread_epoch {
                    self.thread_applied_epoch = token.sub_epoch;
                    true
                } else {
                    false
                }
            } else if token.domain == CLIENT_EPOCH_DOMAIN_INVITE_TICKET {
                if token.sub_epoch == self.invite_ticket_epoch {
                    self.invite_in_flight = false;
                    true
                } else {
                    false
                }
            } else if token.domain == CLIENT_EPOCH_DOMAIN_QR_ENCODE {
                token.sub_epoch == self.qr_encode_epoch
            } else {
                false
            }
        }

        /// Release the single-flight `invite_in_flight` lock if an invite-ticket mint failed or cancelled.
        #[inline]
        pub fn abort_invite_ticket(&mut self, token: ClientEpochToken) -> (released: bool)
            requires [old(self).wf(),]
            ensures [
                final(self).wf(),
                released == (
                    token.spec_domain() == CLIENT_EPOCH_DOMAIN_INVITE_TICKET
                    && token.spec_account_epoch() == old(self).spec_account_epoch()
                    && token.spec_sub_epoch() == old(self).spec_invite_epoch()
                    && old(self).spec_invite_in_flight()
                ),
                released ==> !final(self).spec_invite_in_flight(),
            ]
        {
            if token.domain == CLIENT_EPOCH_DOMAIN_INVITE_TICKET
                && token.account_epoch == self.account_epoch
                && token.sub_epoch == self.invite_ticket_epoch
                && self.invite_in_flight
            {
                self.invite_in_flight = false;
                true
            } else {
                false
            }
        }
    }
}

// ===========================================================================
// 5. VerifiedNotifReceiptSemilattice, VerifiedNotifCenterMealy & VerifiedNotifPermit
// ===========================================================================

dual_impl_const_verified! {
    impl VerifiedNotifReceiptSemilattice {
        /// Construct the bottom element `(Sent(0), (0, 0))` of the receipt + HLC watermark join-semilattice.
        #[inline] #[must_use]
        pub const fn new() -> (s: Self)
            requires []
            ensures [
                s.wf(),
                s.spec_receipt_state() == NOTIF_RECEIPT_SENT,
                s.spec_watermark_ms() == 0,
                s.spec_watermark_log() == 0,
            ]
        {
            Self {
                receipt_state: NOTIF_RECEIPT_SENT,
                watermark_hlc_ms: 0,
                watermark_hlc_logical: 0,
            }
        }

        /// Construct a semilattice element clamping `receipt_state` into `Sent(0)..=Read(2)`.
        #[inline] #[must_use]
        pub const fn with_state_and_hlc(
            receipt_state: u8,
            hlc_ms: u64,
            hlc_logical: u32,
        ) -> (s: Self)
            requires []
            ensures [
                s.wf(),
                s.spec_receipt_state() <= NOTIF_RECEIPT_READ,
                s.spec_watermark_ms() == hlc_ms,
                s.spec_watermark_log() == hlc_logical,
            ]
        {
            let clamped = if receipt_state >= NOTIF_RECEIPT_READ {
                NOTIF_RECEIPT_READ
            } else {
                receipt_state
            };
            Self {
                receipt_state: clamped,
                watermark_hlc_ms: hlc_ms,
                watermark_hlc_logical: hlc_logical,
            }
        }

        #[inline] #[must_use]
        pub const fn receipt_state(&self) -> (r: u8)
            requires [self.wf(),]
            ensures [r == self.spec_receipt_state(), r <= NOTIF_RECEIPT_READ]
        {
            self.receipt_state
        }

        #[inline] #[must_use]
        pub const fn watermark_hlc_ms(&self) -> (ms: u64)
            requires [self.wf(),]
            ensures [ms == self.spec_watermark_ms()]
        {
            self.watermark_hlc_ms
        }

        #[inline] #[must_use]
        pub const fn watermark_hlc_logical(&self) -> (log: u32)
            requires [self.wf(),]
            ensures [log == self.spec_watermark_log()]
        {
            self.watermark_hlc_logical
        }

        /// Monotone receipt join `Sent(0) < Received(1) < Read(2)`.
        #[inline] #[must_use]
        pub const fn join_receipt_state(a: u8, b: u8) -> (joined: u8)
            requires []
            ensures [
                joined <= NOTIF_RECEIPT_READ,
                joined == Self::spec_join_receipt(a, b),
            ]
        {
            let ca = if a >= NOTIF_RECEIPT_READ { NOTIF_RECEIPT_READ } else { a };
            let cb = if b >= NOTIF_RECEIPT_READ { NOTIF_RECEIPT_READ } else { b };
            if ca >= cb { ca } else { cb }
        }

        /// Total causal HLC comparator `(a_ms, a_log) <= (b_ms, b_log)`.
        #[inline] #[must_use]
        pub const fn hlc_leq(a_ms: u64, a_log: u32, b_ms: u64, b_log: u32) -> (le: bool)
            requires []
            ensures [le == Self::spec_hlc_leq(a_ms, a_log, b_ms, b_log)]
        {
            a_ms < b_ms || (a_ms == b_ms && a_log <= b_log)
        }

        /// Commutative, associative, idempotent HLC watermark join `max((a_ms, a_log), (b_ms, b_log))`.
        #[inline] #[must_use]
        pub const fn join_hlc(a_ms: u64, a_log: u32, b_ms: u64, b_log: u32) -> (out: (u64, u32))
            requires []
            ensures [
                out == Self::spec_join_hlc(a_ms, a_log, b_ms, b_log),
                Self::spec_hlc_leq(a_ms, a_log, out.0, out.1),
                Self::spec_hlc_leq(b_ms, b_log, out.0, out.1),
            ]
        {
            if a_ms > b_ms || (a_ms == b_ms && a_log >= b_log) {
                (a_ms, a_log)
            } else {
                (b_ms, b_log)
            }
        }

        /// Classify event-invitation delivery state (`Sent(0)` vs `Received(1)`) with monotone timestamp floor.
        #[inline] #[must_use]
        pub const fn classify_invite_delivery(
            invite_sent_ts_ms: u64,
            peer_ack_received: bool,
            peer_ack_at_ms: u64,
        ) -> (out: (u8, u64))
            requires []
            ensures [
                out.0 <= NOTIF_RECEIPT_RECEIVED,
                (out.0 == NOTIF_RECEIPT_RECEIVED) == peer_ack_received,
                (out.0 == NOTIF_RECEIPT_SENT) == !peer_ack_received,
                out.1 >= invite_sent_ts_ms,
            ]
        {
            let ts = if peer_ack_at_ms > invite_sent_ts_ms {
                peer_ack_at_ms
            } else {
                invite_sent_ts_ms
            };
            if peer_ack_received {
                (NOTIF_RECEIPT_RECEIVED, ts)
            } else {
                (NOTIF_RECEIPT_SENT, invite_sent_ts_ms)
            }
        }
    }
}

dual_impl_verified! {
    impl VerifiedNotifReceiptSemilattice {
        /// Join an incoming `(receipt_state, hlc_ms, hlc_logical)` tuple monotonically in place.
        #[inline]
        pub fn join(
            &mut self,
            incoming_receipt: u8,
            incoming_hlc_ms: u64,
            incoming_hlc_logical: u32,
        ) -> (out: (u8, u64, u32))
            requires [old(self).wf(),]
            ensures [
                final(self).wf(),
                out.0 == final(self).spec_receipt_state(),
                out.1 == final(self).spec_watermark_ms(),
                out.2 == final(self).spec_watermark_log(),
                final(self).spec_receipt_state() >= old(self).spec_receipt_state(),
                Self::spec_hlc_leq(
                    old(self).spec_watermark_ms(),
                    old(self).spec_watermark_log(),
                    final(self).spec_watermark_ms(),
                    final(self).spec_watermark_log(),
                ),
                Self::spec_hlc_leq(
                    incoming_hlc_ms,
                    incoming_hlc_logical,
                    final(self).spec_watermark_ms(),
                    final(self).spec_watermark_log(),
                ),
            ]
        {
            self.receipt_state = Self::join_receipt_state(self.receipt_state, incoming_receipt);
            let (ms, log) = Self::join_hlc(
                self.watermark_hlc_ms,
                self.watermark_hlc_logical,
                incoming_hlc_ms,
                incoming_hlc_logical,
            );
            self.watermark_hlc_ms = ms;
            self.watermark_hlc_logical = log;
            (self.receipt_state, ms, log)
        }
    }
}

dual_impl_const_verified! {
    impl VerifiedNotifPermit {
        #[inline] #[must_use]
        pub const fn kind(&self) -> (k: u8)
            requires [self.wf(),]
            ensures [k == self.spec_kind(), k < NOTIF_BROADCAST_KIND]
        {
            self.kind
        }

        #[inline] #[must_use]
        pub const fn msg_hlc(&self) -> (hlc: (u64, u32))
            requires [self.wf(),]
            ensures [hlc.0 == self.spec_hlc_ms(), hlc.1 == self.spec_hlc_log()]
        {
            (self.msg_hlc_ms, self.msg_hlc_logical)
        }
    }
}

dual_impl_verified! {
    impl VerifiedNotifPermit {
        /// Consume the move-only notification permit when emitting a notification dispatch envelope.
        #[inline]
        pub fn consume(self) -> (k: u8)
            requires [self.wf(),]
            ensures [k == self.spec_kind(), k < NOTIF_BROADCAST_KIND]
        {
            self.kind
        }
    }
}

dual_impl_const_verified! {
    impl VerifiedNotifCenterMealy {
        /// Construct an empty [`VerifiedNotifCenterMealy`] with `(0, 0)` HLC watermark.
        #[inline] #[must_use]
        pub const fn new() -> (s: Self)
            requires []
            ensures [
                s.wf(),
                s.spec_active_conversations() == 0,
                s.spec_total_buffered_messages() == 0,
                s.spec_watermark_ms() == 0,
                s.spec_watermark_log() == 0,
            ]
        {
            Self {
                active_conversations: 0,
                total_buffered_messages: 0,
                watermark_hlc_ms: 0,
                watermark_hlc_logical: 0,
            }
        }

        /// Construct a [`VerifiedNotifCenterMealy`] pre-seeded with a persisted cold-boot HLC watermark
        /// so `HelloSnapshot` / historical hydration never emits catch-up notification storms.
        #[inline] #[must_use]
        pub const fn with_persisted_watermark(hlc_ms: u64, hlc_logical: u32) -> (s: Self)
            requires []
            ensures [
                s.wf(),
                s.spec_active_conversations() == 0,
                s.spec_total_buffered_messages() == 0,
                s.spec_watermark_ms() == hlc_ms,
                s.spec_watermark_log() == hlc_logical,
            ]
        {
            Self {
                active_conversations: 0,
                total_buffered_messages: 0,
                watermark_hlc_ms: hlc_ms,
                watermark_hlc_logical: hlc_logical,
            }
        }

        #[inline] #[must_use]
        pub const fn active_conversations(&self) -> (n: usize)
            requires [self.wf(),]
            ensures [n == self.spec_active_conversations(), n <= MAX_NOTIF_CONVERSATIONS]
        {
            self.active_conversations
        }

        #[inline] #[must_use]
        pub const fn total_buffered_messages(&self) -> (n: usize)
            requires [self.wf(),]
            ensures [n == self.spec_total_buffered_messages(), n <= MAX_NOTIF_CONVERSATIONS * MAX_NOTIF_MSGS_PER_CONV]
        {
            self.total_buffered_messages
        }

        #[inline] #[must_use]
        pub const fn watermark_hlc(&self) -> (hlc: (u64, u32))
            requires [self.wf(),]
            ensures [hlc.0 == self.spec_watermark_ms(), hlc.1 == self.spec_watermark_log()]
        {
            (self.watermark_hlc_ms, self.watermark_hlc_logical)
        }

        #[inline] #[must_use]
        pub const fn needs_conversation_eviction(&self) -> (needs: bool)
            requires [self.wf(),]
            ensures [needs == (self.spec_active_conversations() >= MAX_NOTIF_CONVERSATIONS)]
        {
            self.active_conversations >= MAX_NOTIF_CONVERSATIONS
        }
    }
}

dual_impl_verified! {
    impl VerifiedNotifCenterMealy {
        /// Monotonically join `(hlc_ms, hlc_logical)` into the persistent notification HLC watermark.
        #[inline]
        pub fn advance_watermark(&mut self, hlc_ms: u64, hlc_logical: u32) -> (wm: (u64, u32))
            requires [old(self).wf(),]
            ensures [
                final(self).wf(),
                wm.0 == final(self).spec_watermark_ms(),
                wm.1 == final(self).spec_watermark_log(),
                VerifiedNotifReceiptSemilattice::spec_hlc_leq(
                    old(self).spec_watermark_ms(),
                    old(self).spec_watermark_log(),
                    final(self).spec_watermark_ms(),
                    final(self).spec_watermark_log(),
                ),
                VerifiedNotifReceiptSemilattice::spec_hlc_leq(
                    hlc_ms,
                    hlc_logical,
                    final(self).spec_watermark_ms(),
                    final(self).spec_watermark_log(),
                ),
            ]
        {
            let (ms, log) = VerifiedNotifReceiptSemilattice::join_hlc(
                self.watermark_hlc_ms,
                self.watermark_hlc_logical,
                hlc_ms,
                hlc_logical,
            );
            self.watermark_hlc_ms = ms;
            self.watermark_hlc_logical = log;
            (ms, log)
        }

        /// Evaluate a candidate notification and mint a move-only [`VerifiedNotifPermit`].
        ///
        /// Strictly enforces:
        /// `msg_hlc <= watermark_hlc || focused_conv_matches || !unique_target ==> 0 VerifiedNotifPermit`,
        /// preventing cold-boot `HelloSnapshot` storms, broadcast noise, and active-chat notification spam.
        #[inline]
        pub fn evaluate_notification_permit(
            &self,
            kind: u8,
            msg_hlc_ms: u64,
            msg_hlc_logical: u32,
            is_self_author: bool,
            is_muted_or_suppressed: bool,
            is_already_notified: bool,
            focused_conv_matches: bool,
            unique_target: bool,
        ) -> (permit_opt: Option<VerifiedNotifPermit>)
            requires [self.wf(),]
            ensures [
                (VerifiedNotifReceiptSemilattice::spec_hlc_leq(
                    msg_hlc_ms,
                    msg_hlc_logical,
                    self.spec_watermark_ms(),
                    self.spec_watermark_log(),
                )
                || focused_conv_matches
                || !unique_target
                || is_self_author
                || is_muted_or_suppressed
                || is_already_notified
                || kind >= NOTIF_BROADCAST_KIND) <==> permit_opt.is_none(),
                permit_opt.is_some() ==> (
                    permit_opt.unwrap().wf()
                    && permit_opt.unwrap().spec_kind() == kind
                    && !focused_conv_matches
                    && unique_target
                ),
            ]
        {
            let at_or_below_watermark = VerifiedNotifReceiptSemilattice::hlc_leq(
                msg_hlc_ms,
                msg_hlc_logical,
                self.watermark_hlc_ms,
                self.watermark_hlc_logical,
            );
            if at_or_below_watermark
                || focused_conv_matches
                || !unique_target
                || is_self_author
                || is_muted_or_suppressed
                || is_already_notified
                || kind >= NOTIF_BROADCAST_KIND
            {
                None
            } else {
                Some(VerifiedNotifPermit {
                    kind,
                    msg_hlc_ms,
                    msg_hlc_logical,
                    _seal: 1u8,
                })
            }
        }

        /// Zero-leakage `@mention` notification gate minting a move-only [`VerifiedNotifPermit`]
        /// iff the local viewer is authorized to read the artifact, the author signature is valid,
        /// the local root is pinned in `mentions`, and watermark/focus/dedupe gates hold.
        #[inline]
        pub fn evaluate_mention_permit(
            &self,
            mention_kind: u8,
            msg_hlc_ms: u64,
            msg_hlc_logical: u32,
            viewer_authorized_for_artifact: bool,
            author_sig_valid: bool,
            local_root_in_mentions: bool,
            is_deleted: bool,
            is_chat_surface: bool,
            is_self_author: bool,
            is_muted_or_archived: bool,
            is_already_notified: bool,
            already_primary_target: bool,
            is_focused_conversation: bool,
        ) -> (permit_opt: Option<VerifiedNotifPermit>)
            requires [self.wf(),]
            ensures [
                !viewer_authorized_for_artifact ==> permit_opt.is_none(),
                (!author_sig_valid || !local_root_in_mentions || is_deleted || already_primary_target)
                    ==> permit_opt.is_none(),
                (is_chat_surface && is_focused_conversation) ==> permit_opt.is_none(),
                permit_opt.is_some() ==> (
                    permit_opt.unwrap().wf()
                    && viewer_authorized_for_artifact
                    && author_sig_valid
                    && local_root_in_mentions
                    && !is_deleted
                    && !is_self_author
                    && !is_muted_or_archived
                    && !is_already_notified
                    && !already_primary_target
                ),
            ]
        {
            if !viewer_authorized_for_artifact
                || !author_sig_valid
                || !local_root_in_mentions
                || is_deleted
                || already_primary_target
            {
                None
            } else {
                let chat_focused = is_chat_surface && is_focused_conversation;
                self.evaluate_notification_permit(
                    mention_kind,
                    msg_hlc_ms,
                    msg_hlc_logical,
                    is_self_author,
                    is_muted_or_archived,
                    is_already_notified,
                    chat_focused,
                    true,
                )
            }
        }

        /// Evict one conversation thread holding `evicted_msg_count` messages (`<= 8`) from the `<= 64` ring.
        #[inline]
        pub fn on_evict_conversation(&mut self, evicted_msg_count: usize) -> (_u: ())
            requires [
                old(self).wf(),
                old(self).spec_active_conversations() >= 1,
                evicted_msg_count <= old(self).spec_total_buffered_messages(),
                old(self).spec_active_conversations() == 1 ==> evicted_msg_count == old(self).spec_total_buffered_messages(),
                old(self).spec_total_buffered_messages() - evicted_msg_count
                    <= (old(self).spec_active_conversations() - 1) * MAX_NOTIF_MSGS_PER_CONV,
            ]
            ensures [
                final(self).wf(),
                final(self).spec_active_conversations() == old(self).spec_active_conversations() - 1,
                final(self).spec_total_buffered_messages() == old(self).spec_total_buffered_messages() - evicted_msg_count,
            ]
        {
            self.active_conversations -= 1;
            self.total_buffered_messages -= evicted_msg_count;
            if self.active_conversations == 0 {
                self.total_buffered_messages = 0;
            }
        }

        /// Record appending a message to a conversation thread (`<= 64` threads x `<= 8` messages/thread),
        /// returning `(drop_oldest_in_thread, next_thread_len)`.
        #[inline]
        pub fn on_append_conversation_message(
            &mut self,
            is_new_conversation: bool,
            current_thread_msgs: usize,
        ) -> (out: (bool, usize))
            requires [
                old(self).wf(),
                is_new_conversation ==> (
                    old(self).spec_active_conversations() < MAX_NOTIF_CONVERSATIONS
                    && current_thread_msgs == 0
                ),
                !is_new_conversation ==> (
                    old(self).spec_active_conversations() >= 1
                    && current_thread_msgs <= MAX_NOTIF_MSGS_PER_CONV
                    && old(self).spec_total_buffered_messages() <= old(self).spec_active_conversations() * MAX_NOTIF_MSGS_PER_CONV
                    && (current_thread_msgs < MAX_NOTIF_MSGS_PER_CONV
                        ==> old(self).spec_total_buffered_messages() < old(self).spec_active_conversations() * MAX_NOTIF_MSGS_PER_CONV)
                ),
            ]
            ensures [
                final(self).wf(),
                out.1 >= 1 && out.1 <= MAX_NOTIF_MSGS_PER_CONV,
                out.0 == (!is_new_conversation && current_thread_msgs == MAX_NOTIF_MSGS_PER_CONV),
                final(self).spec_active_conversations() <= MAX_NOTIF_CONVERSATIONS,
                final(self).spec_total_buffered_messages() <= final(self).spec_active_conversations() * MAX_NOTIF_MSGS_PER_CONV,
            ]
        {
            if is_new_conversation {
                self.active_conversations += 1;
                self.total_buffered_messages += 1;
                (false, 1)
            } else if current_thread_msgs >= MAX_NOTIF_MSGS_PER_CONV {
                (true, MAX_NOTIF_MSGS_PER_CONV)
            } else {
                self.total_buffered_messages += 1;
                (false, current_thread_msgs + 1)
            }
        }

        /// Clear all buffered notification threads while preserving the monotone HLC watermark.
        #[inline]
        pub fn clear_all_conversations(&mut self) -> (_u: ())
            requires [old(self).wf(),]
            ensures [
                final(self).wf(),
                final(self).spec_active_conversations() == 0,
                final(self).spec_total_buffered_messages() == 0,
                final(self).spec_watermark_ms() == old(self).spec_watermark_ms(),
                final(self).spec_watermark_log() == old(self).spec_watermark_log(),
            ]
        {
            self.active_conversations = 0;
            self.total_buffered_messages = 0;
        }
    }
}

// ===========================================================================
// 6. VerifiedIpcCapMachine + VerifiedWindowCapPermit
// ===========================================================================

dual_impl_const_verified! {
    impl VerifiedWindowCapPermit {
        #[inline] #[must_use]
        pub const fn window_code(&self) -> (w: u8)
            requires [self.wf(),]
            ensures [w == self.spec_window_code(), w <= IPC_WINDOW_VAULT_ADMIN]
        {
            self.window_code
        }

        #[inline] #[must_use]
        pub const fn perm_idx(&self) -> (p: u8)
            requires [self.wf(),]
            ensures [p == self.spec_perm_idx(), p < TAURI_TOTAL_PERM_COUNT]
        {
            self.perm_idx
        }
    }
}

dual_impl_verified! {
    impl VerifiedWindowCapPermit {
        /// Consume the move-only window capability permit inside the runtime IPC command router.
        #[inline]
        pub fn consume(self) -> (out: (u8, u8))
            requires [self.wf(),]
            ensures [
                out.0 == self.spec_window_code(),
                out.1 == self.spec_perm_idx(),
                (out.0 == IPC_WINDOW_MAIN_SHELL && out.1 < TAURI_MAIN_SHELL_PERM_COUNT)
                    || (out.0 == IPC_WINDOW_VAULT_ADMIN
                        && out.1 >= TAURI_MAIN_SHELL_PERM_COUNT
                        && out.1 < TAURI_TOTAL_PERM_COUNT),
            ]
        {
            (self.window_code, self.perm_idx)
        }
    }
}

dual_impl_const_verified! {
    impl VerifiedIpcCapMachine {
        #[inline] #[must_use]
        pub const fn new() -> (s: Self)
            requires []
            ensures [true]
        {
            Self { _unit: 0 }
        }

        /// Tauri v2 window-scoped single-capability authorization check (`0..16` MainShell only, `16..23` VaultAdmin only).
        #[inline] #[must_use]
        pub const fn is_window_permission_authorized(
            is_vault_admin_window: bool,
            perm_idx: u8,
        ) -> (allowed: bool)
            requires []
            ensures [
                perm_idx >= TAURI_TOTAL_PERM_COUNT ==> !allowed,
                perm_idx < TAURI_MAIN_SHELL_PERM_COUNT ==> (allowed == !is_vault_admin_window),
                (perm_idx >= TAURI_MAIN_SHELL_PERM_COUNT && perm_idx < TAURI_TOTAL_PERM_COUNT)
                    ==> (allowed == is_vault_admin_window),
            ]
        {
            if perm_idx >= TAURI_TOTAL_PERM_COUNT {
                false
            } else if perm_idx < TAURI_MAIN_SHELL_PERM_COUNT {
                !is_vault_admin_window
            } else {
                is_vault_admin_window
            }
        }

        /// Tauri v2 zero-iframe Trusted Types CSP and 1-capability-file-per-window manifest verifier.
        #[inline] #[must_use]
        pub const fn validate_tauri_csp_and_caps(
            csp_exact_match: bool,
            global_tauri_disabled: bool,
            asset_protocol_enabled: bool,
            dangerous_disable_csp_mod: bool,
            mycblob_zero_iframes: bool,
            main_win_cap_count: usize,
            vault_win_cap_count: usize,
            cross_boundary_leak: bool,
            missing_required_perm: bool,
        ) -> (ok: bool)
            requires []
            ensures [
                ok == (
                    csp_exact_match
                    && global_tauri_disabled
                    && !asset_protocol_enabled
                    && !dangerous_disable_csp_mod
                    && mycblob_zero_iframes
                    && main_win_cap_count == 1usize
                    && vault_win_cap_count == 1usize
                    && !cross_boundary_leak
                    && !missing_required_perm
                ),
            ]
        {
            csp_exact_match
                && global_tauri_disabled
                && !asset_protocol_enabled
                && !dangerous_disable_csp_mod
                && mycblob_zero_iframes
                && main_win_cap_count == 1usize
                && vault_win_cap_count == 1usize
                && !cross_boundary_leak
                && !missing_required_perm
        }
    }
}

dual_impl_verified! {
    impl VerifiedIpcCapMachine {
        /// Mint a move-only [`VerifiedWindowCapPermit`] iff `perm_idx` is strictly authorized for the window.
        #[inline]
        pub fn mint_window_cap_permit(
            is_vault_admin_window: bool,
            perm_idx: u8,
        ) -> (permit_opt: Option<VerifiedWindowCapPermit>)
            requires []
            ensures [
                permit_opt.is_some() == Self::spec_is_window_permission_authorized(is_vault_admin_window, perm_idx),
                permit_opt.is_some() ==> (
                    permit_opt.unwrap().wf()
                    && permit_opt.unwrap().spec_perm_idx() == perm_idx
                    && permit_opt.unwrap().spec_window_code()
                        == (if is_vault_admin_window { IPC_WINDOW_VAULT_ADMIN } else { IPC_WINDOW_MAIN_SHELL })
                ),
            ]
        {
            if !Self::is_window_permission_authorized(is_vault_admin_window, perm_idx) {
                None
            } else {
                Some(VerifiedWindowCapPermit {
                    window_code: if is_vault_admin_window {
                        IPC_WINDOW_VAULT_ADMIN
                    } else {
                        IPC_WINDOW_MAIN_SHELL
                    },
                    perm_idx,
                    _seal: 1u8,
                })
            }
        }
    }
}

// ===========================================================================
// 7. VerifiedApk5LockMachine + Apk5LockInstallPermit
// ===========================================================================

dual_impl_const_verified! {
    impl Apk5LockInstallPermit {
        #[inline] #[must_use]
        pub const fn candidate_version(&self) -> (v: u64)
            requires [self.wf(),]
            ensures [v == self.spec_candidate_version(), v > self.spec_installed_version()]
        {
            self.candidate_version
        }

        #[inline] #[must_use]
        pub const fn installed_version(&self) -> (v: u64)
            requires [self.wf(),]
            ensures [v == self.spec_installed_version()]
        {
            self.installed_version
        }

        #[inline] #[must_use]
        pub const fn council_sigs(&self) -> (n: usize)
            requires [self.wf(),]
            ensures [n == self.spec_council_sigs(), n >= APK_FSM_MIN_COUNCIL_SIGS]
        {
            self.council_sigs
        }

        #[inline] #[must_use]
        pub const fn verified_branches(&self) -> (n: usize)
            requires [self.wf(),]
            ensures [n == self.spec_verified_branches(), n >= APK_FSM_REQUIRED_DISJOINT_BRANCHES]
        {
            self.verified_branches
        }
    }
}

dual_impl_verified! {
    impl Apk5LockInstallPermit {
        /// Consume the move-only 5-Lock permit when staging or committing an APK installation.
        #[inline]
        pub fn consume(self) -> (ver: u64)
            requires [self.wf(),]
            ensures [
                ver == self.spec_candidate_version(),
                ver > self.spec_installed_version(),
                self.spec_council_sigs() >= APK_FSM_MIN_COUNCIL_SIGS,
                self.spec_verified_branches() >= APK_FSM_REQUIRED_DISJOINT_BRANCHES,
            ]
        {
            self.candidate_version
        }
    }
}

dual_impl_const_verified! {
    impl VerifiedApk5LockMachine {
        /// Construct a [`VerifiedApk5LockMachine`] initialized at `installed_version = 1` with `0` tracked candidates.
        #[inline] #[must_use]
        pub const fn new() -> (s: Self)
            requires []
            ensures [
                s.wf(),
                s.spec_installed_version() == 1,
                s.spec_highest_seen_version() == 1,
                s.spec_tracked_versions() == 0,
                s.spec_total_witnesses() == 0,
            ]
        {
            Self {
                installed_version: 1,
                highest_seen_version: 1,
                tracked_versions: 0,
                total_tracked_witnesses: 0,
            }
        }

        /// Construct a [`VerifiedApk5LockMachine`] at an explicit `installed_version`.
        #[inline] #[must_use]
        pub const fn with_installed_version(installed_version: u64) -> (s: Self)
            requires []
            ensures [
                s.wf(),
                s.spec_installed_version() == installed_version,
                s.spec_highest_seen_version() == installed_version,
                s.spec_tracked_versions() == 0,
            ]
        {
            Self {
                installed_version,
                highest_seen_version: installed_version,
                tracked_versions: 0,
                total_tracked_witnesses: 0,
            }
        }

        #[inline] #[must_use]
        pub const fn installed_version(&self) -> (v: u64)
            requires [self.wf(),]
            ensures [v == self.spec_installed_version()]
        {
            self.installed_version
        }

        #[inline] #[must_use]
        pub const fn highest_seen_version(&self) -> (v: u64)
            requires [self.wf(),]
            ensures [v == self.spec_highest_seen_version(), v >= self.spec_installed_version()]
        {
            self.highest_seen_version
        }

        #[inline] #[must_use]
        pub const fn tracked_versions(&self) -> (n: usize)
            requires [self.wf(),]
            ensures [n == self.spec_tracked_versions(), n <= APK_FSM_MAX_VERSIONS]
        {
            self.tracked_versions
        }

        #[inline] #[must_use]
        pub const fn total_tracked_witnesses(&self) -> (n: usize)
            requires [self.wf(),]
            ensures [n == self.spec_total_witnesses(), n <= APK_FSM_MAX_VERSIONS * APK_FSM_MAX_WITNESSES_PER_VER]
        {
            self.total_tracked_witnesses
        }

        /// Checksum Witness eligibility gate (`hardware_attested && !damp_slashed && eigentrust >= 0.1800`).
        #[inline] #[must_use]
        pub const fn is_eligible_checksum_witness(
            hardware_attested: bool,
            damp_slashed: bool,
            eigentrust_q32: u32,
        ) -> (ok: bool)
            requires []
            ensures [ok == (hardware_attested && !damp_slashed && eigentrust_q32 >= APK_FSM_TAU_WITNESS_Q32)]
        {
            hardware_attested && !damp_slashed && eigentrust_q32 >= APK_FSM_TAU_WITNESS_Q32
        }

        /// Apex Seeder eligibility gate (`is_seeder && hardware_attested && !damp_slashed && eigentrust >= 0.2500 && mbml >= 1.0`).
        #[inline] #[must_use]
        pub const fn is_eligible_apex_seeder(
            hardware_attested: bool,
            damp_slashed: bool,
            eigentrust_q32: u32,
            mbml_ratio_q16: u32,
            is_seeder: bool,
        ) -> (ok: bool)
            requires []
            ensures [
                ok == (
                    is_seeder
                    && hardware_attested
                    && !damp_slashed
                    && eigentrust_q32 >= APK_FSM_TAU_SEEDER_Q32
                    && mbml_ratio_q16 >= APK_FSM_MBML_ONE_Q16
                ),
            ]
        {
            is_seeder
                && hardware_attested
                && !damp_slashed
                && eigentrust_q32 >= APK_FSM_TAU_SEEDER_Q32
                && mbml_ratio_q16 >= APK_FSM_MBML_ONE_Q16
        }

        /// Per-axis Sybil diversity admission gate ensuring no single voucher, `SELF_MESH` owner,
        /// or `/24` (`/48`) IP prefix bucket can starve the `64`-candidate quorum solver.
        #[inline] #[must_use]
        pub const fn admit_quorum_candidate_axes(
            voucher_count: usize,
            self_mesh_count: usize,
            ip_bucket_count: usize,
            current_bounded_len: usize,
        ) -> (admit: bool)
            requires []
            ensures [
                admit == (
                    current_bounded_len < APK_FSM_MAX_WITNESSES_PER_VER
                    && voucher_count < APK_FSM_MAX_PER_AXIS_BUCKET
                    && self_mesh_count < APK_FSM_MAX_PER_AXIS_BUCKET
                    && ip_bucket_count < APK_FSM_MAX_PER_AXIS_BUCKET
                ),
            ]
        {
            current_bounded_len < APK_FSM_MAX_WITNESSES_PER_VER
                && voucher_count < APK_FSM_MAX_PER_AXIS_BUCKET
                && self_mesh_count < APK_FSM_MAX_PER_AXIS_BUCKET
                && ip_bucket_count < APK_FSM_MAX_PER_AXIS_BUCKET
        }
    }
}

dual_impl_verified! {
    impl VerifiedApk5LockMachine {
        /// Update `installed_version` monotonically (or on explicit registration) and reset obsolete tracking.
        #[inline]
        pub fn set_installed_version(&mut self, version_code: u64) -> (_u: ())
            requires [old(self).wf(),]
            ensures [
                final(self).wf(),
                final(self).spec_installed_version() == version_code,
                final(self).spec_highest_seen_version() >= version_code,
            ]
        {
            self.installed_version = version_code;
            if version_code > self.highest_seen_version {
                self.highest_seen_version = version_code;
            }
        }

        /// Plan candidate version slot allocation under the `<= 4` tracked versions cap.
        ///
        /// Returns `(admitted, should_evict_lowest_tracked_version)`.
        #[inline]
        pub fn plan_candidate_version_slot(
            &mut self,
            candidate_version: u64,
            already_tracked: bool,
            lowest_tracked_version: u64,
            lowest_version_witness_count: usize,
        ) -> (out: (bool, bool))
            requires [
                old(self).wf(),
                already_tracked ==> old(self).spec_tracked_versions() >= 1,
                (!already_tracked && old(self).spec_tracked_versions() == APK_FSM_MAX_VERSIONS) ==> (
                    lowest_version_witness_count <= old(self).spec_total_witnesses()
                    && old(self).spec_total_witnesses() - lowest_version_witness_count
                        <= (APK_FSM_MAX_VERSIONS - 1) * APK_FSM_MAX_WITNESSES_PER_VER
                ),
            ]
            ensures [
                final(self).wf(),
                candidate_version <= old(self).spec_installed_version() ==> (!out.0 && !out.1),
                final(self).spec_tracked_versions() <= APK_FSM_MAX_VERSIONS,
                out.1 ==> (!already_tracked && old(self).spec_tracked_versions() == APK_FSM_MAX_VERSIONS && candidate_version > lowest_tracked_version),
            ]
        {
            if candidate_version <= self.installed_version {
                return (false, false);
            }
            if candidate_version > self.highest_seen_version {
                self.highest_seen_version = candidate_version;
            }
            if already_tracked {
                (true, false)
            } else if self.tracked_versions < APK_FSM_MAX_VERSIONS {
                self.tracked_versions += 1;
                (true, false)
            } else if candidate_version > lowest_tracked_version {
                self.total_tracked_witnesses -= lowest_version_witness_count;
                (true, true)
            } else {
                (false, false)
            }
        }

        /// Admit a witness attestation into an already-tracked version under the `<= 64` witnesses/version cap.
        #[inline]
        pub fn record_witness_in_version(
            &mut self,
            current_version_witness_count: usize,
            already_present_for_peer: bool,
        ) -> (admitted: bool)
            requires [
                old(self).wf(),
                old(self).spec_tracked_versions() >= 1,
                current_version_witness_count <= APK_FSM_MAX_WITNESSES_PER_VER,
            ]
            ensures [
                final(self).wf(),
                (!already_present_for_peer && current_version_witness_count >= APK_FSM_MAX_WITNESSES_PER_VER)
                    ==> !admitted,
                final(self).spec_total_witnesses() <= APK_FSM_MAX_VERSIONS * APK_FSM_MAX_WITNESSES_PER_VER,
            ]
        {
            if already_present_for_peer {
                true
            } else if current_version_witness_count < APK_FSM_MAX_WITNESSES_PER_VER
                && self.total_tracked_witnesses < APK_FSM_MAX_VERSIONS * APK_FSM_MAX_WITNESSES_PER_VER
            {
                self.total_tracked_witnesses += 1;
                true
            } else {
                false
            }
        }

        /// Synchronize tracked counts after pruning obsolete (`<= installed_version`) candidate versions.
        #[inline]
        pub fn sync_pruned_counts(&mut self, remaining_versions: usize, remaining_witnesses: usize) -> (_u: ())
            requires [
                old(self).wf(),
                remaining_versions <= APK_FSM_MAX_VERSIONS,
                remaining_witnesses <= remaining_versions * APK_FSM_MAX_WITNESSES_PER_VER,
            ]
            ensures [
                final(self).wf(),
                final(self).spec_tracked_versions() == remaining_versions,
                final(self).spec_total_witnesses() == remaining_witnesses,
            ]
        {
            self.tracked_versions = remaining_versions;
            self.total_tracked_witnesses = remaining_witnesses;
        }

        /// Mint a move-only [`Apk5LockInstallPermit`] iff ALL 5 Locks hold:
        /// 1. `>= 2-of-3` Suite-`0x01` offline release council signatures,
        /// 2. Pinned Android signing certificate `SHA-256` match,
        /// 3. Strict version monotonicity (`candidate_version > installed_version` and `>= highest_seen_version`),
        /// 4. 4-axis disjoint social & network quorum (`>= 4` branches including an eligible Apex Seeder) with zero equivocation,
        /// 5. `16 KiB` `MYCBAO11` Bao Merkle root + full-file `SHA-256` match within `1..=96 MiB`.
        #[inline]
        pub fn mint_install_permit(
            &self,
            candidate_version: u64,
            council_sigs: usize,
            pinned_cert_matches: bool,
            disjoint_branches: usize,
            has_apex_seeder: bool,
            equivocated: bool,
            bao_root_and_sha256_match: bool,
            apk_size_bytes: u64,
        ) -> (permit_opt: Option<Apk5LockInstallPermit>)
            requires [self.wf(),]
            ensures [
                permit_opt.is_some() == (
                    candidate_version > self.spec_installed_version()
                    && candidate_version >= self.spec_highest_seen_version()
                    && council_sigs >= APK_FSM_MIN_COUNCIL_SIGS
                    && pinned_cert_matches
                    && disjoint_branches >= APK_FSM_REQUIRED_DISJOINT_BRANCHES
                    && has_apex_seeder
                    && !equivocated
                    && bao_root_and_sha256_match
                    && apk_size_bytes > 0u64
                    && apk_size_bytes <= APK_FSM_MAX_SIZE_BYTES
                ),
                permit_opt.is_some() ==> (
                    permit_opt.unwrap().wf()
                    && permit_opt.unwrap().spec_candidate_version() == candidate_version
                    && permit_opt.unwrap().spec_installed_version() == self.spec_installed_version()
                    && permit_opt.unwrap().spec_council_sigs() == council_sigs
                    && permit_opt.unwrap().spec_verified_branches() == disjoint_branches
                ),
            ]
        {
            if candidate_version > self.installed_version
                && candidate_version >= self.highest_seen_version
                && council_sigs >= APK_FSM_MIN_COUNCIL_SIGS
                && pinned_cert_matches
                && disjoint_branches >= APK_FSM_REQUIRED_DISJOINT_BRANCHES
                && has_apex_seeder
                && !equivocated
                && bao_root_and_sha256_match
                && apk_size_bytes > 0
                && apk_size_bytes <= APK_FSM_MAX_SIZE_BYTES
            {
                Some(Apk5LockInstallPermit {
                    candidate_version,
                    installed_version: self.installed_version,
                    council_sigs,
                    verified_branches: disjoint_branches,
                    _seal: 1u8,
                })
            } else {
                None
            }
        }
    }
}

dual_verified! {
    /// Bounded tree/parent-walk termination gate (`steps < MAX_IPC_TREE_WALK_STEPS = 1,024`)
    /// guaranteeing cyclic or deep adversarial parent graphs terminate in bounded work.
    #[inline] #[must_use]
    pub fn within_ipc_tree_walk_bound(steps: usize, visited_len: usize) -> (allow: bool)
        requires []
        ensures [
            allow == (steps < MAX_IPC_TREE_WALK_STEPS && visited_len < MAX_IPC_TREE_WALK_STEPS),
            allow ==> (steps + 1 <= MAX_IPC_TREE_WALK_STEPS && visited_len + 1 <= MAX_IPC_TREE_WALK_STEPS),
        ]
    {
        steps < MAX_IPC_TREE_WALK_STEPS && visited_len < MAX_IPC_TREE_WALK_STEPS
    }
}

// ===========================================================================
// Deductive Algebraic & Mealy Theorems (Zero Bit-Blasting)
// ===========================================================================

#[cfg(verus_keep_ghost)]
verus_ghost_block! {
    /// Theorem C1: Proves that `VerifiedNotifReceiptSemilattice::join_receipt_state` and
    /// `VerifiedNotifReceiptSemilattice::join_hlc` form lawful commutative, associative,
    /// idempotent join-semilattices.
    pub proof fn theorem_notif_receipt_and_hlc_watermark_join_semilattice_laws(
        r1: u8, r2: u8, r3: u8,
        m1: u64, l1: u32,
        m2: u64, l2: u32,
        m3: u64, l3: u32,
    )
        requires r1 <= NOTIF_RECEIPT_READ,
        ensures
            VerifiedNotifReceiptSemilattice::spec_join_receipt(r1, r1) == r1,
            VerifiedNotifReceiptSemilattice::spec_join_receipt(r1, r2)
                == VerifiedNotifReceiptSemilattice::spec_join_receipt(r2, r1),
            VerifiedNotifReceiptSemilattice::spec_join_receipt(
                VerifiedNotifReceiptSemilattice::spec_join_receipt(r1, r2), r3
            ) == VerifiedNotifReceiptSemilattice::spec_join_receipt(
                r1, VerifiedNotifReceiptSemilattice::spec_join_receipt(r2, r3)
            ),
            VerifiedNotifReceiptSemilattice::spec_join_hlc(m1, l1, m1, l1) == (m1, l1),
            VerifiedNotifReceiptSemilattice::spec_join_hlc(m1, l1, m2, l2)
                == VerifiedNotifReceiptSemilattice::spec_join_hlc(m2, l2, m1, l1),
            VerifiedNotifReceiptSemilattice::spec_join_hlc(
                VerifiedNotifReceiptSemilattice::spec_join_hlc(m1, l1, m2, l2).0,
                VerifiedNotifReceiptSemilattice::spec_join_hlc(m1, l1, m2, l2).1,
                m3, l3,
            ) == VerifiedNotifReceiptSemilattice::spec_join_hlc(
                m1, l1,
                VerifiedNotifReceiptSemilattice::spec_join_hlc(m2, l2, m3, l3).0,
                VerifiedNotifReceiptSemilattice::spec_join_hlc(m2, l2, m3, l3).1,
            ),
    {}

    /// Theorem C2: Proves strict window-capability disjointness (`main-shell` and `vault-admin`
    /// can never both hold authorization for any permission ordinal `0..256`).
    pub proof fn theorem_ipc_window_capability_strict_partition(perm_idx: u8)
        ensures
            (perm_idx < TAURI_TOTAL_PERM_COUNT) ==> (
                VerifiedIpcCapMachine::spec_is_window_permission_authorized(false, perm_idx)
                || VerifiedIpcCapMachine::spec_is_window_permission_authorized(true, perm_idx)
            ),
            !(VerifiedIpcCapMachine::spec_is_window_permission_authorized(false, perm_idx)
                && VerifiedIpcCapMachine::spec_is_window_permission_authorized(true, perm_idx)),
    {}

    /// Theorem C3: Proves AirShare maximum initial Lyapunov energy bound (`120 + 18 + 26 + 40 = 204`
    /// autonomous packets across all 4 loops combined) and zero permits on terminal states.
    pub proof fn theorem_airshare_lyapunov_finite_ceiling(fsm: VerifiedAirShareTransferAndPhyMealy)
        requires fsm.wf(),
        ensures
            fsm.spec_total_lyapunov_energy() <= 204nat,
            (fsm.spec_phase() == AIRSHARE_FSM_COMPLETED || fsm.spec_phase() == AIRSHARE_FSM_CANCELLED)
                ==> fsm.spec_total_lyapunov_energy() == 0nat,
    {}

    /// Theorem C4: Proves BLE radio Law II background scan quiescence invariant.
    pub proof fn theorem_ble_background_zero_impulse_quiescence(ble: VerifiedBleRadioMealy)
        requires ble.wf(),
        ensures
            (!ble.spec_fg_visible() && ble.spec_impulse_remaining_ms() == 0)
                ==> (!ble.spec_scanning() && !ble.spec_active_scan_allowed()),
    {}
}

#[cfg(all(test, not(verus_keep_ghost)))]
mod tests {
    use super::*;

    #[test]
    fn airshare_mealy_lyapunov_decay_auto_close_and_phy_generation_fencing() {
        let mut fsm = VerifiedAirShareTransferAndPhyMealy::new();
        assert_eq!(fsm.phase(), AIRSHARE_FSM_IDLE);
        assert!(!fsm.open_receive_window(1_000, 1_000));
        assert_eq!(fsm.phase(), AIRSHARE_FSM_CANCELLED);
        assert!(fsm.step_lan_beacon(1_000).0.is_none());

        // 5-minute window -> 120 ticks max, strict decay on every tick, auto-close on expiry.
        assert!(fsm.open_receive_window(1_000, 1_300));
        assert_eq!(fsm.beacon_budget(), AIRSHARE_MAX_BEACON_TICKS);
        let mut emitted = 0u16;
        for step in 0..6u64 {
            let (p_opt, outcome) = fsm.step_lan_beacon(1_000 + step * 2);
            let p = p_opt.expect("beacon permit must mint while active");
            assert!(!outcome.should_auto_close);
            assert_eq!(outcome.refresh_relay_rendezvous, step == 5);
            assert_eq!(p.consume(), AIRSHARE_TX_KIND_BEACON);
            emitted += 1;
            assert_eq!(fsm.beacon_budget(), AIRSHARE_MAX_BEACON_TICKS - emitted);
        }
        // Advancing clock past expires_unix_s auto-closes and zeroes budget!
        let (expired_p, expired_out) = fsm.step_lan_beacon(1_300);
        assert!(expired_p.is_none());
        assert!(expired_out.should_auto_close);
        assert_eq!(expired_out.remaining_window_secs, 0);
        assert_eq!(fsm.beacon_budget(), 0);

        // Control retry loop: exactly 18 permits, 19th is None.
        assert_eq!(fsm.arm_ctrl_retry_loop(2_000), AIRSHARE_MAX_CTRL_RETRIES);
        for _ in 0..AIRSHARE_MAX_CTRL_RETRIES {
            let p = fsm.step_ctrl_retry().expect("ctrl retry permit");
            assert_eq!(p.consume(), AIRSHARE_TX_KIND_CTRL_RETRY);
        }
        assert!(fsm.step_ctrl_retry().is_none());

        // Sender tail loop: 26 ticks, early mark_completed zeroes remaining energy immediately.
        assert_eq!(fsm.arm_sender_tail_loop(2_000), AIRSHARE_MAX_TAIL_TICKS);
        let (p1, retx1) = fsm.step_sender_tail();
        assert_eq!(p1.unwrap().consume(), AIRSHARE_TX_KIND_TAIL_RETX);
        assert!(!retx1);
        let (p2, retx2) = fsm.step_sender_tail();
        assert_eq!(p2.unwrap().consume(), AIRSHARE_TX_KIND_TAIL_RETX);
        assert!(retx2);
        assert!(fsm.mark_completed());
        assert_eq!(fsm.tail_budget(), 0);
        assert!(fsm.step_sender_tail().0.is_none());

        // Receiver watchdog loop: exactly 40 permits.
        assert_eq!(fsm.arm_receiver_watchdog(2_000), AIRSHARE_MAX_WATCHDOG_TICKS);
        let mut wd_count = 0;
        while let Some(p) = fsm.step_receiver_watchdog() {
            assert_eq!(p.consume(), AIRSHARE_TX_KIND_WATCHDOG);
            wd_count += 1;
        }
        assert_eq!(wd_count, usize::from(AIRSHARE_MAX_WATCHDOG_TICKS));

        // PHY Hotspot & L2CAP generation fencing rejects stale callbacks.
        let g1 = fsm.begin_phy_hotspot_start().unwrap();
        assert_eq!(fsm.phy_phase(), AIRSHARE_PHY_STARTING);
        let _ = fsm.stop_phy_hotspot();
        assert!(!fsm.commit_phy_hotspot_started(g1), "stale hotspot callback must be rejected");
        let g2 = fsm.begin_phy_hotspot_start().unwrap();
        assert!(g2 > g1);
        assert!(fsm.commit_phy_hotspot_started(g2));
        assert_eq!(fsm.phy_phase(), AIRSHARE_PHY_ACTIVE);
        assert!(!fsm.fail_or_stop_phy_hotspot_if_gen(g1));
        assert!(fsm.fail_or_stop_phy_hotspot_if_gen(g2));
        assert_eq!(fsm.phy_phase(), AIRSHARE_PHY_STOPPED);

        let lg1 = fsm.begin_phy_l2cap_listen().unwrap();
        assert!(!fsm.commit_phy_l2cap_listening(lg1, 0), "PSM 0 must be rejected");
        assert!(fsm.commit_phy_l2cap_listening(lg1, 0x00C1));
        assert_eq!(fsm.l2cap_psm(), 0x00C1);
        assert!(fsm.close_phy());
        assert!(fsm.begin_phy_hotspot_start().is_none());
        assert!(fsm.begin_phy_l2cap_listen().is_none());
    }

    #[test]
    fn ble_radio_mealy_background_quiescence_failures_and_peer_cooldown() {
        let mut ble = VerifiedBleRadioMealy::new();
        let (ph_wait, g_wait) = ble.request_start(false, 1_000);
        assert_eq!(ph_wait, BLE_RADIO_WAITING_ADAPTER_ON);
        assert!(!ble.on_adapter_powered_on(g_wait + 99, 1_050));
        assert!(ble.on_adapter_powered_on(g_wait, 1_050));
        assert_eq!(ble.phase(), BLE_RADIO_ACTIVE);

        // Foreground active -> scan allowed.
        assert!(ble.update_active_subphases(g_wait, true, true, true, 192));
        assert!(ble.scanning());

        // Transition to background with 5,000 ms impulse -> scan stays allowed until impulse decays to 0!
        assert!(ble.set_visibility_and_impulse(false, 5_000));
        assert!(ble.scanning());
        assert!(ble.tick_impulse_decay(3_000));
        assert_eq!(ble.impulse_remaining_ms(), 2_000);
        assert!(!ble.tick_impulse_decay(2_000));
        assert_eq!(ble.impulse_remaining_ms(), 0);
        assert!(!ble.scanning(), "Law II: background with 0 impulse must immediately halt scanning");
        assert!(!ble.active_scan_allowed());
        assert!(ble.update_active_subphases(g_wait, true, true, true, 192));
        assert!(!ble.scanning(), "Law II: scanning request while backgrounded with 0 impulse must clamp to false");

        // 3 consecutive GATT server notify failures trip dead-adapter circuit breaker (30,000 ms cooldown).
        assert!(!ble.record_server_notify_outcome(g_wait, false, 10_000));
        assert!(!ble.record_server_notify_outcome(g_wait, false, 10_100));
        assert!(ble.record_server_notify_outcome(g_wait, false, 10_200));
        assert_eq!(ble.phase(), BLE_RADIO_WAITING_ADAPTER_ON);
        let queued_gen = ble.generation();
        assert!(!ble.on_adapter_powered_on(queued_gen, 25_000), "must respect 30s dead-adapter cooldown");
        assert!(ble.on_adapter_powered_on(queued_gen, 40_200));

        // Peer GATT failure cap = 2 with 10,000 ms base cooldown.
        let (f1, pause1, _) = VerifiedBleRadioMealy::evaluate_peer_gatt_failure(0, 5_000);
        assert_eq!((f1, pause1), (1, false));
        let (f2, pause2, until2) = VerifiedBleRadioMealy::evaluate_peer_gatt_failure(f1, 5_000);
        assert_eq!((f2, pause2, until2), (2, true, 15_000));
        assert!(!VerifiedBleRadioMealy::should_initiate_peer_connect(14_999, until2, 5_000, 1_000, false, false));
        assert!(VerifiedBleRadioMealy::should_initiate_peer_connect(15_000, until2, 5_000, 1_000, false, false));
    }

    #[test]
    fn sonic_session_mealy_rolling_window_cadence_and_stale_gen_rejection() {
        let mut sonic = VerifiedSonicSessionMealy::with_window_cap(100);
        assert_eq!(sonic.window_cap_samples(), MIN_SONIC_ROLLING_SAMPLES);

        let play_gen = sonic.start_playing();
        assert_eq!(sonic.mode(), SONIC_SESSION_PLAYING);
        assert_eq!(sonic.on_pcm_chunk(play_gen, 4_096), (false, 0, false));

        let listen_gen = sonic.start_listening();
        assert!(listen_gen > play_gen);
        assert_eq!(sonic.on_pcm_chunk(play_gen, 4_096), (false, 0, false), "stale gen rejected");

        // Below 82,000 threshold -> no decode trigger even though > 21,600 samples arrived.
        assert_eq!(sonic.on_pcm_chunk(listen_gen, 50_000), (true, 0, false));
        // Crossing 82,000 threshold -> triggers first decode!
        assert_eq!(sonic.on_pcm_chunk(listen_gen, 35_000), (true, 0, true));
        assert!(sonic.decode_in_flight());
        // While decode_in_flight == true, new chunks buffer cleanly without double-triggering decode.
        assert_eq!(sonic.on_pcm_chunk(listen_gen, 25_000), (true, 0, false));
        assert!(sonic.complete_decode_attempt(listen_gen, false));
        assert!(!sonic.decode_in_flight());

        // Overflowing 288,000 rolling cap drops exact oldest samples.
        let (acc, dropped, trig) = sonic.on_pcm_chunk(listen_gen, 200_000);
        assert!(acc && trig);
        assert_eq!(dropped, 110_000 + 200_000 - MIN_SONIC_ROLLING_SAMPLES);
        assert_eq!(sonic.buffered_samples(), MIN_SONIC_ROLLING_SAMPLES);

        // Successful invite detection transitions atomically to Idle before callback fires.
        assert!(sonic.complete_decode_attempt(listen_gen, true));
        assert_eq!(sonic.mode(), SONIC_SESSION_IDLE);
        assert_eq!(sonic.buffered_samples(), 0);
    }

    #[test]
    fn client_epoch_fence_single_flight_and_atomic_account_invalidation() {
        let mut fence = VerifiedClientEpochFence::new();
        let r1 = fence.issue_token(CLIENT_EPOCH_DOMAIN_REFRESH).unwrap();
        let s1 = fence.issue_token(CLIENT_EPOCH_DOMAIN_SEARCH).unwrap();
        let t1 = fence.issue_token(CLIENT_EPOCH_DOMAIN_THREAD).unwrap();
        let i1 = fence.issue_token(CLIENT_EPOCH_DOMAIN_INVITE_TICKET).unwrap();
        let q1 = fence.issue_token(CLIENT_EPOCH_DOMAIN_QR_ENCODE).unwrap();
        assert!(
            fence.issue_token(CLIENT_EPOCH_DOMAIN_INVITE_TICKET).is_none(),
            "invite ticket mint must be single-flight"
        );

        // Newer search token supersedes s1; out-of-order refresh commits are fenced monotonically.
        let s2 = fence.issue_token(CLIENT_EPOCH_DOMAIN_SEARCH).unwrap();
        assert!(!fence.try_commit_token(s1));
        assert!(fence.try_commit_token(s2));
        let r2 = fence.issue_token(CLIENT_EPOCH_DOMAIN_REFRESH).unwrap();
        assert!(fence.try_commit_token(r2));
        assert!(!fence.try_commit_token(r1), "older refresh generation cannot overwrite newer applied refresh");

        // advance_account_epoch invalidates ALL subordinate tokens in one atomic step and releases invite_in_flight!
        let next_acc = fence.advance_account_epoch();
        assert_eq!(next_acc, 2);
        assert!(!fence.is_token_current(s2));
        assert!(!fence.is_token_current(t1));
        assert!(!fence.is_token_current(i1));
        assert!(!fence.is_token_current(q1));
        assert!(!fence.try_commit_token(t1));
        assert!(!fence.try_commit_token(i1));
        assert!(!fence.try_commit_token(q1));
        assert!(fence.issue_token(CLIENT_EPOCH_DOMAIN_INVITE_TICKET).is_some());
    }

    #[test]
    fn notif_center_mealy_watermark_storm_suppression_ring_bounds_and_receipt_semilattice() {
        let mut center = VerifiedNotifCenterMealy::with_persisted_watermark(1_750_000_500_000, 7);
        // Historical HelloSnapshot record at or below watermark -> 0 permits!
        assert!(
            center
                .evaluate_notification_permit(0, 1_750_000_500_000, 7, false, false, false, false, true)
                .is_none()
        );
        // Focused conversation or non-unique target or broadcast -> 0 permits!
        assert!(
            center
                .evaluate_notification_permit(0, 1_750_000_500_001, 0, false, false, false, true, true)
                .is_none()
        );
        assert!(
            center
                .evaluate_notification_permit(0, 1_750_000_500_001, 0, false, false, false, false, false)
                .is_none()
        );
        assert!(
            center
                .evaluate_notification_permit(NOTIF_BROADCAST_KIND, 1_750_000_500_001, 0, false, false, false, false, true)
                .is_none()
        );
        // Fresh post-watermark targeted unfocused DM -> mints linear permit!
        let permit = center
            .evaluate_notification_permit(0, 1_750_000_500_000, 8, false, false, false, false, true)
            .expect("post-watermark DM must mint permit");
        assert_eq!(permit.consume(), 0);

        // 64 conversations x 8 messages/conversation bounded ring.
        for _ in 0..MAX_NOTIF_CONVERSATIONS {
            assert_eq!(center.on_append_conversation_message(true, 0), (false, 1));
            for cur in 1..MAX_NOTIF_MSGS_PER_CONV {
                assert_eq!(center.on_append_conversation_message(false, cur), (false, cur + 1));
            }
            assert_eq!(
                center.on_append_conversation_message(false, MAX_NOTIF_MSGS_PER_CONV),
                (true, MAX_NOTIF_MSGS_PER_CONV)
            );
        }
        assert!(center.needs_conversation_eviction());
        assert_eq!(
            center.total_buffered_messages(),
            MAX_NOTIF_CONVERSATIONS * MAX_NOTIF_MSGS_PER_CONV
        );
        center.on_evict_conversation(MAX_NOTIF_MSGS_PER_CONV);
        assert!(!center.needs_conversation_eviction());

        // Receipt & HLC semilattice monotonicity.
        let mut lat = VerifiedNotifReceiptSemilattice::new();
        assert_eq!(lat.join(NOTIF_RECEIPT_RECEIVED, 500, 2), (NOTIF_RECEIPT_RECEIVED, 500, 2));
        assert_eq!(lat.join(NOTIF_RECEIPT_SENT, 400, 9), (NOTIF_RECEIPT_RECEIVED, 500, 2));
        assert_eq!(lat.join(NOTIF_RECEIPT_READ, 500, 5), (NOTIF_RECEIPT_READ, 500, 5));
    }

    #[test]
    fn ipc_cap_and_apk_5lock_linear_permits_enforce_all_boundaries() {
        for perm in 0..TAURI_TOTAL_PERM_COUNT {
            let main_p = VerifiedIpcCapMachine::mint_window_cap_permit(false, perm);
            let vault_p = VerifiedIpcCapMachine::mint_window_cap_permit(true, perm);
            assert!(main_p.is_some() ^ vault_p.is_some());
            if let Some(p) = main_p {
                assert_eq!(p.consume(), (IPC_WINDOW_MAIN_SHELL, perm));
            }
            if let Some(p) = vault_p {
                assert_eq!(p.consume(), (IPC_WINDOW_VAULT_ADMIN, perm));
            }
        }
        assert!(VerifiedIpcCapMachine::mint_window_cap_permit(false, 99).is_none());

        let mut apk = VerifiedApk5LockMachine::with_installed_version(10);
        assert_eq!(apk.plan_candidate_version_slot(10, false, 0, 0), (false, false));
        for v in 11..=14u64 {
            assert_eq!(apk.plan_candidate_version_slot(v, false, 11, 0), (true, false));
            assert!(apk.record_witness_in_version(0, false));
        }
        assert_eq!(apk.tracked_versions(), 4);
        // 5th higher version evicts lowest tracked version (11) cleanly.
        assert_eq!(apk.plan_candidate_version_slot(15, false, 11, 1), (true, true));
        assert_eq!(apk.tracked_versions(), 4);

        // Missing any of the 5 locks -> None; all 5 satisfied -> Some(Apk5LockInstallPermit).
        assert!(apk.mint_install_permit(15, 1, true, 4, true, false, true, 40_960).is_none());
        assert!(apk.mint_install_permit(15, 2, false, 4, true, false, true, 40_960).is_none());
        assert!(apk.mint_install_permit(15, 2, true, 3, true, false, true, 40_960).is_none());
        assert!(apk.mint_install_permit(15, 2, true, 4, false, false, true, 40_960).is_none());
        assert!(apk.mint_install_permit(15, 2, true, 4, true, true, true, 40_960).is_none());
        assert!(apk.mint_install_permit(15, 2, true, 4, true, false, false, 40_960).is_none());
        let permit = apk
            .mint_install_permit(15, 2, true, 4, true, false, true, 40_960)
            .expect("all 5 locks hold");
        assert_eq!(permit.consume(), 15);
    }
}
