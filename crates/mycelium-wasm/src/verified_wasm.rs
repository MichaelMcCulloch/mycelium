// SPDX-License-Identifier: AGPL-3.0-or-later
#![cfg_attr(not(verus_keep_ghost), forbid(unsafe_code))]
#![allow(unexpected_cfgs, clippy::manual_range_contains, clippy::unnecessary_cast)]
//! Single-AST Verus-Verified Sandboxed Applet Host & Turn Fuel Mealy Machines (`mycelium-wasm`).
//!
//! Every constant, linear permit/witness, state machine, tariff formula, and admission gate in
//! this module compiles from a single shared AST under both Verus (`--crate-type=lib`) and
//! production `rustc`, with zero shadow ghost models.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
use vstd::prelude::verus as verus_ghost_block;

#[cfg(not(verus_keep_ghost))]
#[allow(unused_macros)]
macro_rules! verus_ghost_block {
    ($($tt:tt)*) => {};
}

#[cfg(verus_keep_ghost)]
#[allow(unused_macros)]
macro_rules! verus_proof_stmt {
    ($($tt:tt)*) => {
        proof! { $($tt)* }
    };
}

#[cfg(not(verus_keep_ghost))]
#[allow(unused_macros)]
macro_rules! verus_proof_stmt {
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

macro_rules! dual_enums {
    (
        $(
            $(#[$meta:meta])*
            $vis:vis enum $name:ident {
                $( $vname:ident $( ( $( $vty:ty ),* $(,)? ) )? ),* $(,)?
            }
        )*
    ) => {
        #[cfg(verus_keep_ghost)]
        verus_ghost_block! {
            $(
                $(#[$meta])*
                $vis enum $name {
                    $( $vname $( ( $( $vty ),* ) )?, )*
                }
            )*
        }
        $(
            #[cfg(not(verus_keep_ghost))]
            $(#[$meta])*
            $vis enum $name {
                $( $vname $( ( $( $vty ),* ) )?, )*
            }
        )*
    };
}

macro_rules! dual_linear_structs {
    (
        $(
            $(#[$meta:meta])*
            $vis:vis struct $name:ident {
                $( $(#[$fmeta:meta])* $fvis:vis $fname:ident : $fty:ty ),* $(,)?
            }
        )*
    ) => {
        #[cfg(verus_keep_ghost)]
        verus_ghost_block! {
            $(
                $(#[$meta])*
                $vis struct $name {
                    $( $(#[$fmeta])* $fvis $fname : $fty, )*
                }
            )*
        }
        $(
            #[cfg(not(verus_keep_ghost))]
            $(#[$meta])*
            $vis struct $name {
                $( $(#[$fmeta])* $fvis $fname : $fty, )*
            }
        )*
    };
}

macro_rules! dual_const_verified_spec {
    (
        $(
            $(#[$meta:meta])*
            [spec_fn = $spec_name:ident]
            $vis:vis const fn $name:ident ( $( $arg:ident : $arg_ty:ty ),* $(,)? ) -> ( $ret_name:ident : $ret_ty:ty )
                requires [ $($req:tt)* ]
                ensures [ $($ens:tt)+ ]
            $body:block
        )*
    ) => {
        #[cfg(verus_keep_ghost)]
        verus_ghost_block! {
            $(
                $vis open spec fn $spec_name ( $( $arg : $arg_ty ),* ) -> $ret_ty
                $body

                $(#[$meta])*
                #[verifier::when_used_as_spec($spec_name)]
                $vis const fn $name ( $( $arg : $arg_ty ),* ) -> ( $ret_name : $ret_ty )
                    requires $($req)* true,
                    ensures
                        $ret_name == $spec_name ( $( $arg ),* ),
                        $($ens)+
                $body
            )*
        }
        $(
            #[cfg(not(verus_keep_ghost))]
            $(#[$meta])*
            $vis const fn $name ( $( $arg : $arg_ty ),* ) -> $ret_ty
            $body
        )*
    };
}

macro_rules! dual_const_verified {
    (
        $(
            $(#[$meta:meta])*
            $vis:vis const fn $name:ident ( $( $arg:ident : $arg_ty:ty ),* $(,)? ) -> ( $ret_name:ident : $ret_ty:ty )
                requires [ $($req:tt)* ]
                ensures [ $($ens:tt)+ ]
            $body:block
        )*
    ) => {
        #[cfg(verus_keep_ghost)]
        verus_ghost_block! {
            $(
                $(#[$meta])*
                $vis const fn $name ( $( $arg : $arg_ty ),* ) -> ( $ret_name : $ret_ty )
                    requires $($req)* true,
                    ensures $($ens)+
                $body
            )*
        }
        $(
            #[cfg(not(verus_keep_ghost))]
            $(#[$meta])*
            $vis const fn $name ( $( $arg : $arg_ty ),* ) -> $ret_ty
            $body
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
                $vis const fn $name ( $( $arg : $arg_ty ),* ) -> ( $ret_name : $ret_ty )
                    requires $($req)* true,
                    ensures $($ens)+
                $body
            )*
        }
        $(
            #[cfg(not(verus_keep_ghost))]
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
                $vis:vis fn $name:ident ( $($args:tt)* ) -> ( $ret_name:ident : $ret_ty:ty )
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
                    $vis fn $name ( $($args)* ) -> ( $ret_name : $ret_ty )
                        requires $($req)* true,
                        ensures $($ens)+
                    $body
                )*
            }
        }
        #[cfg(not(verus_keep_ghost))]
        impl $ty {
            $(
                $(#[$meta])*
                $vis fn $name ( $($args)* ) -> $ret_ty
                $body
            )*
        }
    };
}

dual_consts! {
    /// Deterministic Wasm + host-call fuel budget per guest turn (`10,000,000`).
    pub const TURN_FUEL_BUDGET: u64 = 10_000_000;
    /// Minimum fuel deducted by any host import (`50` from `tariff_mem_copy(0)`).
    pub const MIN_HOST_CALL_TARIFF: u64 = 50;
    /// Maximum host calls that can succeed in a single turn (`10_000_000 / 50 = 200_000`).
    pub const MAX_HOST_CALLS_PER_TURN: u64 = 200_000;
    /// Hard capacity bound on precompiled applets retained in `AppletHost.registry`.
    pub const MAX_REGISTERED_APPLETS: usize = 64;
    /// Hard capacity bound on `VerifiedBlobHandle` entries attached to a guest turn.
    pub const MAX_APPLET_BLOB_HANDLES: usize = 32;
    /// Hard capacity bound on scoped gossip messages emitted in a single guest turn.
    pub const MAX_APPLET_PUBLISHED_GOSSIP: usize = 64;
    /// Hard capacity bound on declarative UI view-model diffs emitted in a single guest turn.
    pub const MAX_APPLET_UI_DIFFS: usize = 16;
    /// Maximum permitted declarative UI view-model diff payload size (`32 KiB`).
    pub const MAX_UI_VIEWMODEL_DIFF_BYTES: usize = 32_768;
    /// Maximum linear memory slice size permitted in a single host call (`4 MiB`).
    pub const MAX_HOST_IO_BYTES: usize = 4_194_304;
    /// Maximum UTF-8 selector length (relational attribute or gossip subtopic) per host call (`1 KiB`).
    pub const MAX_HOST_SELECTOR_BYTES: usize = 1_024;
    /// Maximum concurrent active applet instances permitted by the pooling allocator.
    pub const MAX_POOL_INSTANCES: u32 = 32;
    /// Minimum allowed guest linear memory per applet instance (`16 MiB`).
    pub const MIN_APPLET_MEMORY_MIB: u32 = 16;
    /// Maximum allowed guest linear memory per applet instance (`64 MiB`).
    pub const MAX_APPLET_MEMORY_MIB: u32 = 64;
    /// Maximum table slots per pooled instance.
    pub const MAX_TABLE_SLOTS: usize = 4_096;
    /// Demand-gated turn epoch ticker period (`10 ms`).
    pub const EPOCH_TICK_MS: u64 = 10;
    /// Epoch ticks per guest turn (`5 * 10 ms = 50 ms` deadline).
    pub const EPOCH_DEADLINE_TICKS: u64 = 5;
    /// Maximum wall-clock epoch deadline per guest turn (`50 ms`).
    pub const MAX_EPOCH_DEADLINE_MS: u64 = 50;
    /// Base fuel tariff for guest memory copy (`50`).
    pub const TARIFF_MEM_COPY_BASE: u64 = 50;
    /// Per-byte fuel tariff for guest memory copy (`2`).
    pub const TARIFF_MEM_COPY_PER_BYTE: u64 = 2;
    /// Base fuel tariff for host `BLAKE3` hashing (`200`).
    pub const TARIFF_BLAKE3_BASE: u64 = 200;
    /// Per-byte fuel tariff for host `BLAKE3` hashing (`6`).
    pub const TARIFF_BLAKE3_PER_BYTE: u64 = 6;
    /// Base fuel tariff for scoped 6NF relational attribute read (`500`).
    pub const TARIFF_REL_READ_BASE: u64 = 500;
    /// Per-JSON-node fuel tariff for scoped 6NF relational attribute read (`25`).
    pub const TARIFF_REL_READ_PER_NODE: u64 = 25;
    /// Base fuel tariff for scoped gossip publication (`300`).
    pub const TARIFF_GOSSIP_PUB_BASE: u64 = 300;
    /// Per-byte fuel tariff for scoped gossip publication (`4`).
    pub const TARIFF_GOSSIP_PUB_PER_BYTE: u64 = 4;
    /// Base fuel tariff for declarative UI view-model diff emission (`250`).
    pub const TARIFF_UI_DIFF_BASE: u64 = 250;
    /// Per-byte fuel tariff for declarative UI view-model diff emission (`4`).
    pub const TARIFF_UI_DIFF_PER_BYTE: u64 = 4;
}

dual_enums! {
    /// Classification of every host import step in the Zero-WASI `myc` linker.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum HostCallKind {
        MemCopyCheck,
        Blake3Hash,
        RelReadSelector,
        RelReadNodes,
        BaoReadVerified,
        GossipPublish,
        EmitUiDiff,
        EmitUiDiffOversizePenalty,
    }

    /// Deterministic rejection reason returned by [`VerifiedTurnFuelMachine`].
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum HostCallReject {
        HostCallLimitExceeded,
        IoSpanOutOfBounds,
        UiDiffTooLarge,
        UiDiffNotAllowed,
        ManifestOrCapDenied,
        GossipCapacityExceeded,
        UiDiffCapacityExceeded,
        FuelOverflow,
        OutOfFuel(u64, u64),
    }

    /// Deterministic bounded registry admission outcome returned by [`VerifiedAppletHostMachine`].
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum HostRegistrationDecision {
        InsertedNew,
        ReplacedExisting,
        EvictedOldestAndInserted,
    }
}

dual_linear_structs! {
    /// Move-only linear Law-III capability witness proving that an applet bundle passed
    /// Suite `0x01` signature verification, Bao Merkle root verification, keyed `.cwasm` AOT MAC
    /// verification, Zero-WASI import & manifest scanning, and `[16, 64]` MiB memory bounds.
    #[derive(Debug, PartialEq, Eq)]
    pub struct VerifiedAppletBundleWitness {
        memory_mib: u32,
    }

    /// Move-only linear Law-II fuel & I/O permit minted only after `VerifiedTurnFuelMachine`
    /// pre-deducts `tariff >= 50` fuel (`Φ' <= Φ - 50`) and verifies call-count & I/O bounds.
    #[derive(Debug, PartialEq, Eq)]
    pub struct HostCallIoPermit {
        call_kind: HostCallKind,
        tariff_charged: u64,
        authorized_io_bytes: usize,
    }

    /// Single-AST Verus-verified `AppletHost` registry & pooling capacity state machine.
    #[derive(Clone, Debug, PartialEq, Eq)]
    #[cfg_attr(not(verus_keep_ghost), derive(Default))]
    pub struct VerifiedAppletHostMachine {
        registered_applets: usize,
        active_instances: u32,
    }

    /// Single-AST Verus-verified per-turn fuel, call-count, and bounded collection Mealy machine.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct VerifiedTurnFuelMachine {
        remaining_fuel: u64,
        calls_used: u64,
        host_fuel_charged: u64,
        blob_handles_count: usize,
        published_gossip_count: usize,
        ui_diffs_count: usize,
        allow_ui_viewmodel_diff: bool,
    }
}

#[cfg(verus_keep_ghost)]
verus_ghost_block! {
    impl VerifiedAppletBundleWitness {
        pub closed spec fn memory_mib_spec(&self) -> u32 {
            self.memory_mib
        }

        pub closed spec fn wf(&self) -> bool {
            MIN_APPLET_MEMORY_MIB <= self.memory_mib && self.memory_mib <= MAX_APPLET_MEMORY_MIB
        }
    }

    impl HostCallIoPermit {
        pub closed spec fn call_kind_spec(&self) -> HostCallKind {
            self.call_kind
        }

        pub closed spec fn tariff_charged_spec(&self) -> u64 {
            self.tariff_charged
        }

        pub closed spec fn authorized_io_bytes_spec(&self) -> usize {
            self.authorized_io_bytes
        }

        pub closed spec fn wf(&self) -> bool {
            self.tariff_charged >= MIN_HOST_CALL_TARIFF
                && self.authorized_io_bytes <= MAX_HOST_IO_BYTES
                && (self.call_kind != HostCallKind::EmitUiDiff
                    || self.authorized_io_bytes <= MAX_UI_VIEWMODEL_DIFF_BYTES)
        }
    }

    impl VerifiedAppletHostMachine {
        pub closed spec fn registered_applets_spec(&self) -> usize {
            self.registered_applets
        }

        pub closed spec fn active_instances_spec(&self) -> u32 {
            self.active_instances
        }

        pub closed spec fn wf(&self) -> bool {
            self.registered_applets <= MAX_REGISTERED_APPLETS
                && self.active_instances <= MAX_POOL_INSTANCES
        }
    }

    impl VerifiedTurnFuelMachine {
        pub closed spec fn remaining_fuel_spec(&self) -> u64 {
            self.remaining_fuel
        }

        pub closed spec fn calls_used_spec(&self) -> u64 {
            self.calls_used
        }

        pub closed spec fn host_fuel_charged_spec(&self) -> u64 {
            self.host_fuel_charged
        }

        pub closed spec fn blob_handles_count_spec(&self) -> usize {
            self.blob_handles_count
        }

        pub closed spec fn published_gossip_count_spec(&self) -> usize {
            self.published_gossip_count
        }

        pub closed spec fn ui_diffs_count_spec(&self) -> usize {
            self.ui_diffs_count
        }

        pub closed spec fn allow_ui_viewmodel_diff_spec(&self) -> bool {
            self.allow_ui_viewmodel_diff
        }

        pub closed spec fn wf(&self) -> bool {
            &&& self.remaining_fuel <= TURN_FUEL_BUDGET
            &&& self.calls_used <= MAX_HOST_CALLS_PER_TURN
            &&& self.host_fuel_charged <= TURN_FUEL_BUDGET
            &&& (self.remaining_fuel as nat) + (self.host_fuel_charged as nat) <= (TURN_FUEL_BUDGET as nat)
            &&& (self.calls_used as nat) * (MIN_HOST_CALL_TARIFF as nat) <= (self.host_fuel_charged as nat)
            &&& self.blob_handles_count <= MAX_APPLET_BLOB_HANDLES
            &&& self.published_gossip_count <= MAX_APPLET_PUBLISHED_GOSSIP
            &&& self.ui_diffs_count <= MAX_APPLET_UI_DIFFS
        }
    }
}

dual_const_verified_spec! {
    /// Overflow-safe linear host-call fuel tariff (`base + count * per_unit`).
    #[cfg_attr(verus_keep_ghost, verifier::nonlinear)]
    #[inline]
    #[must_use]
    [spec_fn = spec_linear_tariff_opt_kernel]
    pub const fn linear_tariff_opt_kernel(count: u64, per_unit: u64, base: u64) -> (out: Option<u64>)
        requires []
        ensures [
            match out {
                Some(total) => (count as nat) * (per_unit as nat) + (base as nat) <= (u64::MAX as nat)
                    && (total as nat) == (count as nat) * (per_unit as nat) + (base as nat)
                    && total >= base,
                None => (count as nat) * (per_unit as nat) + (base as nat) > (u64::MAX as nat),
            },
        ]
    {
        if per_unit != 0 && count > u64::MAX / per_unit {
            None
        } else {
            let scaled = (count * per_unit) as u64;
            if scaled > (u64::MAX - base) as u64 {
                None
            } else {
                Some((scaled + base) as u64)
            }
        }
    }

    /// Verified pre-execution fuel tariff for guest linear memory reads/writes (`50 + 2 * len`).
    #[inline]
    #[must_use]
    [spec_fn = spec_tariff_mem_copy_opt_kernel]
    pub const fn tariff_mem_copy_opt_kernel(len: u64) -> (out: Option<u64>)
        requires []
        ensures [
            match out {
                Some(total) => total >= MIN_HOST_CALL_TARIFF
                    && (total as nat) == (TARIFF_MEM_COPY_BASE as nat) + (len as nat) * (TARIFF_MEM_COPY_PER_BYTE as nat),
                None => (len as nat) * (TARIFF_MEM_COPY_PER_BYTE as nat) + (TARIFF_MEM_COPY_BASE as nat) > (u64::MAX as nat),
            },
        ]
    {
        linear_tariff_opt_kernel(len, TARIFF_MEM_COPY_PER_BYTE, TARIFF_MEM_COPY_BASE)
    }

    /// Verified pre-execution fuel tariff for host `BLAKE3` hashing (`200 + 6 * len`).
    #[inline]
    #[must_use]
    [spec_fn = spec_tariff_blake3_opt_kernel]
    pub const fn tariff_blake3_opt_kernel(len: u64) -> (out: Option<u64>)
        requires []
        ensures [
            match out {
                Some(total) => total >= MIN_HOST_CALL_TARIFF
                    && (total as nat) == (TARIFF_BLAKE3_BASE as nat) + (len as nat) * (TARIFF_BLAKE3_PER_BYTE as nat),
                None => (len as nat) * (TARIFF_BLAKE3_PER_BYTE as nat) + (TARIFF_BLAKE3_BASE as nat) > (u64::MAX as nat),
            },
        ]
    {
        linear_tariff_opt_kernel(len, TARIFF_BLAKE3_PER_BYTE, TARIFF_BLAKE3_BASE)
    }

    /// Verified pre-execution fuel tariff for scoped 6NF relational attribute reads (`500 + 25 * nodes`).
    #[inline]
    #[must_use]
    [spec_fn = spec_tariff_rel_read_opt_kernel]
    pub const fn tariff_rel_read_opt_kernel(nodes: u64) -> (out: Option<u64>)
        requires []
        ensures [
            match out {
                Some(total) => total >= MIN_HOST_CALL_TARIFF
                    && (total as nat) == (TARIFF_REL_READ_BASE as nat) + (nodes as nat) * (TARIFF_REL_READ_PER_NODE as nat),
                None => (nodes as nat) * (TARIFF_REL_READ_PER_NODE as nat) + (TARIFF_REL_READ_BASE as nat) > (u64::MAX as nat),
            },
        ]
    {
        linear_tariff_opt_kernel(nodes, TARIFF_REL_READ_PER_NODE, TARIFF_REL_READ_BASE)
    }

    /// Verified pre-execution fuel tariff for scoped gossip publication (`300 + 4 * len`).
    #[inline]
    #[must_use]
    [spec_fn = spec_tariff_gossip_pub_opt_kernel]
    pub const fn tariff_gossip_pub_opt_kernel(len: u64) -> (out: Option<u64>)
        requires []
        ensures [
            match out {
                Some(total) => total >= MIN_HOST_CALL_TARIFF
                    && (total as nat) == (TARIFF_GOSSIP_PUB_BASE as nat) + (len as nat) * (TARIFF_GOSSIP_PUB_PER_BYTE as nat),
                None => (len as nat) * (TARIFF_GOSSIP_PUB_PER_BYTE as nat) + (TARIFF_GOSSIP_PUB_BASE as nat) > (u64::MAX as nat),
            },
        ]
    {
        linear_tariff_opt_kernel(len, TARIFF_GOSSIP_PUB_PER_BYTE, TARIFF_GOSSIP_PUB_BASE)
    }

    /// Verified pre-execution fuel tariff for declarative UI view-model diff emission (`250 + 4 * len`).
    #[inline]
    #[must_use]
    [spec_fn = spec_tariff_ui_diff_opt_kernel]
    pub const fn tariff_ui_diff_opt_kernel(len: u64) -> (out: Option<u64>)
        requires []
        ensures [
            match out {
                Some(total) => total >= MIN_HOST_CALL_TARIFF
                    && (total as nat) == (TARIFF_UI_DIFF_BASE as nat) + (len as nat) * (TARIFF_UI_DIFF_PER_BYTE as nat),
                None => (len as nat) * (TARIFF_UI_DIFF_PER_BYTE as nat) + (TARIFF_UI_DIFF_BASE as nat) > (u64::MAX as nat),
            },
        ]
    {
        linear_tariff_opt_kernel(len, TARIFF_UI_DIFF_PER_BYTE, TARIFF_UI_DIFF_BASE)
    }
}

dual_const_verified! {

    /// Pre-execution fuel deduction (`None` when `current_fuel < tariff`).
    #[inline]
    #[must_use]
    pub const fn deduct_caller_fuel_opt_kernel(current_fuel: u64, tariff: u64) -> (out: Option<u64>)
        requires []
        ensures [
            match out {
                Some(rem) => current_fuel >= tariff && rem == current_fuel - tariff,
                None => current_fuel < tariff,
            },
        ]
    {
        if current_fuel >= tariff {
            Some(current_fuel - tariff)
        } else {
            None
        }
    }

    /// Checks whether `memory_mib` is within `[16, 64]` MiB.
    #[inline]
    #[must_use]
    pub const fn is_valid_memory_mib_kernel(memory_mib: u32) -> (valid: bool)
        requires []
        ensures [valid == (MIN_APPLET_MEMORY_MIB <= memory_mib && memory_mib <= MAX_APPLET_MEMORY_MIB)]
    {
        memory_mib >= MIN_APPLET_MEMORY_MIB && memory_mib <= MAX_APPLET_MEMORY_MIB
    }

    /// Validates Wasmtime pooling allocator resource bounds.
    #[inline]
    #[must_use]
    pub const fn is_valid_pool_params_kernel(
        active_instances: u32,
        memory_limit_mib: u32,
        table_slots: usize,
        epoch_deadline_ms: u64,
    ) -> (valid: bool)
        requires []
        ensures [
            valid == (active_instances <= MAX_POOL_INSTANCES
                && MIN_APPLET_MEMORY_MIB <= memory_limit_mib
                && memory_limit_mib <= MAX_APPLET_MEMORY_MIB
                && table_slots <= MAX_TABLE_SLOTS
                && epoch_deadline_ms <= MAX_EPOCH_DEADLINE_MS),
        ]
    {
        active_instances <= MAX_POOL_INSTANCES
            && memory_limit_mib >= MIN_APPLET_MEMORY_MIB
            && memory_limit_mib <= MAX_APPLET_MEMORY_MIB
            && table_slots <= MAX_TABLE_SLOTS
            && epoch_deadline_ms <= MAX_EPOCH_DEADLINE_MS
    }

    /// Admits one pooled instance slot if `active_instances < MAX_POOL_INSTANCES` (`32`).
    #[inline]
    #[must_use]
    pub const fn admit_pool_slot_kernel(active_instances: u32) -> (next: Option<u32>)
        requires []
        ensures [
            match next {
                Some(n) => active_instances < MAX_POOL_INSTANCES
                    && n == active_instances + 1
                    && n <= MAX_POOL_INSTANCES,
                None => active_instances >= MAX_POOL_INSTANCES,
            },
        ]
    {
        if active_instances < MAX_POOL_INSTANCES {
            Some(active_instances + 1)
        } else {
            None
        }
    }

    /// Suite `0x01` signature + Bao root + Zero-WASI admission gate.
    #[inline]
    #[must_use]
    pub const fn package_gate_passes_kernel(
        suite01_sig_verified: bool,
        bao_root_verified: bool,
        requests_wasi_ambient_authority: bool,
    ) -> (passed: bool)
        requires []
        ensures [passed == (suite01_sig_verified && bao_root_verified && !requests_wasi_ambient_authority)]
    {
        suite01_sig_verified && bao_root_verified && !requests_wasi_ambient_authority
    }

    /// Sandboxed host-call capability & revocation gate.
    #[inline]
    #[must_use]
    pub const fn scoped_host_call_authorized_kernel(
        manifest_permits_call: bool,
        cap_chain_authorized_at_epoch: bool,
        has_required_right: bool,
    ) -> (allowed: bool)
        requires []
        ensures [
            allowed == (manifest_permits_call && cap_chain_authorized_at_epoch && has_required_right),
            !allowed || manifest_permits_call,
            !allowed || cap_chain_authorized_at_epoch,
            !allowed || has_required_right,
        ]
    {
        manifest_permits_call && cap_chain_authorized_at_epoch && has_required_right
    }

    /// Enforces `<= 32 KiB` declarative UI view-model diff size ceiling.
    #[inline]
    #[must_use]
    pub const fn ui_diff_len_within_limit(len: usize) -> (ok: bool)
        requires []
        ensures [ok == (len <= MAX_UI_VIEWMODEL_DIFF_BYTES)]
    {
        len <= MAX_UI_VIEWMODEL_DIFF_BYTES
    }

    /// Enforces bounded guest linear memory host I/O slice sizes (`<= max_len <= 4 MiB`).
    #[inline]
    #[must_use]
    pub const fn host_io_span_within_limit(len: usize, max_len: usize) -> (ok: bool)
        requires []
        ensures [ok == (len <= max_len && max_len <= MAX_HOST_IO_BYTES)]
    {
        len <= max_len && max_len <= MAX_HOST_IO_BYTES
    }
}

dual_verified! {
    /// Overflow-safe checked sum of two `Option<u64>` tariff components.
    #[inline]
    #[must_use]
    pub fn checked_add_tariff_opt_kernel(a: Option<u64>, b: Option<u64>) -> (out: Option<u64>)
        requires []
        ensures [
            match (a, b, out) {
                (Some(va), Some(vb), Some(sum)) => (va as nat) + (vb as nat) <= (u64::MAX as nat)
                    && (sum as nat) == (va as nat) + (vb as nat)
                    && sum >= va
                    && sum >= vb,
                (Some(va), Some(vb), None) => (va as nat) + (vb as nat) > (u64::MAX as nat),
                _ => out is None,
            },
        ]
    {
        match (a, b) {
            (Some(va), Some(vb)) => {
                if va > u64::MAX - vb {
                    None
                } else {
                    Some(va + vb)
                }
            }
            _ => None,
        }
    }

    /// Unified verified pre-execution tariff schedule across all [`HostCallKind`] operations.
    ///
    /// Guarantees every admitted host call deducts at least [`MIN_HOST_CALL_TARIFF`] (`50` fuel).
    #[inline]
    #[must_use]
    pub fn compute_host_call_tariff_kernel(
        call_kind: HostCallKind,
        io_bytes: usize,
        aux_units: u64,
    ) -> (out: Option<u64>)
        requires []
        ensures [
            match out {
                Some(t) => t >= MIN_HOST_CALL_TARIFF,
                None => true,
            },
        ]
    {
        let io_u64 = io_bytes as u64;
        match call_kind {
            HostCallKind::MemCopyCheck | HostCallKind::RelReadSelector => {
                tariff_mem_copy_opt_kernel(io_u64)
            }
            HostCallKind::Blake3Hash => checked_add_tariff_opt_kernel(
                tariff_mem_copy_opt_kernel(io_u64),
                tariff_blake3_opt_kernel(io_u64),
            ),
            HostCallKind::RelReadNodes => tariff_rel_read_opt_kernel(aux_units),
            HostCallKind::BaoReadVerified => {
                if io_u64 > u64::MAX - 32 {
                    None
                } else {
                    checked_add_tariff_opt_kernel(
                        tariff_mem_copy_opt_kernel(32 + io_u64),
                        tariff_blake3_opt_kernel(io_u64),
                    )
                }
            }
            HostCallKind::GossipPublish => {
                if io_u64 > u64::MAX - aux_units {
                    None
                } else {
                    checked_add_tariff_opt_kernel(
                        tariff_mem_copy_opt_kernel(aux_units + io_u64),
                        tariff_gossip_pub_opt_kernel(io_u64),
                    )
                }
            }
            HostCallKind::EmitUiDiff => checked_add_tariff_opt_kernel(
                tariff_mem_copy_opt_kernel(io_u64),
                tariff_ui_diff_opt_kernel(io_u64),
            ),
            HostCallKind::EmitUiDiffOversizePenalty => tariff_ui_diff_opt_kernel(0),
        }
    }

    /// Law-III cryptographic & capability admission gate minting a linear [`VerifiedAppletBundleWitness`].
    ///
    /// A witness can ONLY be constructed when Suite `0x01` composite signature verification,
    /// `bao-tree` Merkle root verification, keyed `.cwasm` AOT MAC verification, Zero-WASI
    /// import/manifest scanning, non-empty manifest metadata, and `[16, 64]` MiB memory bounds all pass.
    #[inline]
    #[must_use]
    pub fn admit_applet_package_kernel(
        suite01_sig_verified: bool,
        bao_root_verified: bool,
        aot_mac_valid: bool,
        requests_wasi_ambient_authority: bool,
        manifest_metadata_valid: bool,
        memory_mib: u32,
    ) -> (out: Option<VerifiedAppletBundleWitness>)
        requires []
        ensures [
            out is Some <==> (
                suite01_sig_verified
                && bao_root_verified
                && aot_mac_valid
                && !requests_wasi_ambient_authority
                && manifest_metadata_valid
                && MIN_APPLET_MEMORY_MIB <= memory_mib
                && memory_mib <= MAX_APPLET_MEMORY_MIB
            ),
            match out {
                Some(w) => w.wf() && w.memory_mib_spec() == memory_mib,
                None => true,
            },
        ]
    {
        if package_gate_passes_kernel(
            suite01_sig_verified,
            bao_root_verified,
            requests_wasi_ambient_authority,
        ) && aot_mac_valid
            && manifest_metadata_valid
            && is_valid_memory_mib_kernel(memory_mib)
        {
            Some(VerifiedAppletBundleWitness { memory_mib })
        } else {
            None
        }
    }
}

dual_impl_verified! {
    impl VerifiedAppletBundleWitness {
        /// Return the verified guest linear memory ceiling (`[16, 64]` MiB) carried by this witness.
        #[inline]
        #[must_use]
        pub fn memory_mib(&self) -> (m: u32)
            requires [self.wf(),]
            ensures [
                m == self.memory_mib_spec(),
                MIN_APPLET_MEMORY_MIB <= m && m <= MAX_APPLET_MEMORY_MIB,
            ]
        {
            self.memory_mib
        }
    }
}

dual_impl_verified! {
    impl HostCallIoPermit {
        /// Return the [`HostCallKind`] authorized by this permit.
        #[inline]
        #[must_use]
        pub fn call_kind(&self) -> (k: HostCallKind)
            requires []
            ensures [k == self.call_kind_spec()]
        {
            self.call_kind
        }

        /// Return the pre-deducted fuel tariff (`>= 50`) recorded on this permit.
        #[inline]
        #[must_use]
        pub fn tariff_charged(&self) -> (t: u64)
            requires [self.wf(),]
            ensures [
                t == self.tariff_charged_spec(),
                t >= MIN_HOST_CALL_TARIFF,
            ]
        {
            self.tariff_charged
        }

        /// Return the verified guest I/O byte span authorized by this permit (`<= 4 MiB`).
        #[inline]
        #[must_use]
        pub fn authorized_io_bytes(&self) -> (n: usize)
            requires [self.wf(),]
            ensures [
                n == self.authorized_io_bytes_spec(),
                n <= MAX_HOST_IO_BYTES,
            ]
        {
            self.authorized_io_bytes
        }
    }
}

dual_impl_verified! {
    impl VerifiedAppletHostMachine {
        /// Construct a quiescent [`VerifiedAppletHostMachine`] with `0` registered applets and `0` active instances.
        #[inline]
        #[must_use]
        pub fn new() -> (s: Self)
            requires []
            ensures [
                s.wf(),
                s.registered_applets_spec() == 0,
                s.active_instances_spec() == 0,
            ]
        {
            Self {
                registered_applets: 0,
                active_instances: 0,
            }
        }

        /// Runtime invariant check matching Verus `wf(&self)`.
        #[inline]
        #[must_use]
        pub fn is_wf(&self) -> (ok: bool)
            requires []
            ensures [ok == self.wf()]
        {
            self.registered_applets <= MAX_REGISTERED_APPLETS
                && self.active_instances <= MAX_POOL_INSTANCES
        }

        /// Return the current bounded count of precompiled applets (`0..=64`).
        #[inline]
        #[must_use]
        pub fn registered_applets(&self) -> (n: usize)
            requires [self.wf(),]
            ensures [
                n == self.registered_applets_spec(),
                n <= MAX_REGISTERED_APPLETS,
            ]
        {
            self.registered_applets
        }

        /// Return the current active pooled instance count (`0..=32`).
        #[inline]
        #[must_use]
        pub fn active_instances(&self) -> (n: u32)
            requires [self.wf(),]
            ensures [
                n == self.active_instances_spec(),
                n <= MAX_POOL_INSTANCES,
            ]
        {
            self.active_instances
        }

        /// Consume a Law-III [`VerifiedAppletBundleWitness`] to admit or rotate a registry slot,
        /// strictly preserving `registered_applets <= MAX_REGISTERED_APPLETS` (`64`).
        #[inline]
        pub fn register_applet(
            &mut self,
            already_registered: bool,
            witness: VerifiedAppletBundleWitness,
        ) -> (decision: HostRegistrationDecision)
            requires [
                old(self).wf(),
                witness.wf(),
            ]
            ensures [
                final(self).wf(),
                final(self).active_instances_spec() == old(self).active_instances_spec(),
                already_registered ==> (
                    decision == HostRegistrationDecision::ReplacedExisting
                    && final(self).registered_applets_spec() == old(self).registered_applets_spec()
                ),
                (!already_registered && old(self).registered_applets_spec() < MAX_REGISTERED_APPLETS) ==> (
                    decision == HostRegistrationDecision::InsertedNew
                    && final(self).registered_applets_spec() == old(self).registered_applets_spec() + 1
                ),
                (!already_registered && old(self).registered_applets_spec() == MAX_REGISTERED_APPLETS) ==> (
                    decision == HostRegistrationDecision::EvictedOldestAndInserted
                    && final(self).registered_applets_spec() == MAX_REGISTERED_APPLETS
                ),
            ]
        {
            let _verified_mem = witness.memory_mib;
            if already_registered {
                HostRegistrationDecision::ReplacedExisting
            } else if self.registered_applets < MAX_REGISTERED_APPLETS {
                self.registered_applets += 1;
                HostRegistrationDecision::InsertedNew
            } else {
                HostRegistrationDecision::EvictedOldestAndInserted
            }
        }

        /// Validate AOT MAC integrity, `[16, 64]` MiB memory bounds, and `blob_handles <= 32`
        /// before instantiating a guest turn.
        #[inline]
        #[must_use]
        pub fn admit_turn_invocation(
            &self,
            aot_mac_valid: bool,
            memory_mib: u32,
            blob_handles_len: usize,
        ) -> (ok: bool)
            requires [self.wf(),]
            ensures [
                ok == (
                    aot_mac_valid
                    && MIN_APPLET_MEMORY_MIB <= memory_mib
                    && memory_mib <= MAX_APPLET_MEMORY_MIB
                    && blob_handles_len <= MAX_APPLET_BLOB_HANDLES
                ),
            ]
        {
            aot_mac_valid
                && is_valid_pool_params_kernel(
                    self.active_instances,
                    memory_mib,
                    MAX_TABLE_SLOTS,
                    MAX_EPOCH_DEADLINE_MS,
                )
                && blob_handles_len <= MAX_APPLET_BLOB_HANDLES
        }
    }
}

dual_impl_verified! {
    impl VerifiedTurnFuelMachine {
        /// Initialize a verified per-turn Mealy machine at `Φ_0 = TURN_FUEL_BUDGET` (`10,000,000`),
        /// failing closed if `blob_handles_count > MAX_APPLET_BLOB_HANDLES` (`32`).
        #[inline]
        #[must_use]
        pub fn try_new(
            blob_handles_count: usize,
            allow_ui_viewmodel_diff: bool,
        ) -> (out: Option<Self>)
            requires []
            ensures [
                out is Some <==> blob_handles_count <= MAX_APPLET_BLOB_HANDLES,
                match out {
                    Some(s) => s.wf()
                        && s.remaining_fuel_spec() == TURN_FUEL_BUDGET
                        && s.calls_used_spec() == 0
                        && s.host_fuel_charged_spec() == 0
                        && s.blob_handles_count_spec() == blob_handles_count
                        && s.published_gossip_count_spec() == 0
                        && s.ui_diffs_count_spec() == 0
                        && s.allow_ui_viewmodel_diff_spec() == allow_ui_viewmodel_diff,
                    None => true,
                },
            ]
        {
            if blob_handles_count > MAX_APPLET_BLOB_HANDLES {
                None
            } else {
                Some(Self {
                    remaining_fuel: TURN_FUEL_BUDGET,
                    calls_used: 0,
                    host_fuel_charged: 0,
                    blob_handles_count,
                    published_gossip_count: 0,
                    ui_diffs_count: 0,
                    allow_ui_viewmodel_diff,
                })
            }
        }

        /// Runtime invariant check matching Verus `wf(&self)`.
        #[cfg_attr(verus_keep_ghost, verifier::nonlinear)]
        #[inline]
        #[must_use]
        pub fn is_wf(&self) -> (ok: bool)
            requires []
            ensures [ok == self.wf()]
        {
            self.remaining_fuel <= TURN_FUEL_BUDGET
                && self.calls_used <= MAX_HOST_CALLS_PER_TURN
                && self.host_fuel_charged <= TURN_FUEL_BUDGET
                && self.remaining_fuel <= TURN_FUEL_BUDGET - self.host_fuel_charged
                && self.calls_used <= self.host_fuel_charged / MIN_HOST_CALL_TARIFF
                && self.blob_handles_count <= MAX_APPLET_BLOB_HANDLES
                && self.published_gossip_count <= MAX_APPLET_PUBLISHED_GOSSIP
                && self.ui_diffs_count <= MAX_APPLET_UI_DIFFS
        }

        /// Current remaining fuel potential `Φ <= 10,000,000`.
        #[inline]
        #[must_use]
        pub fn remaining_fuel(&self) -> (f: u64)
            requires [self.wf(),]
            ensures [
                f == self.remaining_fuel_spec(),
                f <= TURN_FUEL_BUDGET,
            ]
        {
            self.remaining_fuel
        }

        /// Total host calls executed so far in this turn (`0..=200,000`).
        #[inline]
        #[must_use]
        pub fn calls_used(&self) -> (c: u64)
            requires [self.wf(),]
            ensures [
                c == self.calls_used_spec(),
                c <= MAX_HOST_CALLS_PER_TURN,
            ]
        {
            self.calls_used
        }

        /// Cumulative fuel pre-deducted by host calls in this turn (`0..=10,000,000`).
        #[inline]
        #[must_use]
        pub fn host_fuel_charged(&self) -> (f: u64)
            requires [self.wf(),]
            ensures [
                f == self.host_fuel_charged_spec(),
                f <= TURN_FUEL_BUDGET,
            ]
        {
            self.host_fuel_charged
        }

        /// Number of scoped gossip messages emitted so far in this turn (`0..=64`).
        #[inline]
        #[must_use]
        pub fn published_gossip_count(&self) -> (n: usize)
            requires [self.wf(),]
            ensures [
                n == self.published_gossip_count_spec(),
                n <= MAX_APPLET_PUBLISHED_GOSSIP,
            ]
        {
            self.published_gossip_count
        }

        /// Number of declarative UI view-model diffs emitted so far in this turn (`0..=16`).
        #[inline]
        #[must_use]
        pub fn ui_diffs_count(&self) -> (n: usize)
            requires [self.wf(),]
            ensures [
                n == self.ui_diffs_count_spec(),
                n <= MAX_APPLET_UI_DIFFS,
            ]
        {
            self.ui_diffs_count
        }

        /// Law-II passivity transition: synchronizes Wasm opcode fuel, enforces bounded I/O and
        /// `calls_used < 200,000`, pre-deducts `tariff >= 50` (`Φ' <= Φ - 50`), checks manifest
        /// scope permission & side-effect caps, and mints a move-only linear [`HostCallIoPermit`].
        #[inline]
        pub fn step_host_call(
            &mut self,
            wasm_caller_fuel: u64,
            call_kind: HostCallKind,
            io_bytes: usize,
            aux_units: u64,
            manifest_scope_permitted: bool,
        ) -> (res: Result<HostCallIoPermit, HostCallReject>)
            requires [old(self).wf(),]
            ensures [
                final(self).wf(),
                final(self).remaining_fuel_spec() <= old(self).remaining_fuel_spec(),
                match res {
                    Ok(permit) => {
                        &&& permit.wf()
                        &&& permit.call_kind_spec() == call_kind
                        &&& permit.authorized_io_bytes_spec() == io_bytes
                        &&& permit.tariff_charged_spec() >= MIN_HOST_CALL_TARIFF
                        &&& old(self).calls_used_spec() < MAX_HOST_CALLS_PER_TURN
                        &&& final(self).calls_used_spec() == old(self).calls_used_spec() + 1
                        &&& (final(self).remaining_fuel_spec() as nat) + (permit.tariff_charged_spec() as nat)
                            <= (old(self).remaining_fuel_spec() as nat)
                        &&& manifest_scope_permitted
                        &&& (call_kind != HostCallKind::EmitUiDiff || final(self).allow_ui_viewmodel_diff_spec())
                        &&& (call_kind != HostCallKind::GossipPublish
                            || final(self).published_gossip_count_spec() < MAX_APPLET_PUBLISHED_GOSSIP)
                        &&& (call_kind != HostCallKind::EmitUiDiff
                            || final(self).ui_diffs_count_spec() < MAX_APPLET_UI_DIFFS)
                    }
                    Err(_) => true,
                },
            ]
        {
            if wasm_caller_fuel < self.remaining_fuel {
                self.remaining_fuel = wasm_caller_fuel;
            }

            match call_kind {
                HostCallKind::EmitUiDiff => {
                    if !ui_diff_len_within_limit(io_bytes) {
                        return Err(HostCallReject::UiDiffTooLarge);
                    }
                }
                HostCallKind::RelReadSelector => {
                    if !host_io_span_within_limit(io_bytes, MAX_HOST_SELECTOR_BYTES) {
                        return Err(HostCallReject::IoSpanOutOfBounds);
                    }
                }
                HostCallKind::GossipPublish => {
                    if aux_units > (MAX_HOST_SELECTOR_BYTES as u64)
                        || !host_io_span_within_limit(io_bytes, MAX_HOST_IO_BYTES)
                    {
                        return Err(HostCallReject::IoSpanOutOfBounds);
                    }
                }
                _ => {
                    if !host_io_span_within_limit(io_bytes, MAX_HOST_IO_BYTES) {
                        return Err(HostCallReject::IoSpanOutOfBounds);
                    }
                }
            }

            if self.calls_used >= MAX_HOST_CALLS_PER_TURN {
                return Err(HostCallReject::HostCallLimitExceeded);
            }

            let tariff = match compute_host_call_tariff_kernel(call_kind, io_bytes, aux_units) {
                Some(t) => t,
                None => return Err(HostCallReject::FuelOverflow),
            };

            let next_fuel = match deduct_caller_fuel_opt_kernel(self.remaining_fuel, tariff) {
                Some(rem) => rem,
                None => return Err(HostCallReject::OutOfFuel(self.remaining_fuel, tariff)),
            };

            verus_proof_stmt! {
                lemma_turn_fuel_step_preserves_invariant(
                    self.remaining_fuel,
                    self.calls_used,
                    self.host_fuel_charged,
                    tariff,
                );
            }

            self.remaining_fuel = next_fuel;
            self.calls_used += 1;
            self.host_fuel_charged += tariff;

            if matches!(call_kind, HostCallKind::EmitUiDiff) && !self.allow_ui_viewmodel_diff {
                return Err(HostCallReject::UiDiffNotAllowed);
            }
            if !manifest_scope_permitted {
                return Err(HostCallReject::ManifestOrCapDenied);
            }
            if matches!(call_kind, HostCallKind::GossipPublish)
                && self.published_gossip_count >= MAX_APPLET_PUBLISHED_GOSSIP
            {
                return Err(HostCallReject::GossipCapacityExceeded);
            }
            if matches!(call_kind, HostCallKind::EmitUiDiff)
                && self.ui_diffs_count >= MAX_APPLET_UI_DIFFS
            {
                return Err(HostCallReject::UiDiffCapacityExceeded);
            }

            Ok(HostCallIoPermit {
                call_kind,
                tariff_charged: tariff,
                authorized_io_bytes: io_bytes,
            })
        }

        /// Consume a move-only linear [`HostCallIoPermit`] right before committing the host I/O
        /// or side-effect append, enforcing capability authorization and bounded output vectors.
        #[inline]
        pub fn commit_io_permit(
            &mut self,
            permit: HostCallIoPermit,
            manifest_permits_call: bool,
            cap_chain_authorized_at_epoch: bool,
            has_required_right: bool,
        ) -> (res: Result<usize, HostCallReject>)
            requires [
                old(self).wf(),
                permit.wf(),
            ]
            ensures [
                final(self).wf(),
                final(self).remaining_fuel_spec() == old(self).remaining_fuel_spec(),
                final(self).calls_used_spec() == old(self).calls_used_spec(),
                match res {
                    Ok(io_len) => {
                        &&& io_len == permit.authorized_io_bytes_spec()
                        &&& io_len <= MAX_HOST_IO_BYTES
                        &&& manifest_permits_call
                        &&& cap_chain_authorized_at_epoch
                        &&& has_required_right
                        &&& (permit.call_kind_spec() == HostCallKind::GossipPublish
                            ==> final(self).published_gossip_count_spec() == old(self).published_gossip_count_spec() + 1)
                        &&& (permit.call_kind_spec() == HostCallKind::EmitUiDiff
                            ==> (final(self).allow_ui_viewmodel_diff_spec()
                                && final(self).ui_diffs_count_spec() == old(self).ui_diffs_count_spec() + 1))
                    }
                    Err(_) => {
                        &&& final(self).published_gossip_count_spec() == old(self).published_gossip_count_spec()
                        &&& final(self).ui_diffs_count_spec() == old(self).ui_diffs_count_spec()
                    }
                },
            ]
        {
            if matches!(permit.call_kind, HostCallKind::EmitUiDiff) && !self.allow_ui_viewmodel_diff {
                return Err(HostCallReject::UiDiffNotAllowed);
            }
            if !scoped_host_call_authorized_kernel(
                manifest_permits_call,
                cap_chain_authorized_at_epoch,
                has_required_right,
            ) {
                return Err(HostCallReject::ManifestOrCapDenied);
            }
            match permit.call_kind {
                HostCallKind::GossipPublish => {
                    if self.published_gossip_count >= MAX_APPLET_PUBLISHED_GOSSIP {
                        return Err(HostCallReject::GossipCapacityExceeded);
                    }
                    self.published_gossip_count += 1;
                }
                HostCallKind::EmitUiDiff => {
                    if self.ui_diffs_count >= MAX_APPLET_UI_DIFFS {
                        return Err(HostCallReject::UiDiffCapacityExceeded);
                    }
                    self.ui_diffs_count += 1;
                }
                _ => {}
            }
            Ok(permit.authorized_io_bytes)
        }
    }
}

#[cfg(verus_keep_ghost)]
verus! {

proof fn lemma_turn_fuel_step_preserves_invariant(
    rem: u64,
    calls: u64,
    charged: u64,
    tariff: u64,
)
    requires
        rem <= TURN_FUEL_BUDGET,
        calls < MAX_HOST_CALLS_PER_TURN,
        charged <= TURN_FUEL_BUDGET,
        (rem as nat) + (charged as nat) <= (TURN_FUEL_BUDGET as nat),
        (calls as nat) * (MIN_HOST_CALL_TARIFF as nat) <= (charged as nat),
        tariff >= MIN_HOST_CALL_TARIFF,
        rem >= tariff,
    ensures
        rem - tariff <= TURN_FUEL_BUDGET,
        calls + 1 <= MAX_HOST_CALLS_PER_TURN,
        (charged as nat) + (tariff as nat) <= (TURN_FUEL_BUDGET as nat),
        ((rem - tariff) as nat) + ((charged + tariff) as nat) <= (TURN_FUEL_BUDGET as nat),
        ((calls + 1) as nat) * (MIN_HOST_CALL_TARIFF as nat) <= ((charged + tariff) as nat),
{
    assert(((calls + 1) as nat) * (MIN_HOST_CALL_TARIFF as nat)
        == (calls as nat) * (MIN_HOST_CALL_TARIFF as nat) + (MIN_HOST_CALL_TARIFF as nat))
        by (nonlinear_arith);
}

/// Law II Deductive Theorem: `VerifiedTurnFuelMachine::wf` implies strict Lyapunov energy
/// conservation `(calls_used * 50) + remaining_fuel <= 10_000_000`, bounding host calls per
/// turn at `200,000` purely from fuel conservation as well as explicit call-count gating.
pub proof fn theorem_turn_fuel_lyapunov_passivity_bound(m: &VerifiedTurnFuelMachine)
    requires
        m.wf(),
    ensures
        (m.calls_used_spec() as nat) * (MIN_HOST_CALL_TARIFF as nat)
            + (m.remaining_fuel_spec() as nat) <= (TURN_FUEL_BUDGET as nat),
        m.calls_used_spec() <= MAX_HOST_CALLS_PER_TURN,
        m.remaining_fuel_spec() <= TURN_FUEL_BUDGET,
        m.blob_handles_count_spec() <= MAX_APPLET_BLOB_HANDLES,
        m.published_gossip_count_spec() <= MAX_APPLET_PUBLISHED_GOSSIP,
        m.ui_diffs_count_spec() <= MAX_APPLET_UI_DIFFS,
{
    let c = m.calls_used_spec() as nat;
    assert(c * (MIN_HOST_CALL_TARIFF as nat) <= (TURN_FUEL_BUDGET as nat));
    assert(c <= (MAX_HOST_CALLS_PER_TURN as nat)) by (nonlinear_arith)
        requires
            TURN_FUEL_BUDGET == 10_000_000u64,
            MIN_HOST_CALL_TARIFF == 50u64,
            MAX_HOST_CALLS_PER_TURN == 200_000u64,
            c * (MIN_HOST_CALL_TARIFF as nat) <= (TURN_FUEL_BUDGET as nat);
}

/// Deductive monotonicity and `>= 50` floor theorem directly over the live production tariff kernels.
pub proof fn theorem_live_tariff_kernels_monotone_and_above_floor(a: u64, b: u64)
    requires
        a <= b,
    ensures
        match (tariff_mem_copy_opt_kernel(a), tariff_mem_copy_opt_kernel(b)) {
            (Some(ta), Some(tb)) => MIN_HOST_CALL_TARIFF <= ta && ta <= tb,
            (None, Some(_)) => false,
            _ => true,
        },
        match (tariff_blake3_opt_kernel(a), tariff_blake3_opt_kernel(b)) {
            (Some(ta), Some(tb)) => MIN_HOST_CALL_TARIFF <= ta && ta <= tb,
            (None, Some(_)) => false,
            _ => true,
        },
        match (tariff_rel_read_opt_kernel(a), tariff_rel_read_opt_kernel(b)) {
            (Some(ta), Some(tb)) => MIN_HOST_CALL_TARIFF <= ta && ta <= tb,
            (None, Some(_)) => false,
            _ => true,
        },
        match (tariff_gossip_pub_opt_kernel(a), tariff_gossip_pub_opt_kernel(b)) {
            (Some(ta), Some(tb)) => MIN_HOST_CALL_TARIFF <= ta && ta <= tb,
            (None, Some(_)) => false,
            _ => true,
        },
        match (tariff_ui_diff_opt_kernel(a), tariff_ui_diff_opt_kernel(b)) {
            (Some(ta), Some(tb)) => MIN_HOST_CALL_TARIFF <= ta && ta <= tb,
            (None, Some(_)) => false,
            _ => true,
        },
{
    assert((a as nat) * 2 <= (b as nat) * 2) by (nonlinear_arith) requires a <= b;
    assert((a as nat) * 6 <= (b as nat) * 6) by (nonlinear_arith) requires a <= b;
    assert((a as nat) * 25 <= (b as nat) * 25) by (nonlinear_arith) requires a <= b;
    assert((a as nat) * 4 <= (b as nat) * 4) by (nonlinear_arith) requires a <= b;
}

/// Law I & Law III Deductive Theorem: `VerifiedAppletHostMachine::wf` bounds total pooled memory
/// at `32 * 64 = 2,048 MiB` and total registered applets at `64`.
pub proof fn theorem_live_applet_host_machine_memory_and_registry_bounds(
    host: &VerifiedAppletHostMachine,
    witness: &VerifiedAppletBundleWitness,
)
    requires
        host.wf(),
        witness.wf(),
    ensures
        host.registered_applets_spec() <= MAX_REGISTERED_APPLETS,
        host.active_instances_spec() <= MAX_POOL_INSTANCES,
        (host.active_instances_spec() as nat) * (witness.memory_mib_spec() as nat)
            <= (MAX_POOL_INSTANCES as nat) * (MAX_APPLET_MEMORY_MIB as nat),
{
    let act = host.active_instances_spec() as nat;
    let mem = witness.memory_mib_spec() as nat;
    assert(act * mem <= (MAX_POOL_INSTANCES as nat) * (MAX_APPLET_MEMORY_MIB as nat))
        by (nonlinear_arith)
        requires
            act <= (MAX_POOL_INSTANCES as nat),
            mem <= (MAX_APPLET_MEMORY_MIB as nat);
}

} // verus!
