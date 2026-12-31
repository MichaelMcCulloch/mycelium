// SPDX-License-Identifier: AGPL-3.0-or-later
#![cfg_attr(not(verus_keep_ghost), forbid(unsafe_code))]
#![cfg_attr(
    not(verus_keep_ghost),
    allow(
        clippy::manual_clamp,
        clippy::manual_abs_diff,
        clippy::if_same_then_else,
        clippy::too_many_arguments
    )
)]
#![allow(unexpected_cfgs)]
//! Single-AST Verus-Verified Fabric, Constellation, OSC Custody, Rateless Sync, Vault Boot & 6NF Kernels.
//!
//! Every function in [`dual_verified!`] and [`dual_verified_const!`] compiles directly into
//! both Verus (`--crate-type=lib`) and production `mycelium-ui` with zero `crate::*` imports
//! under `cfg(verus_keep_ghost)`.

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
macro_rules! verus_proof {
    ($($tt:tt)*) => { proof! { $($tt)* } };
}

#[cfg(not(verus_keep_ghost))]
#[allow(unused_macros)]
macro_rules! verus_proof {
    ($($tt:tt)*) => {};
}

#[cfg(verus_keep_ghost)]
verus_ghost_block! {
    proof fn lemma_xor_u64_zero_iff_eq(a: u64, b: u64)
        ensures ((a ^ b) == 0u64) <==> (a == b),
    {
        assert(((a ^ b) == 0u64) <==> (a == b)) by (bit_vector);
    }

    proof fn lemma_usize_mul_bounds(a: usize, b: usize, c: usize)
        requires a <= b,
        ensures
            ((a as nat) * (c as nat)) <= (u128::MAX as nat),
            ((b as nat) * (c as nat)) <= (u128::MAX as nat),
            ((a as nat) * (c as nat)) <= ((b as nat) * (c as nat)),
    {
        assert(
            ((a as nat) * (c as nat)) <= (u128::MAX as nat)
            && ((b as nat) * (c as nat)) <= (u128::MAX as nat)
            && ((a as nat) * (c as nat)) <= ((b as nat) * (c as nat))
        ) by (nonlinear_arith)
            requires
                a <= b,
                (b as nat) <= 0xFFFF_FFFF_FFFF_FFFFnat,
                (c as nat) <= 0xFFFF_FFFF_FFFF_FFFFnat,
                (u128::MAX as nat) == 0xFFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFFnat,
        ;
    }

    proof fn lemma_littles_law_memory_bound(
        free_disk_bytes: u64,
        burden_bps: u64,
        retain_s: u64,
        sojourn_s: u64,
        disk_horizon_s: u64,
    )
        requires
            retain_s == (if (if sojourn_s < disk_horizon_s { sojourn_s } else { disk_horizon_s }) < 60u64 {
                60u64
            } else if sojourn_s < disk_horizon_s {
                sojourn_s
            } else {
                disk_horizon_s
            }),
            disk_horizon_s == (if burden_bps == 0u64 { u64::MAX } else { (free_disk_bytes / 20u64) / burden_bps }),
        ensures
            ((burden_bps as nat) * (retain_s as nat)) <= (u128::MAX as nat),
            (burden_bps == 0u64) ==> ((burden_bps as nat) * (retain_s as nat) == 0nat),
            (retain_s > 60u64) ==> ((burden_bps as nat) * (retain_s as nat) <= ((free_disk_bytes / 20u64) as nat)),
            (((free_disk_bytes as nat) / 20nat) >= 60nat * (burden_bps as nat))
                ==> ((burden_bps as nat) * (retain_s as nat) <= ((free_disk_bytes / 20u64) as nat)),
    {
        assert(((burden_bps as nat) * (retain_s as nat)) <= (u128::MAX as nat)) by (nonlinear_arith)
            requires
                (burden_bps as nat) <= 0xFFFF_FFFF_FFFF_FFFFnat,
                (retain_s as nat) <= 0xFFFF_FFFF_FFFF_FFFFnat,
                (u128::MAX as nat) == 0xFFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFFnat,
        ;
        let elastic: nat = (free_disk_bytes / 20u64) as nat;
        if burden_bps > 0u64 {
            assert(((elastic / (burden_bps as nat)) * (burden_bps as nat)) <= elastic) by (nonlinear_arith)
                requires (burden_bps as nat) > 0nat,;
            if retain_s > 60u64 {
                assert(retain_s <= disk_horizon_s);
                assert(((burden_bps as nat) * (retain_s as nat)) <= ((burden_bps as nat) * (disk_horizon_s as nat)))
                    by (nonlinear_arith)
                    requires retain_s <= disk_horizon_s,;
            }
            if ((free_disk_bytes as nat) / 20nat) >= 60nat * (burden_bps as nat) {
                assert(elastic == (free_disk_bytes as nat) / 20nat);
                if retain_s == 60u64 {
                    assert(((burden_bps as nat) * 60nat) <= elastic);
                } else {
                    assert(retain_s <= disk_horizon_s);
                    assert(((burden_bps as nat) * (retain_s as nat)) <= ((burden_bps as nat) * (disk_horizon_s as nat)))
                        by (nonlinear_arith)
                        requires retain_s <= disk_horizon_s,;
                }
            }
        }
    }

    pub open spec fn spec_pow2(k: nat) -> nat
        decreases k,
    {
        if k == 0 { 1 } else { 2 * spec_pow2((k - 1) as nat) }
    }

    pub open spec fn spec_ilog2_nat(v: nat) -> nat
        decreases v,
    {
        if v <= 1 { 0 } else { 1 + spec_ilog2_nat(v / 2) }
    }

    proof fn lemma_spec_ilog2_monotone(a: nat, b: nat)
        requires a <= b,
        ensures spec_ilog2_nat(a) <= spec_ilog2_nat(b),
        decreases b,
    {
        if b > 1 && a > 1 {
            lemma_spec_ilog2_monotone(a / 2, b / 2);
        }
    }

    proof fn lemma_spec_pow2_pos(k: nat)
        ensures spec_pow2(k) >= 1,
        decreases k,
    {
        if k > 0 {
            lemma_spec_pow2_pos((k - 1) as nat);
        }
    }

    proof fn lemma_spec_ilog2_div_pow2(v: nat, k: nat)
        requires v >= spec_pow2(k),
        ensures spec_ilog2_nat(v) == k + spec_ilog2_nat(v / spec_pow2(k)),
        decreases k,
    {
        if k == 0 {
            assert(spec_pow2(0) == 1nat);
            assert(v / 1nat == v);
        } else {
            let p_prev = spec_pow2((k - 1) as nat);
            let pk = spec_pow2(k);
            assert(pk == 2 * p_prev);
            lemma_spec_pow2_pos((k - 1) as nat);
            assert(v >= 2) by (nonlinear_arith)
                requires v >= 2 * p_prev, p_prev >= 1,;
            assert((v / 2) >= p_prev) by (nonlinear_arith)
                requires v >= 2 * p_prev, p_prev >= 1,;
            assert((v / 2) / p_prev == v / pk) by (nonlinear_arith)
                requires pk == 2 * p_prev, p_prev >= 1,;
            lemma_spec_ilog2_div_pow2(v / 2, (k - 1) as nat);
            assert(spec_ilog2_nat(v) == 1 + spec_ilog2_nat(v / 2));
        }
    }

    proof fn lemma_emergent_fanout_step(v: u128, k: nat, div: u128)
        requires
            k <= 64nat,
            div as nat == spec_pow2(k),
            v >= div,
        ensures
            spec_ilog2_nat(v as nat) == k + spec_ilog2_nat((v / div) as nat),
    {
        lemma_spec_ilog2_div_pow2(v as nat, k);
    }

    proof fn lemma_pow2_constants()
        ensures
            spec_pow2(64) == 0x1_0000_0000_0000_0000nat,
            spec_pow2(32) == 0x1_0000_0000nat,
            spec_pow2(16) == 0x1_0000nat,
            spec_pow2(8) == 0x100nat,
            spec_pow2(4) == 0x10nat,
            spec_pow2(2) == 4nat,
            spec_pow2(1) == 2nat,
    {
        assert(spec_pow2(1) == 2nat) by (compute);
        assert(spec_pow2(2) == 4nat) by (compute);
        assert(spec_pow2(4) == 0x10nat) by (compute);
        assert(spec_pow2(8) == 0x100nat) by (compute);
        assert(spec_pow2(16) == 0x1_0000nat) by (compute);
        assert(spec_pow2(32) == 0x1_0000_0000nat) by (compute);
        assert(spec_pow2(64) == 0x1_0000_0000_0000_0000nat) by (compute);
    }
}

macro_rules! dual_structs {
    (
        $(
            $(#[$meta:meta])*
            $vis:vis struct $name:ident {
                $( $fvis:vis $fname:ident : $fty:ty ),* $(,)?
            }
        )*
    ) => {
        #[cfg(verus_keep_ghost)] verus_ghost_block! {
            $(
                #[derive(Copy, Clone, PartialEq, Eq)]
                $vis struct $name {
                    $( $fvis $fname : $fty ),*
                }
            )*
        }
        $(
            #[cfg(not(verus_keep_ghost))]
            #[derive(Copy, Clone, PartialEq, Eq, Debug)]
            $(#[$meta])*
            $vis struct $name {
                $( $fvis $fname : $fty ),*
            }
        )*
    };
}

macro_rules! dual_consts {
    ($($(#[$meta:meta])* $vis:vis const $name:ident : $ty:ty = $val:expr ;)*) => {
        #[cfg(verus_keep_ghost)] verus_ghost_block! { $($(#[$meta])* $vis const $name : $ty = $val ;)* }
        $(#[cfg(not(verus_keep_ghost))] $(#[$meta])* $vis const $name : $ty = $val ;)*
    };
}

macro_rules! dual_verified_const {
    (
        $(
            $(#[$meta:meta])*
            $vis:vis const fn $name:ident ( $( $arg:ident : $arg_ty:ty ),* $(,)? ) -> ( $ret_name:ident : $ret_ty:ty )
                requires [ $( $req:expr ),* $(,)? ]
                ensures [ $($ens:tt)+ ]
            $body:block
        )*
    ) => {
        #[cfg(verus_keep_ghost)] verus_ghost_block! {
            $($(#[$meta])* $vis fn $name ( $( $arg : $arg_ty ),* ) -> ( $ret_name : $ret_ty ) requires $( $req, )* true, ensures $($ens)+ $body)*
        }
        $(#[cfg(not(verus_keep_ghost))] $(#[$meta])* $vis const fn $name ( $( $arg : $arg_ty ),* ) -> $ret_ty $body)*
    };
}

macro_rules! dual_verified {
    (
        $(
            $(#[$meta:meta])*
            $vis:vis fn $name:ident ( $( $arg:ident : $arg_ty:ty ),* $(,)? ) -> ( $ret_name:ident : $ret_ty:ty )
                requires [ $( $req:expr ),* $(,)? ]
                ensures [ $($ens:tt)+ ]
            $body:block
        )*
    ) => {
        #[cfg(verus_keep_ghost)] verus_ghost_block! {
            $($(#[$meta])* $vis fn $name ( $( $arg : $arg_ty ),* ) -> ( $ret_name : $ret_ty ) requires $( $req, )* true, ensures $($ens)+ $body)*
        }
        $(#[cfg(not(verus_keep_ghost))] $(#[$meta])* $vis fn $name ( $( $arg : $arg_ty ),* ) -> $ret_ty $body)*
    };
}

dual_structs! {
    pub struct SilentFabricPurgePlan {
        pub emit_ui_notification: bool,
        pub zeroize_cas_and_custody: bool,
        pub revoke_root_globally: bool,
    }

    pub struct IndictmentEffectPhasePlan {
        pub tier3_slash_phase: u8,
        pub silent_purge_phase: u8,
        pub group_evict_phase: u8,
        pub contact_policy_sync_phase: u8,
    }
}

dual_consts! {
    /// Indictment side-effect phase ordering constants (`0 = Skip`, `1 = Tier3Slash`,
    /// `2 = SilentPurge`, `3 = GroupEvict`, `4 = ContactPolicySync`).
    pub const INDICT_PHASE_SKIP: u8 = 0;
    pub const INDICT_PHASE_TIER3_SLASH: u8 = 1;
    pub const INDICT_PHASE_SILENT_PURGE: u8 = 2;
    pub const INDICT_PHASE_GROUP_EVICT: u8 = 3;
    pub const INDICT_PHASE_CONTACT_POLICY_SYNC: u8 = 4;
    /// Maximum active devices allowed in a single sovereign `RootId` constellation (`16`).
    pub const MAX_CONSTELLATION_DEVICES: usize = 16;
    /// DHT author handle/record lease TTL (`7 days` in milliseconds).
    pub const DHT_AUTHOR_LEASE_TTL_MS: u64 = 7 * 86_400_000;
    /// Maximum accepted future spacetime skew for DHT author leases (`5 minutes` in milliseconds).
    pub const DHT_AUTHOR_MAX_FUTURE_SKEW_MS: u64 = 300_000;
    /// DM local custody mutation decisions (`0 = DropPurged`, `1 = RetainPayload`, `2 = LocalPurge`).
    pub const DM_CUSTODY_DROP_PURGED: u8 = 0;
    const DM_CUSTODY_RETAIN_PAYLOAD: u8 = 1;
    const DM_CUSTODY_LOCAL_PURGE: u8 = 2;
    /// OSC pair custody mode (`0x01` = confirmed symmetric pair secret, `0x02` = KEM-bundled).
    pub const OSC_CUSTODY_MODE_SYMMETRIC: u8 = 0x01;
    pub const OSC_CUSTODY_MODE_KEM_BUNDLED: u8 = 0x02;
    /// Proximity-only `ScopePolicy` numeric tags (`10 = ProximityIsland`, `11 = ProximityBlindCustody`).
    pub const SCOPE_POLICY_PROXIMITY_ISLAND: u8 = 10;
    pub const SCOPE_POLICY_PROXIMITY_BLIND_CUSTODY: u8 = 11;
    /// S1 Minimum supported persisted `.mycenc` vault schema version (`6`).
    pub const VAULT_VERSION_MIN_SUPPORTED: u32 = 6;
    /// S1 Current persisted `.mycenc` vault schema version (`7`).
    pub const VAULT_VERSION_CURRENT: u32 = 7;
    /// S1 Vault boot disposition codes for [`classify_vault_boot_disposition`].
    pub const VAULT_BOOT_CLEAN_FRESH: u8 = 0;
    pub const VAULT_BOOT_LOAD_CURRENT: u8 = 1;
    pub const VAULT_BOOT_MIGRATE_UPGRADE: u8 = 2;
    pub const VAULT_BOOT_LOAD_FORWARD_COMPAT: u8 = 3;
    pub const VAULT_BOOT_QUARANTINE_CORRUPT: u8 = 4;
}

dual_verified_const! {
    /// Local proximity board materialization vs. opted-out always-on civic blind custody relay gate.
    #[inline] #[must_use]
    pub const fn authorize_local_board_materialization_kernel(
        local_board_opted_in: bool,
        policy_tag: u8,
        is_slashed_or_blocked: bool,
    ) -> (out: (bool, bool))
        requires []
        ensures [
            is_slashed_or_blocked ==> (!out.0 && !out.1),
            (!is_slashed_or_blocked
                && (policy_tag == SCOPE_POLICY_PROXIMITY_ISLAND || policy_tag == SCOPE_POLICY_PROXIMITY_BLIND_CUSTODY))
                ==> (out.0 == (local_board_opted_in && policy_tag == SCOPE_POLICY_PROXIMITY_ISLAND) && out.1),
            (!local_board_opted_in
                && (policy_tag == SCOPE_POLICY_PROXIMITY_ISLAND || policy_tag == SCOPE_POLICY_PROXIMITY_BLIND_CUSTODY))
                ==> !out.0,
            (!is_slashed_or_blocked
                && policy_tag != SCOPE_POLICY_PROXIMITY_ISLAND
                && policy_tag != SCOPE_POLICY_PROXIMITY_BLIND_CUSTODY)
                ==> (out.0 && out.1),
        ]
    {
        if is_slashed_or_blocked {
            (false, false)
        } else if policy_tag == SCOPE_POLICY_PROXIMITY_ISLAND || policy_tag == SCOPE_POLICY_PROXIMITY_BLIND_CUSTODY {
            (local_board_opted_in && policy_tag == SCOPE_POLICY_PROXIMITY_ISLAND, true)
        } else {
            (true, true)
        }
    }

    /// Continuous $O(\log N)$ emergent gossip fanout kernel (`2 + floor(log2(1 + N))`).
    #[inline] #[must_use]
    pub const fn emergent_gossip_fanout_kernel(scope_population: usize) -> (fanout: usize)
        requires []
        ensures [
            fanout as nat == 2nat + spec_ilog2_nat((scope_population as nat) + 1nat),
            2usize <= fanout && fanout <= 66usize,
        ]
    {
        verus_proof! { lemma_pow2_constants(); }
        let mut v: u128 = (scope_population as u128) + 1u128;
        let mut log: usize = 0usize;
        if v >= 0x1_0000_0000_0000_0000u128 {
            verus_proof! { lemma_emergent_fanout_step(v, 64nat, 0x1_0000_0000_0000_0000u128); }
            v /= 0x1_0000_0000_0000_0000u128;
            log += 64usize;
        }
        if v >= 0x1_0000_0000u128 {
            verus_proof! { lemma_emergent_fanout_step(v, 32nat, 0x1_0000_0000u128); }
            v /= 0x1_0000_0000u128;
            log += 32usize;
        }
        if v >= 0x1_0000u128 {
            verus_proof! { lemma_emergent_fanout_step(v, 16nat, 0x1_0000u128); }
            v /= 0x1_0000u128;
            log += 16usize;
        }
        if v >= 0x100u128 {
            verus_proof! { lemma_emergent_fanout_step(v, 8nat, 0x100u128); }
            v /= 0x100u128;
            log += 8usize;
        }
        if v >= 0x10u128 {
            verus_proof! { lemma_emergent_fanout_step(v, 4nat, 0x10u128); }
            v /= 0x10u128;
            log += 4usize;
        }
        if v >= 4u128 {
            verus_proof! { lemma_emergent_fanout_step(v, 2nat, 4u128); }
            v /= 4u128;
            log += 2usize;
        }
        let rem: u128 = if v >= 2u128 {
            verus_proof! { lemma_emergent_fanout_step(v, 1nat, 2u128); }
            log += 1usize;
            v / 2u128
        } else {
            v
        };
        verus_proof! { assert(rem == 1u128); }
        let _ = rem;
        2usize + log
    }

    /// Silent Indictment Fabric Purge Authorization Kernel.
    #[inline] #[must_use]
    pub const fn authorize_silent_indictment_fabric_purge_kernel(
        entity_count: u32,
        bao_root_count: u32,
        is_tier3_tombstone: bool,
    ) -> (plan: SilentFabricPurgePlan)
        requires []
        ensures [
            plan.emit_ui_notification == false,
            plan.zeroize_cas_and_custody == (entity_count > 0u32 || bao_root_count > 0u32),
            is_tier3_tombstone ==> plan.revoke_root_globally == true,
            plan.revoke_root_globally == is_tier3_tombstone,
        ]
    {
        SilentFabricPurgePlan {
            emit_ui_notification: false,
            zeroize_cas_and_custody: entity_count > 0u32 || bao_root_count > 0u32,
            revoke_root_globally: is_tier3_tombstone,
        }
    }

    /// Atomic Indictment Side-Effect Phase Ordering Kernel.
    ///
    /// Proves that whenever a Tier-3 global indictment slash (`has_tier3_slashes == true`) co-occurs
    /// with silent CAS/custody zeroization (`has_silent_purges`), `MemberVouched` group eviction
    /// (`has_group_evictions`), or `ContactPolicyState` revocation synchronization (`policy_dirty`),
    /// `tier3_slash_phase` (`1`) executes strictly **before** `silent_purge_phase` (`2`),
    /// `group_evict_phase` (`3`), and `contact_policy_sync_phase` (`4`).
    ///
    /// This eliminates the split-phase visibility race where `sync_contact_policy_with` or an async
    /// WAL flush in `silent_indictment_purge` exposed `is_device_revoked(accused) == true` before
    /// `EigenTrustEngine::apply_tier3_indictment_slash` excised `accused` and slashed `voucher_chain`.
    #[inline] #[must_use]
    pub const fn plan_indictment_effect_execution_order_kernel(
        has_tier3_slashes: bool,
        has_silent_purges: bool,
        has_group_evictions: bool,
        policy_dirty: bool,
    ) -> (plan: IndictmentEffectPhasePlan)
        requires []
        ensures [
            has_tier3_slashes == (plan.tier3_slash_phase == INDICT_PHASE_TIER3_SLASH),
            !has_tier3_slashes == (plan.tier3_slash_phase == INDICT_PHASE_SKIP),
            has_silent_purges == (plan.silent_purge_phase == INDICT_PHASE_SILENT_PURGE),
            !has_silent_purges == (plan.silent_purge_phase == INDICT_PHASE_SKIP),
            has_group_evictions == (plan.group_evict_phase == INDICT_PHASE_GROUP_EVICT),
            !has_group_evictions == (plan.group_evict_phase == INDICT_PHASE_SKIP),
            policy_dirty == (plan.contact_policy_sync_phase == INDICT_PHASE_CONTACT_POLICY_SYNC),
            !policy_dirty == (plan.contact_policy_sync_phase == INDICT_PHASE_SKIP),
            (has_tier3_slashes && has_silent_purges)
                ==> (plan.tier3_slash_phase < plan.silent_purge_phase),
            (has_tier3_slashes && has_group_evictions)
                ==> (plan.tier3_slash_phase < plan.group_evict_phase),
            (has_tier3_slashes && policy_dirty)
                ==> (plan.tier3_slash_phase < plan.contact_policy_sync_phase),
            (has_silent_purges && policy_dirty)
                ==> (plan.silent_purge_phase < plan.contact_policy_sync_phase),
        ]
    {
        IndictmentEffectPhasePlan {
            tier3_slash_phase: if has_tier3_slashes {
                INDICT_PHASE_TIER3_SLASH
            } else {
                INDICT_PHASE_SKIP
            },
            silent_purge_phase: if has_silent_purges {
                INDICT_PHASE_SILENT_PURGE
            } else {
                INDICT_PHASE_SKIP
            },
            group_evict_phase: if has_group_evictions {
                INDICT_PHASE_GROUP_EVICT
            } else {
                INDICT_PHASE_SKIP
            },
            contact_policy_sync_phase: if policy_dirty {
                INDICT_PHASE_CONTACT_POLICY_SYNC
            } else {
                INDICT_PHASE_SKIP
            },
        }
    }
}

dual_verified! {
    /// Exact leading-zero count (`0..=64`) of the 64-bit XOR-lattice distance `host_coord ^ object_coord`.
    #[inline] #[must_use] #[allow(clippy::assign_op_pattern)]
    pub fn xor_lattice_clz_u64(host_coord: u64, object_coord: u64) -> (clz: u32)
        requires []
        ensures [
            clz <= 64u32,
            !(host_coord == object_coord) || (clz == 64u32),
            !(host_coord != object_coord) || (clz < 64u32),
        ]
    {
        verus_proof!(lemma_xor_u64_zero_iff_eq(host_coord, object_coord););
        let diff: u64 = host_coord ^ object_coord;
        if diff == 0 {
            64u32
        } else {
            let mut x: u64 = diff;
            let mut n: u32 = 0;
            if (x >> 32) == 0 { n = n + 32; x = x << 32; }
            if (x >> 48) == 0 { n = n + 16; x = x << 16; }
            if (x >> 56) == 0 { n = n + 8; x = x << 8; }
            if (x >> 60) == 0 { n = n + 4; x = x << 4; }
            if (x >> 62) == 0 { n = n + 2; x = x << 2; }
            if (x >> 63) == 0 { n = n + 1; }
            n
        }
    }

    /// Spin-glass XOR-lattice Gibbs binding energy.
    #[inline] #[must_use]
    pub fn gibbs_lattice_affinity_binding_energy(
        is_self_authored: bool,
        has_recovery_counterpart: bool,
        author_trust_q16: u32,
        reaction_count: u32,
        lattice_clz: u32,
        age_minutes: u32,
    ) -> (energy: u64)
        requires [lattice_clz <= 64u32]
        ensures [
            energy + 0u64 == (if (if is_self_authored { 1_000_000u64 } else { 0u64 })
                + (if has_recovery_counterpart { 500_000u64 } else { 0u64 })
                + (author_trust_q16 as u64) * 8u64
                + (if reaction_count > 1_024u32 { 1_024u64 } else { reaction_count as u64 }) * 256u64
                + (lattice_clz as u64) * 32_768u64
                > (age_minutes as u64) * 4u64
            {
                (if is_self_authored { 1_000_000u64 } else { 0u64 })
                    + (if has_recovery_counterpart { 500_000u64 } else { 0u64 })
                    + (author_trust_q16 as u64) * 8u64
                    + (if reaction_count > 1_024u32 { 1_024u64 } else { reaction_count as u64 }) * 256u64
                    + (lattice_clz as u64) * 32_768u64
                    - (age_minutes as u64) * 4u64
            } else { 0u64 + 0u64 }),
        ]
    {
        let self_well: u64 = if is_self_authored { 1_000_000 } else { 0 };
        let rec_well: u64 = if has_recovery_counterpart { 500_000 } else { 0 };
        let trust_term: u64 = (author_trust_q16 as u64) * 8;
        let capped_rx: u64 = if reaction_count > 1_024 { 1_024 } else { reaction_count as u64 };
        let lattice_well: u64 = (lattice_clz as u64) * 32_768;
        let well: u64 = self_well + rec_well + trust_term + capped_rx * 256 + lattice_well;
        let decay: u64 = (age_minutes as u64) * 4;
        well.saturating_sub(decay)
    }

    /// Continuous adaptive erasure geometry `(k_threshold, target_custodians_r)`.
    #[inline] #[must_use]
    pub fn adaptive_clique_erasure_k_and_fanout(friend_count: u32) -> (params: (u32, u32))
        requires []
        ensures [
            params.0 >= 1u32 && params.0 <= 4u32,
            !(friend_count == 0u32) || (params.0 == 1u32 && params.1 == 0u32),
            !(friend_count > 0u32) || (params.1 >= params.0 && params.1 <= friend_count && params.1 <= 12u32),
        ]
    {
        if friend_count == 0 {
            (1u32, 0u32)
        } else if friend_count <= 3 {
            (1u32, friend_count)
        } else {
            let half: u32 = friend_count / 2;
            let k: u32 = if half > 4 { 4 } else { half };
            let r_raw: u32 = k * 3;
            let r: u32 = if r_raw > friend_count { friend_count } else { r_raw };
            (k, r)
        }
    }

    /// Monotonic Constellation Manifest Epoch Gate.
    #[inline] #[must_use]
    pub fn decide_constellation_manifest_epoch(
        known_epoch: u64,
        incoming_epoch: u64,
        sig_valid: bool,
        root_vk_matches: bool,
        active_device_count: usize,
    ) -> (decision: u8)
        requires []
        ensures [
            decision <= 1u8,
            (decision == 1u8) == (sig_valid && root_vk_matches && active_device_count >= 1usize
                && active_device_count <= MAX_CONSTELLATION_DEVICES && incoming_epoch > known_epoch),
            !(decision == 1u8) || (incoming_epoch > known_epoch && active_device_count >= 1usize
                && active_device_count <= MAX_CONSTELLATION_DEVICES && sig_valid && root_vk_matches),
        ]
    {
        if !sig_valid || !root_vk_matches || active_device_count == 0
            || active_device_count > MAX_CONSTELLATION_DEVICES || incoming_epoch <= known_epoch
        {
            0u8
        } else {
            1u8
        }
    }

    /// Device-to-Root Binding Gate.
    #[inline] #[must_use]
    pub fn verify_device_root_binding_gate(
        from_peer_eq_claimed_root: bool,
        manifest_verified: bool,
        device_in_active_set: bool,
        device_in_revoked_set: bool,
        cap_grant_valid: bool,
    ) -> (allowed: bool)
        requires []
        ensures [
            allowed == (!device_in_revoked_set && (
                (from_peer_eq_claimed_root && (!manifest_verified || device_in_active_set))
                || (manifest_verified && device_in_active_set && cap_grant_valid)
            )),
            !device_in_revoked_set || !allowed,
            !(!from_peer_eq_claimed_root && !(manifest_verified && device_in_active_set && cap_grant_valid)) || !allowed,
        ]
    {
        !device_in_revoked_set && (
            (from_peer_eq_claimed_root && (!manifest_verified || device_in_active_set))
            || (manifest_verified && device_in_active_set && cap_grant_valid)
        )
    }

    /// DM Local Custody Mutation Gate.
    #[inline] #[must_use]
    pub fn decide_dm_custody_mutation(
        is_recipient_vault: bool,
        is_delivered: bool,
        local_purge_requested: bool,
        wm_hlc_le_purge_watermark: bool,
        remote_sender_delete_sig_valid: bool,
    ) -> (action: u8)
        requires []
        ensures [
            action <= 2u8,
            !wm_hlc_le_purge_watermark || action == DM_CUSTODY_DROP_PURGED,
            !(!wm_hlc_le_purge_watermark && local_purge_requested) || action == 2u8,
            !(!wm_hlc_le_purge_watermark && !local_purge_requested && is_recipient_vault && is_delivered) || action == 1u8,
            !(!wm_hlc_le_purge_watermark && !local_purge_requested && !(is_recipient_vault && is_delivered) && remote_sender_delete_sig_valid) || action == 2u8,
            !(!wm_hlc_le_purge_watermark && !local_purge_requested && !(is_recipient_vault && is_delivered) && !remote_sender_delete_sig_valid) || action == 1u8,
        ]
    {
        if wm_hlc_le_purge_watermark {
            DM_CUSTODY_DROP_PURGED
        } else if local_purge_requested {
            DM_CUSTODY_LOCAL_PURGE
        } else if is_recipient_vault && is_delivered {
            DM_CUSTODY_RETAIN_PAYLOAD
        } else if remote_sender_delete_sig_valid {
            DM_CUSTODY_LOCAL_PURGE
        } else {
            DM_CUSTODY_RETAIN_PAYLOAD
        }
    }

    /// Overflow-free DHT author lease liveness predicate.
    #[inline] #[must_use]
    pub fn is_dht_author_lease_live(record_hlc_ms: u64, now_ms: u64) -> (live: bool)
        requires []
        ensures [
            live == (
                (if now_ms <= u64::MAX - DHT_AUTHOR_MAX_FUTURE_SKEW_MS {
                    record_hlc_ms <= now_ms + DHT_AUTHOR_MAX_FUTURE_SKEW_MS
                } else {
                    true
                })
                && (if record_hlc_ms <= u64::MAX - DHT_AUTHOR_LEASE_TTL_MS {
                    now_ms < record_hlc_ms + DHT_AUTHOR_LEASE_TTL_MS
                } else {
                    true
                })
            ),
        ]
    {
        let not_too_future = if now_ms <= u64::MAX - DHT_AUTHOR_MAX_FUTURE_SKEW_MS {
            record_hlc_ms <= now_ms + DHT_AUTHOR_MAX_FUTURE_SKEW_MS
        } else {
            true
        };
        let not_expired = if record_hlc_ms <= u64::MAX - DHT_AUTHOR_LEASE_TTL_MS {
            now_ms < record_hlc_ms + DHT_AUTHOR_LEASE_TTL_MS
        } else {
            true
        };
        not_too_future && not_expired
    }

    /// DHT author handle/record lease supersede gate.
    #[inline] #[must_use]
    pub fn decide_dht_author_lease_supersede(
        sig_valid: bool,
        key_matches: bool,
        now_ms: u64,
        has_existing: bool,
        same_root: bool,
        cur_ms: u64,
        cur_log: u32,
        in_ms: u64,
        in_log: u32,
    ) -> (admit: u8)
        requires []
        ensures [
            admit == 0u8 || admit == 1u8,
            !(!sig_valid || !key_matches) || admit == 0u8,
            !(has_existing && !same_root
                && (if now_ms <= u64::MAX - DHT_AUTHOR_MAX_FUTURE_SKEW_MS { cur_ms <= now_ms + DHT_AUTHOR_MAX_FUTURE_SKEW_MS } else { true })
                && (if cur_ms <= u64::MAX - DHT_AUTHOR_LEASE_TTL_MS { now_ms < cur_ms + DHT_AUTHOR_LEASE_TTL_MS } else { true }))
                || admit == 0u8,
            !(sig_valid && key_matches
                && (if now_ms <= u64::MAX - DHT_AUTHOR_MAX_FUTURE_SKEW_MS { in_ms <= now_ms + DHT_AUTHOR_MAX_FUTURE_SKEW_MS } else { true })
                && (if in_ms <= u64::MAX - DHT_AUTHOR_LEASE_TTL_MS { now_ms < in_ms + DHT_AUTHOR_LEASE_TTL_MS } else { true })
                && (!has_existing
                    || !((if now_ms <= u64::MAX - DHT_AUTHOR_MAX_FUTURE_SKEW_MS { cur_ms <= now_ms + DHT_AUTHOR_MAX_FUTURE_SKEW_MS } else { true })
                        && (if cur_ms <= u64::MAX - DHT_AUTHOR_LEASE_TTL_MS { now_ms < cur_ms + DHT_AUTHOR_LEASE_TTL_MS } else { true }))
                    || (same_root && (in_ms > cur_ms || (in_ms == cur_ms && in_log > cur_log)))))
                || admit == 1u8,
        ]
    {
        if !sig_valid || !key_matches || !is_dht_author_lease_live(in_ms, now_ms) {
            0u8
        } else if !has_existing {
            1u8
        } else if !is_dht_author_lease_live(cur_ms, now_ms) {
            1u8
        } else if !same_root {
            0u8
        } else if in_ms > cur_ms || (in_ms == cur_ms && in_log > cur_log) {
            1u8
        } else {
            0u8
        }
    }

    /// Selects the dyadic padding tier for an OSC cloaked capsule.
    #[cfg_attr(verus_keep_ghost, verifier::nonlinear)]
    #[allow(clippy::manual_div_ceil)]
    #[inline] #[must_use]
    pub fn select_cloaked_dyadic_tier_bytes(raw_len: usize) -> (padded: usize)
        requires []
        ensures [
            padded >= raw_len,
            !(raw_len <= 131_072usize) || padded <= 131_072usize,
            padded >= 512usize,
            (padded as nat) == spec_select_cloaked_dyadic_tier_bytes(raw_len as nat),
        ]
    {
        if raw_len <= 512usize {
            512usize
        } else if raw_len <= 2_048usize {
            2_048usize
        } else if raw_len <= 8_192usize {
            8_192usize
        } else if raw_len <= 32_768usize {
            32_768usize
        } else if raw_len <= 131_072usize {
            131_072usize
        } else if raw_len <= 1_073_741_824usize {
            ((raw_len + 65_535usize) / 65_536usize) * 65_536usize
        } else {
            raw_len
        }
    }

    /// Uncapped Little's-Law custody retention horizon in seconds.
    #[allow(clippy::manual_checked_ops)]
    #[inline] #[must_use]
    pub fn compute_littles_law_retention_s(
        srtt_deliv_s: u64,
        rttvar_deliv_s: u64,
        free_disk_bytes: u64,
        burden_bytes_per_s: u64,
    ) -> (retain_s: u64)
        requires []
        ensures [
            retain_s >= 60u64,
            !(burden_bytes_per_s == 0u64) || (retain_s as nat) == spec_littles_law_sojourn_s(srtt_deliv_s as nat, rttvar_deliv_s as nat),
            (retain_s as nat) == spec_compute_littles_law_retention_s(
                srtt_deliv_s as nat,
                rttvar_deliv_s as nat,
                free_disk_bytes as nat,
                burden_bytes_per_s as nat,
            ),
        ]
    {
        let var4: u64 = if rttvar_deliv_s > u64::MAX / 4u64 { u64::MAX } else { rttvar_deliv_s * 4u64 };
        let raw_sojourn: u64 = if srtt_deliv_s > u64::MAX - var4 { u64::MAX } else { srtt_deliv_s + var4 };
        let sojourn_s: u64 = if raw_sojourn < 3_600u64 { 3_600u64 } else { raw_sojourn };
        let elastic_bytes: u64 = free_disk_bytes / 20u64;
        let disk_horizon_s: u64 = if burden_bytes_per_s == 0u64 {
            u64::MAX
        } else {
            elastic_bytes / burden_bytes_per_s
        };
        let bounded: u64 = if sojourn_s < disk_horizon_s { sojourn_s } else { disk_horizon_s };
        if bounded < 60u64 { 60u64 } else { bounded }
    }

    #[inline] #[must_use]
    fn aperture_halve_step(ratio: u64, k: u8) -> (next: (u64, u8))
        requires [k < 16u8]
        ensures [
            next.1 <= 16u8,
            (next.0 as nat, next.1 as nat) == spec_halve_step(ratio as nat, k as nat),
        ]
    {
        if ratio > 1u64 { (ratio / 2u64, k + 1u8) } else { (ratio, k) }
    }

    /// Computes the adaptive XOR custody aperture prefix length `k` (`0..=16`).
    #[inline] #[must_use]
    pub fn compute_custody_aperture_k(
        burden_bytes_per_s: u64,
        comfort_bytes_per_s: u64,
    ) -> (k: u8)
        requires []
        ensures [
            k <= 16u8,
            !(comfort_bytes_per_s > 0u64 && burden_bytes_per_s <= comfort_bytes_per_s) || k == 0u8,
            !(comfort_bytes_per_s == 0u64 || burden_bytes_per_s <= comfort_bytes_per_s) || k == 0u8,
            (k as nat) == spec_compute_custody_aperture_k(burden_bytes_per_s as nat, comfort_bytes_per_s as nat),
        ]
    {
        if comfort_bytes_per_s == 0u64 || burden_bytes_per_s <= comfort_bytes_per_s {
            0u8
        } else {
            let ratio0: u64 = burden_bytes_per_s / comfort_bytes_per_s;
            let (ratio1, k1) = aperture_halve_step(ratio0, 0u8);
            let (ratio2, k2) = aperture_halve_step(ratio1, k1);
            let (ratio3, k3) = aperture_halve_step(ratio2, k2);
            let (ratio4, k4) = aperture_halve_step(ratio3, k3);
            let (ratio5, k5) = aperture_halve_step(ratio4, k4);
            let (ratio6, k6) = aperture_halve_step(ratio5, k5);
            let (ratio7, k7) = aperture_halve_step(ratio6, k6);
            let (ratio8, k8) = aperture_halve_step(ratio7, k7);
            let (ratio9, k9) = aperture_halve_step(ratio8, k8);
            let (ratio10, k10) = aperture_halve_step(ratio9, k9);
            let (ratio11, k11) = aperture_halve_step(ratio10, k10);
            let (ratio12, k12) = aperture_halve_step(ratio11, k11);
            let (ratio13, k13) = aperture_halve_step(ratio12, k12);
            let (ratio14, k14) = aperture_halve_step(ratio13, k13);
            let (ratio15, k15) = aperture_halve_step(ratio14, k14);
            let (_ratio16, k16) = aperture_halve_step(ratio15, k15);
            k16
        }
    }

    /// Binary Spray-and-Focus quota conservation kernel.
    #[inline] #[must_use]
    pub fn split_spray_and_focus_quota(
        local_quota: u8,
        peer_closer_or_trusted: bool,
    ) -> (split: (u8, u8))
        requires []
        ensures [
            (split.0 as u16) + (split.1 as u16) == (local_quota as u16),
            !(local_quota >= 2u8) || (split.0 >= 1u8 && split.1 >= 1u8 && split.0 < local_quota),
            !(local_quota == 0u8) || (split.0 == 0u8 && split.1 == 0u8),
            !(local_quota == 1u8 && peer_closer_or_trusted) || (split.0 == 0u8 && split.1 == 1u8),
            !(local_quota == 1u8 && !peer_closer_or_trusted) || (split.0 == 1u8 && split.1 == 0u8),
            split == spec_split_spray_and_focus_quota(local_quota, peer_closer_or_trusted),
        ]
    {
        if local_quota == 0u8 {
            (0u8, 0u8)
        } else if local_quota == 1u8 {
            if peer_closer_or_trusted { (0u8, 1u8) } else { (1u8, 0u8) }
        } else {
            let give: u8 = local_quota / 2u8;
            let keep: u8 = local_quota - give;
            (keep, give)
        }
    }

    /// Preimage custody nullifier transition gate.
    #[inline] #[must_use]
    pub fn verify_custody_nullifier_transition(
        is_cloaked: bool,
        already_nullified: bool,
        preimage_hash_matches: bool,
    ) -> (accept: bool)
        requires []
        ensures [
            accept == (is_cloaked && !already_nullified && preimage_hash_matches),
            accept == spec_verify_custody_nullifier_transition(is_cloaked, already_nullified, preimage_hash_matches),
        ]
    {
        is_cloaked && !already_nullified && preimage_hash_matches
    }

    /// L2 multicast impulse lock authorization.
    #[inline] #[must_use]
    pub fn authorize_l2_multicast_impulse(
        app_in_foreground: bool,
        impulse_remaining_ms: u64,
    ) -> (allow_lock: bool)
        requires []
        ensures [
            allow_lock == (app_in_foreground || impulse_remaining_ms > 0u64),
            !(!app_in_foreground && impulse_remaining_ms == 0u64) || !allow_lock,
            allow_lock == spec_authorize_l2_multicast_impulse(app_in_foreground, impulse_remaining_ms),
        ]
    {
        app_in_foreground || impulse_remaining_ms > 0u64
    }

    /// Bidirectional OSC Pair-Secret Confirmation Gate.
    #[inline] #[must_use]
    pub fn decide_osc_secret_adoption_and_mode(
        target_confirmed: bool,
        has_outbound_secret: bool,
        received_kem_pair_secret: bool,
        already_confirmed: bool,
    ) -> (out: (u8, bool))
        requires []
        ensures [
            out.0 == OSC_CUSTODY_MODE_SYMMETRIC || out.0 == OSC_CUSTODY_MODE_KEM_BUNDLED,
            (out.0 == OSC_CUSTODY_MODE_SYMMETRIC) == (target_confirmed && has_outbound_secret),
            (target_confirmed && has_outbound_secret) || out.0 == OSC_CUSTODY_MODE_KEM_BUNDLED,
            out.1 == (received_kem_pair_secret && !already_confirmed),
            !already_confirmed || !out.1,
            out == spec_decide_osc_secret_adoption_and_mode(
                target_confirmed,
                has_outbound_secret,
                received_kem_pair_secret,
                already_confirmed,
            ),
        ]
    {
        let mode = if target_confirmed && has_outbound_secret {
            OSC_CUSTODY_MODE_SYMMETRIC
        } else {
            OSC_CUSTODY_MODE_KEM_BUNDLED
        };
        let adopt = received_kem_pair_secret && !already_confirmed;
        (mode, adopt)
    }

    /// Authenticated Non-Control Capsule Seam Gate.
    #[inline] #[must_use]
    pub fn admit_authenticated_capsule_seam(
        sender_blocked_or_revoked: bool,
        author_blocked_or_revoked: bool,
        sender_root_matches_author: bool,
        entity_purged: bool,
        aead_and_preimage_valid: bool,
        hook_accepted: bool,
    ) -> (admit: bool)
        requires []
        ensures [
            admit == (
                !sender_blocked_or_revoked
                && !author_blocked_or_revoked
                && sender_root_matches_author
                && !entity_purged
                && aead_and_preimage_valid
                && hook_accepted
            ),
            !sender_blocked_or_revoked || !admit,
            !author_blocked_or_revoked || !admit,
            sender_root_matches_author || !admit,
            !entity_purged || !admit,
            aead_and_preimage_valid || !admit,
            hook_accepted || !admit,
        ]
    {
        !sender_blocked_or_revoked
            && !author_blocked_or_revoked
            && sender_root_matches_author
            && !entity_purged
            && aead_and_preimage_valid
            && hook_accepted
    }

    /// Zero-Delta Quiescent Silence Planner.
    #[inline] #[must_use]
    pub fn compute_quiescent_sync_action(
        peeled_cleanly: bool,
        local_only_count: usize,
        remote_only_count: usize,
        prev_symbols_sent: usize,
        max_symbols: usize,
    ) -> (action: (usize, usize))
        requires []
        ensures [
            !(peeled_cleanly && local_only_count == 0usize && remote_only_count == 0usize)
                || (action.0 == 0usize && action.1 == 0usize),
            !peeled_cleanly || action.0 == 0usize,
            !peeled_cleanly || action.1 == local_only_count,
            peeled_cleanly || action.1 == 0usize,
            action.0 <= max_symbols,
            action == spec_compute_quiescent_sync_action(
                peeled_cleanly,
                local_only_count,
                remote_only_count,
                prev_symbols_sent,
                max_symbols,
            ),
        ]
    {
        if peeled_cleanly && local_only_count == 0usize && remote_only_count == 0usize {
            (0usize, 0usize)
        } else if peeled_cleanly {
            (0usize, local_only_count)
        } else if prev_symbols_sent >= max_symbols {
            (0usize, 0usize)
        } else {
            let next_target = if prev_symbols_sent == 0usize {
                if max_symbols < 64usize { max_symbols } else { 64usize }
            } else {
                let doubled = prev_symbols_sent.saturating_mul(2usize);
                if doubled > max_symbols { max_symbols } else { doubled }
            };
            (next_target.saturating_sub(prev_symbols_sent), 0usize)
        }
    }

    /// Cumulative `0..N` Rateless Demand Window & Wire Byte Bound.
    #[inline] #[must_use]
    pub fn compute_cumulative_rateless_demand_window(
        prev_cells: usize,
        max_cells: usize,
        step_cells: usize,
        cell_wire_bytes: usize,
    ) -> (window: (usize, usize, u128))
        requires []
        ensures [
            window.0 == 0usize,
            window.1 <= max_cells,
            !(prev_cells < max_cells) || window.1 > prev_cells,
            window.2 == (window.1 as u128) * (cell_wire_bytes as u128),
            window.2 <= (max_cells as u128) * (cell_wire_bytes as u128),
        ]
    {
        let next_cells = if prev_cells >= max_cells {
            max_cells
        } else {
            let eff_step = if step_cells == 0usize { 1usize } else { step_cells };
            let added = prev_cells.saturating_add(eff_step);
            if added > max_cells { max_cells } else { added }
        };
        verus_proof! {
            lemma_usize_mul_bounds(next_cells, max_cells, cell_wire_bytes);
        }
        let round_wire_bytes = (next_cells as u128) * (cell_wire_bytes as u128);
        (0usize, next_cells, round_wire_bytes)
    }

    /// Spray-and-Focus Custody Traffic Conservation.
    #[inline] #[must_use]
    pub fn verify_spray_focus_traffic_bound(
        quota: u8,
        peer_trusted: bool,
    ) -> (split: (u8, u8))
        requires []
        ensures [
            (split.0 as u16) + (split.1 as u16) == (quota as u16),
            !(quota > 1u8) || (1u8 <= split.0 && split.0 < quota && 1u8 <= split.1 && split.1 < quota),
            !(quota == 1u8) || (split.1 <= 1u8),
            !(quota == 1u8 && !peer_trusted) || (split.0 == 1u8 && split.1 == 0u8),
            !(quota == 1u8 && peer_trusted) || (split.0 == 0u8 && split.1 == 1u8),
            !(quota == 0u8) || (split.0 == 0u8 && split.1 == 0u8),
        ]
    {
        split_spray_and_focus_quota(quota, peer_trusted)
    }

    /// Little's-Law Custody Memory Boundedness.
    #[inline] #[must_use]
    pub fn verify_littles_law_memory_bound(
        srtt_s: u64,
        rttvar_s: u64,
        free_disk_bytes: u64,
        burden_bps: u64,
    ) -> (out: (u64, u128))
        requires []
        ensures [
            out.0 >= 60u64,
            out.1 == (burden_bps as u128) * (out.0 as u128),
            !(burden_bps == 0u64) || out.1 == 0u128,
            !(out.0 > 60u64) || out.1 <= (free_disk_bytes / 20u64) as u128,
            !((free_disk_bytes as u128) / 20u128 >= 60u128 * (burden_bps as u128))
                || out.1 <= (free_disk_bytes / 20u64) as u128,
            out.0 == 60u64 || out.1 <= (free_disk_bytes / 20u64) as u128,
        ]
    {
        let retain_s = compute_littles_law_retention_s(srtt_s, rttvar_s, free_disk_bytes, burden_bps);
        verus_proof! {
            let sojourn_s = spec_littles_law_sojourn_s(srtt_s as nat, rttvar_s as nat) as u64;
            let disk_horizon_s: u64 = if burden_bps == 0u64 { u64::MAX } else { (free_disk_bytes / 20u64) / burden_bps };
            lemma_littles_law_memory_bound(free_disk_bytes, burden_bps, retain_s, sojourn_s, disk_horizon_s);
        }
        let steady_state_bytes: u128 = (burden_bps as u128) * (retain_s as u128);
        (retain_s, steady_state_bytes)
    }

    /// S1 Vault Boot Disposition Classifier returning `(code, must_quarantine, needs_checkpoint)`:
    /// distinguishes clean fresh boot (`!file_exists`), corrupt/undecryptable/unsupported files
    /// requiring atomic `.corrupt.<unix_s>` quarantine (`must_quarantine == true`), `v6 -> v7`
    /// upgrades requiring an immediate migration checkpoint (`needs_checkpoint == true`),
    /// current-version loads (`v7`), and forward-compatible `v8+` loads (`needs_checkpoint == false`).
    #[inline] #[must_use]
    pub fn classify_vault_boot_disposition(
        file_exists: bool,
        file_non_empty: bool,
        decrypt_and_decode_ok: bool,
        persisted_version: u32,
    ) -> (out: (u8, bool, bool))
        requires []
        ensures [
            out.0 <= VAULT_BOOT_QUARANTINE_CORRUPT,
            !(!file_exists) || (out.0 == VAULT_BOOT_CLEAN_FRESH && !out.1 && !out.2),
            !(file_exists && (!file_non_empty || !decrypt_and_decode_ok || persisted_version < VAULT_VERSION_MIN_SUPPORTED))
                || (out.0 == VAULT_BOOT_QUARANTINE_CORRUPT && out.1 && !out.2),
            !(file_exists && file_non_empty && decrypt_and_decode_ok && persisted_version == VAULT_VERSION_CURRENT)
                || (out.0 == VAULT_BOOT_LOAD_CURRENT && !out.1 && !out.2),
            !(file_exists && file_non_empty && decrypt_and_decode_ok
                && persisted_version >= VAULT_VERSION_MIN_SUPPORTED && persisted_version < VAULT_VERSION_CURRENT)
                || (out.0 == VAULT_BOOT_MIGRATE_UPGRADE && !out.1 && out.2),
            !(file_exists && file_non_empty && decrypt_and_decode_ok && persisted_version > VAULT_VERSION_CURRENT)
                || (out.0 == VAULT_BOOT_LOAD_FORWARD_COMPAT && !out.1 && !out.2),
            !(out.1 && out.2),
        ]
    {
        if !file_exists {
            (VAULT_BOOT_CLEAN_FRESH, false, false)
        } else if !file_non_empty || !decrypt_and_decode_ok || persisted_version < VAULT_VERSION_MIN_SUPPORTED {
            (VAULT_BOOT_QUARANTINE_CORRUPT, true, false)
        } else if persisted_version < VAULT_VERSION_CURRENT {
            (VAULT_BOOT_MIGRATE_UPGRADE, false, true)
        } else if persisted_version == VAULT_VERSION_CURRENT {
            (VAULT_BOOT_LOAD_CURRENT, false, false)
        } else {
            (VAULT_BOOT_LOAD_FORWARD_COMPAT, false, false)
        }
    }

    /// S1 6NF Contact Candidate Admission Gate:
    /// admits standing friends (online or offline!), soft-followed contacts, and live online verified
    /// sessions while strictly excluding self/zero, blocked/revoked, dissolved/pending, and offline
    /// cached 2-hop FOAF manifests.
    #[inline] #[must_use]
    pub fn should_admit_contact_candidate_6nf(
        is_self_or_zero: bool,
        is_blocked_or_revoked: bool,
        is_dissolved_or_pending: bool,
        has_active_standing_edge: bool,
        is_soft_followed: bool,
        has_live_online_session: bool,
    ) -> (admit: bool)
        requires []
        ensures [
            admit == (
                !is_self_or_zero
                && !is_blocked_or_revoked
                && !is_dissolved_or_pending
                && (has_active_standing_edge || is_soft_followed || has_live_online_session)
            ),
            !is_self_or_zero || !admit,
            !is_blocked_or_revoked || !admit,
            !is_dissolved_or_pending || !admit,
            !(!is_self_or_zero && !is_blocked_or_revoked && !is_dissolved_or_pending && has_active_standing_edge) || admit,
        ]
    {
        !is_self_or_zero
            && !is_blocked_or_revoked
            && !is_dissolved_or_pending
            && (has_active_standing_edge || is_soft_followed || has_live_online_session)
    }

    /// S1 Non-Blocking Chat-Send Persistence & Background Dial Decision Kernel:
    /// returns `(do_inline_promo, spawn_bg_dial, needs_full_checkpoint)`, decoupling `O(1)` WAL
    /// message commits from full vault checkpoints and cold offline peer dials.
    #[inline] #[must_use]
    pub fn decide_chat_send_persistence_and_dial(
        partner_online_desired_mode: bool,
        partner_online_soft_needs_promo: bool,
        has_ticket_hint: bool,
        wal_needs_compact: bool,
    ) -> (out: (bool, bool, bool))
        requires []
        ensures [
            out.0 == (!partner_online_desired_mode && partner_online_soft_needs_promo),
            out.1 == (!partner_online_desired_mode && !partner_online_soft_needs_promo && has_ticket_hint),
            out.2 == wal_needs_compact,
            !(out.0 && out.1),
            !partner_online_desired_mode || (!out.0 && !out.1),
        ]
    {
        let do_inline_promo = !partner_online_desired_mode && partner_online_soft_needs_promo;
        let spawn_bg_dial = !partner_online_desired_mode && !partner_online_soft_needs_promo && has_ticket_hint;
        (do_inline_promo, spawn_bg_dial, wal_needs_compact)
    }
}

#[cfg(verus_keep_ghost)]
verus_ghost_block! {
    pub open spec fn spec_gibbs_lattice_affinity_binding_energy(
        is_self_authored: bool,
        has_recovery_counterpart: bool,
        author_trust_q16: u32,
        reaction_count: u32,
        lattice_clz: u32,
        age_minutes: u32,
    ) -> nat {
        let self_well: nat = if is_self_authored { 1_000_000nat } else { 0nat };
        let rec_well: nat = if has_recovery_counterpart { 500_000nat } else { 0nat };
        let trust_term: nat = (author_trust_q16 as nat) * 8nat;
        let capped_rx: nat = if reaction_count > 1_024u32 { 1_024nat } else { reaction_count as nat };
        let lattice_well: nat = (lattice_clz as nat) * 32_768nat;
        let well: nat = self_well + rec_well + trust_term + capped_rx * 256nat + lattice_well;
        let decay: nat = (age_minutes as nat) * 4nat;
        if well > decay { (well - decay) as nat } else { 0nat }
    }

    /// Theorem 18 (Spin-Glass Symmetry Breaking / Monotonic Lattice Well):
    pub proof fn lemma_lattice_affinity_breaks_clique_symmetry(
        is_self_authored: bool,
        has_recovery_counterpart: bool,
        author_trust_q16: u32,
        reaction_count: u32,
        clz_near: u32,
        clz_far: u32,
        age_minutes: u32,
    )
        requires
            clz_far < clz_near,
            clz_near <= 64u32,
            spec_gibbs_lattice_affinity_binding_energy(
                is_self_authored, has_recovery_counterpart, author_trust_q16, reaction_count, clz_near, age_minutes,
            ) > 0nat,
        ensures
            spec_gibbs_lattice_affinity_binding_energy(
                is_self_authored, has_recovery_counterpart, author_trust_q16, reaction_count, clz_near, age_minutes,
            ) > spec_gibbs_lattice_affinity_binding_energy(
                is_self_authored, has_recovery_counterpart, author_trust_q16, reaction_count, clz_far, age_minutes,
            ),
    {}

    pub open spec fn spec_decide_constellation_manifest_epoch(
        known_epoch: u64,
        incoming_epoch: u64,
        sig_valid: bool,
        root_vk_matches: bool,
        active_device_count: usize,
    ) -> u8 {
        if sig_valid && root_vk_matches && active_device_count >= 1usize
            && active_device_count <= MAX_CONSTELLATION_DEVICES && incoming_epoch > known_epoch
        {
            1u8
        } else {
            0u8
        }
    }

    pub open spec fn spec_verify_device_root_binding_gate(
        from_peer_eq_claimed_root: bool,
        manifest_verified: bool,
        device_in_active_set: bool,
        device_in_revoked_set: bool,
        cap_grant_valid: bool,
    ) -> bool {
        !device_in_revoked_set && (
            (from_peer_eq_claimed_root && (!manifest_verified || device_in_active_set))
            || (manifest_verified && device_in_active_set && cap_grant_valid)
        )
    }

    /// Theorem 23 (Constellation Monotonic Epoch, Device-Root Binding Non-Spoofing & Amputation):
    pub proof fn theorem_constellation_physics_and_sybil_conservation(
        known_epoch: u64,
        incoming_epoch: u64,
        sig_valid: bool,
        root_vk_matches: bool,
        active_device_count: usize,
        from_peer_eq_claimed_root: bool,
        manifest_verified: bool,
        device_in_active_set: bool,
        device_in_revoked_set: bool,
        cap_grant_valid: bool,
        online_sibling_mirrors: usize,
        dht_published: bool,
    )
        ensures
            (spec_decide_constellation_manifest_epoch(known_epoch, incoming_epoch, sig_valid, root_vk_matches, active_device_count) == 1u8)
                ==> (incoming_epoch > known_epoch && 1usize <= active_device_count && active_device_count <= MAX_CONSTELLATION_DEVICES && sig_valid && root_vk_matches),
            device_in_revoked_set ==> !spec_verify_device_root_binding_gate(
                from_peer_eq_claimed_root, manifest_verified, device_in_active_set, device_in_revoked_set, cap_grant_valid,
            ),
            (!from_peer_eq_claimed_root && !(manifest_verified && device_in_active_set && cap_grant_valid))
                ==> !spec_verify_device_root_binding_gate(
                    from_peer_eq_claimed_root, manifest_verified, device_in_active_set, device_in_revoked_set, cap_grant_valid,
                ),
            (online_sibling_mirrors >= 1usize && dht_published) ==> (online_sibling_mirrors + 1usize >= 2usize),
    {}

    pub open spec fn spec_decide_dm_custody_mutation(
        is_recipient_vault: bool,
        is_delivered: bool,
        local_purge_requested: bool,
        wm_hlc_le_purge_watermark: bool,
        remote_sender_delete_sig_valid: bool,
    ) -> u8 {
        if wm_hlc_le_purge_watermark {
            DM_CUSTODY_DROP_PURGED
        } else if local_purge_requested {
            2u8
        } else if is_recipient_vault && is_delivered {
            1u8
        } else if remote_sender_delete_sig_valid {
            2u8
        } else {
            1u8
        }
    }

    /// Theorem 28 (DM Recipient Custody Non-Destructibility & Anti-Resurrection Watermark):
    pub proof fn theorem_dm_recipient_custody_non_destructible_and_anti_resurrection(
        is_recipient_vault: bool,
        is_delivered: bool,
        local_purge_requested: bool,
        wm_hlc_le_purge_watermark: bool,
        remote_sender_delete_sig_valid: bool,
    )
        ensures
            wm_hlc_le_purge_watermark ==>
                spec_decide_dm_custody_mutation(is_recipient_vault, is_delivered, local_purge_requested, wm_hlc_le_purge_watermark, remote_sender_delete_sig_valid) == DM_CUSTODY_DROP_PURGED,
            (!wm_hlc_le_purge_watermark && local_purge_requested) ==>
                spec_decide_dm_custody_mutation(is_recipient_vault, is_delivered, local_purge_requested, wm_hlc_le_purge_watermark, remote_sender_delete_sig_valid) == 2u8,
            (!wm_hlc_le_purge_watermark && !local_purge_requested && is_recipient_vault && is_delivered) ==>
                spec_decide_dm_custody_mutation(is_recipient_vault, is_delivered, local_purge_requested, wm_hlc_le_purge_watermark, remote_sender_delete_sig_valid) == 1u8,
            spec_decide_dm_custody_mutation(true, true, false, false, true) == 1u8,
            (!wm_hlc_le_purge_watermark && !local_purge_requested && !(is_recipient_vault && is_delivered) && remote_sender_delete_sig_valid) ==>
                spec_decide_dm_custody_mutation(is_recipient_vault, is_delivered, local_purge_requested, wm_hlc_le_purge_watermark, remote_sender_delete_sig_valid) == 2u8,
    {}

    pub open spec fn spec_is_dht_author_lease_live(record_hlc_ms: u64, now_ms: u64) -> bool {
        (if now_ms <= u64::MAX - DHT_AUTHOR_MAX_FUTURE_SKEW_MS {
            record_hlc_ms <= now_ms + DHT_AUTHOR_MAX_FUTURE_SKEW_MS
        } else {
            true
        })
        && (if record_hlc_ms <= u64::MAX - DHT_AUTHOR_LEASE_TTL_MS {
            now_ms < record_hlc_ms + DHT_AUTHOR_LEASE_TTL_MS
        } else {
            true
        })
    }

    pub open spec fn spec_decide_dht_author_lease_supersede(
        sig_valid: bool,
        key_matches: bool,
        now_ms: u64,
        has_existing: bool,
        same_root: bool,
        cur_ms: u64,
        cur_log: u32,
        in_ms: u64,
        in_log: u32,
    ) -> u8 {
        if !sig_valid || !key_matches || !spec_is_dht_author_lease_live(in_ms, now_ms) {
            0u8
        } else if !has_existing {
            1u8
        } else if !spec_is_dht_author_lease_live(cur_ms, now_ms) {
            1u8
        } else if !same_root {
            0u8
        } else if in_ms > cur_ms || (in_ms == cur_ms && in_log > cur_log) {
            1u8
        } else {
            0u8
        }
    }

    /// Theorem 29 (DHT Author Lease Anti-Hijack, Orphan Evaporation & Strict Monotonicity):
    pub proof fn theorem_dht_author_lease_anti_hijack_and_orphan_evaporation(
        sig_valid: bool,
        key_matches: bool,
        now_ms: u64,
        has_existing: bool,
        same_root: bool,
        cur_ms: u64,
        cur_log: u32,
        in_ms: u64,
        in_log: u32,
    )
        ensures
            (!sig_valid || !key_matches || !spec_is_dht_author_lease_live(in_ms, now_ms)) ==>
                spec_decide_dht_author_lease_supersede(sig_valid, key_matches, now_ms, has_existing, same_root, cur_ms, cur_log, in_ms, in_log) == 0u8,
            (has_existing && !same_root && spec_is_dht_author_lease_live(cur_ms, now_ms)) ==>
                spec_decide_dht_author_lease_supersede(sig_valid, key_matches, now_ms, has_existing, same_root, cur_ms, cur_log, in_ms, in_log) == 0u8,
            (sig_valid && key_matches && spec_is_dht_author_lease_live(in_ms, now_ms) && has_existing && !spec_is_dht_author_lease_live(cur_ms, now_ms)) ==>
                spec_decide_dht_author_lease_supersede(sig_valid, key_matches, now_ms, has_existing, same_root, cur_ms, cur_log, in_ms, in_log) == 1u8,
            (cur_ms <= u64::MAX - DHT_AUTHOR_LEASE_TTL_MS && now_ms >= cur_ms + DHT_AUTHOR_LEASE_TTL_MS) ==>
                !spec_is_dht_author_lease_live(cur_ms, now_ms),
            (has_existing && same_root && spec_is_dht_author_lease_live(cur_ms, now_ms)) ==> (
                spec_decide_dht_author_lease_supersede(sig_valid, key_matches, now_ms, has_existing, same_root, cur_ms, cur_log, cur_ms, cur_log) == 0u8
                && ((spec_decide_dht_author_lease_supersede(sig_valid, key_matches, now_ms, has_existing, same_root, cur_ms, cur_log, in_ms, in_log) == 1u8)
                    ==> (in_ms > cur_ms || (in_ms == cur_ms && in_log > cur_log)))
            ),
    {}

    pub open spec fn spec_select_cloaked_dyadic_tier_bytes(raw_len: nat) -> nat {
        if raw_len <= 512nat { 512nat }
        else if raw_len <= 2_048nat { 2_048nat }
        else if raw_len <= 8_192nat { 8_192nat }
        else if raw_len <= 32_768nat { 32_768nat }
        else if raw_len <= 131_072nat { 131_072nat }
        else if raw_len <= 1_073_741_824nat { ((raw_len + 65_535nat) / 65_536nat) * 65_536nat }
        else { raw_len }
    }

    pub open spec fn spec_littles_law_sojourn_s(srtt_deliv_s: nat, rttvar_deliv_s: nat) -> nat {
        let var4: nat = rttvar_deliv_s * 4nat;
        let clamped_var4: nat = if var4 > (u64::MAX as nat) { u64::MAX as nat } else { var4 };
        let sum: nat = srtt_deliv_s + clamped_var4;
        let raw_sojourn: nat = if sum > (u64::MAX as nat) { u64::MAX as nat } else { sum };
        if raw_sojourn < 3_600nat { 3_600nat } else { raw_sojourn }
    }

    pub open spec fn spec_compute_littles_law_retention_s(
        srtt_deliv_s: nat,
        rttvar_deliv_s: nat,
        free_disk_bytes: nat,
        burden_bytes_per_s: nat,
    ) -> nat {
        let sojourn_s: nat = spec_littles_law_sojourn_s(srtt_deliv_s, rttvar_deliv_s);
        let elastic_bytes: nat = free_disk_bytes / 20nat;
        let disk_horizon_s: nat = if burden_bytes_per_s == 0nat {
            u64::MAX as nat
        } else {
            elastic_bytes / burden_bytes_per_s
        };
        let bounded: nat = if sojourn_s < disk_horizon_s { sojourn_s } else { disk_horizon_s };
        if bounded < 60nat { 60nat } else { bounded }
    }

    pub open spec fn spec_halve_step(ratio: nat, k: nat) -> (nat, nat) {
        if ratio > 1nat { (ratio / 2nat, k + 1nat) } else { (ratio, k) }
    }

    pub open spec fn spec_halve_4(ratio: nat, k: nat) -> (nat, nat) {
        let s1 = spec_halve_step(ratio, k);
        let s2 = spec_halve_step(s1.0, s1.1);
        let s3 = spec_halve_step(s2.0, s2.1);
        spec_halve_step(s3.0, s3.1)
    }

    pub open spec fn spec_compute_custody_aperture_k(burden_bytes_per_s: nat, comfort_bytes_per_s: nat) -> nat {
        if comfort_bytes_per_s == 0nat || burden_bytes_per_s <= comfort_bytes_per_s {
            0nat
        } else {
            let ratio0: nat = burden_bytes_per_s / comfort_bytes_per_s;
            let q1 = spec_halve_4(ratio0, 0nat);
            let q2 = spec_halve_4(q1.0, q1.1);
            let q3 = spec_halve_4(q2.0, q2.1);
            let q4 = spec_halve_4(q3.0, q3.1);
            q4.1
        }
    }

    pub open spec fn spec_split_spray_and_focus_quota(local_quota: u8, peer_closer_or_trusted: bool) -> (u8, u8) {
        if local_quota == 0u8 {
            (0u8, 0u8)
        } else if local_quota == 1u8 {
            if peer_closer_or_trusted { (0u8, 1u8) } else { (1u8, 0u8) }
        } else {
            let give: u8 = (local_quota / 2u8) as u8;
            let keep: u8 = (local_quota - give) as u8;
            (keep, give)
        }
    }

    pub open spec fn spec_verify_custody_nullifier_transition(
        is_cloaked: bool,
        already_nullified: bool,
        preimage_hash_matches: bool,
    ) -> bool {
        is_cloaked && !already_nullified && preimage_hash_matches
    }

    pub open spec fn spec_authorize_l2_multicast_impulse(
        app_in_foreground: bool,
        impulse_remaining_ms: u64,
    ) -> bool {
        app_in_foreground || impulse_remaining_ms > 0u64
    }

    /// Theorem 43 (OSC Cloaked Dyadic Tiers, Uncapped Little's-Law Retention, Adaptive Custody Aperture,
    /// Binary Spray-and-Focus Quota Conservation, Preimage Nullifier Idempotence, & Zero-Idle L2 Multicast Lock):
    pub proof fn theorem_osc_custody_littles_law_and_l2_impulse(
        raw_len: nat,
        srtt_deliv_s: nat,
        rttvar_deliv_s: nat,
        free_disk_bytes: nat,
        burden_bytes_per_s: nat,
        comfort_bytes_per_s: nat,
        local_quota: u8,
        peer_closer_or_trusted: bool,
        is_cloaked: bool,
        already_nullified: bool,
        preimage_hash_matches: bool,
        app_in_foreground: bool,
        impulse_remaining_ms: u64,
    )
        ensures
            spec_select_cloaked_dyadic_tier_bytes(raw_len) >= raw_len,
            raw_len <= 131_072nat ==> spec_select_cloaked_dyadic_tier_bytes(raw_len) <= 131_072nat,
            spec_compute_littles_law_retention_s(srtt_deliv_s, rttvar_deliv_s, free_disk_bytes, burden_bytes_per_s) >= 60nat,
            (burden_bytes_per_s == 0nat) ==>
                spec_compute_littles_law_retention_s(srtt_deliv_s, rttvar_deliv_s, free_disk_bytes, 0nat)
                    == spec_littles_law_sojourn_s(srtt_deliv_s, rttvar_deliv_s),
            spec_compute_custody_aperture_k(burden_bytes_per_s, comfort_bytes_per_s) <= 16nat,
            (comfort_bytes_per_s > 0nat && burden_bytes_per_s <= comfort_bytes_per_s) ==>
                spec_compute_custody_aperture_k(burden_bytes_per_s, comfort_bytes_per_s) == 0nat,
            ({
                let s = spec_split_spray_and_focus_quota(local_quota, peer_closer_or_trusted);
                &&& (s.0 as nat) + (s.1 as nat) == (local_quota as nat)
                &&& (local_quota >= 2u8 ==> (s.0 >= 1u8 && s.1 >= 1u8 && s.0 < local_quota))
            }),
            spec_verify_custody_nullifier_transition(is_cloaked, already_nullified, preimage_hash_matches)
                == (is_cloaked && !already_nullified && preimage_hash_matches),
            (!app_in_foreground && impulse_remaining_ms == 0u64) ==>
                !spec_authorize_l2_multicast_impulse(app_in_foreground, impulse_remaining_ms),
    {
        if raw_len > 131_072nat && raw_len <= 1_073_741_824nat {
            assert(((raw_len + 65_535nat) / 65_536nat) * 65_536nat >= raw_len) by (nonlinear_arith)
                requires raw_len > 131_072nat, raw_len <= 1_073_741_824nat;
        }
    }

    pub open spec fn spec_decide_osc_secret_adoption_and_mode(
        target_confirmed: bool,
        has_outbound_secret: bool,
        received_kem_pair_secret: bool,
        already_confirmed: bool,
    ) -> (u8, bool) {
        let mode = if target_confirmed && has_outbound_secret {
            OSC_CUSTODY_MODE_SYMMETRIC
        } else {
            OSC_CUSTODY_MODE_KEM_BUNDLED
        };
        (mode, received_kem_pair_secret && !already_confirmed)
    }

    pub open spec fn spec_compute_quiescent_sync_action(
        peeled_cleanly: bool,
        local_only_count: usize,
        remote_only_count: usize,
        prev_symbols_sent: usize,
        max_symbols: usize,
    ) -> (usize, usize) {
        if peeled_cleanly && local_only_count == 0usize && remote_only_count == 0usize {
            (0usize, 0usize)
        } else if peeled_cleanly {
            (0usize, local_only_count)
        } else if prev_symbols_sent >= max_symbols {
            (0usize, 0usize)
        } else {
            let next_target = if prev_symbols_sent == 0usize {
                if max_symbols < 64usize { max_symbols } else { 64usize }
            } else {
                let doubled = if prev_symbols_sent <= usize::MAX / 2usize {
                    (prev_symbols_sent * 2usize) as usize
                } else {
                    usize::MAX
                };
                if doubled > max_symbols { max_symbols } else { doubled }
            };
            let demand = if next_target >= prev_symbols_sent {
                (next_target - prev_symbols_sent) as usize
            } else {
                0usize
            };
            (demand, 0usize)
        }
    }

    pub open spec fn spec_authorize_local_board_materialization(
        local_board_opted_in: bool,
        policy_tag: u8,
        is_slashed_or_blocked: bool,
    ) -> (bool, bool) {
        if is_slashed_or_blocked {
            (false, false)
        } else if policy_tag == SCOPE_POLICY_PROXIMITY_ISLAND || policy_tag == SCOPE_POLICY_PROXIMITY_BLIND_CUSTODY {
            (local_board_opted_in && policy_tag == SCOPE_POLICY_PROXIMITY_ISLAND, true)
        } else {
            (true, true)
        }
    }

    pub open spec fn spec_emergent_gossip_fanout(scope_population: nat) -> nat {
        2nat + spec_ilog2_nat(scope_population + 1nat)
    }

    /// Proves the opted-out civic relay zero-materialization invariant.
    pub proof fn theorem_opted_out_civic_relay_zero_materialization(
        local_board_opted_in: bool,
        policy_tag: u8,
        is_slashed_or_blocked: bool,
    )
        ensures
            (!local_board_opted_in) ==> (
                !spec_authorize_local_board_materialization(local_board_opted_in, SCOPE_POLICY_PROXIMITY_ISLAND, is_slashed_or_blocked).0
                && !spec_authorize_local_board_materialization(local_board_opted_in, SCOPE_POLICY_PROXIMITY_BLIND_CUSTODY, is_slashed_or_blocked).0
            ),
            (!local_board_opted_in && !is_slashed_or_blocked) ==> (
                spec_authorize_local_board_materialization(local_board_opted_in, SCOPE_POLICY_PROXIMITY_ISLAND, is_slashed_or_blocked).1
                && spec_authorize_local_board_materialization(local_board_opted_in, SCOPE_POLICY_PROXIMITY_BLIND_CUSTODY, is_slashed_or_blocked).1
            ),
            is_slashed_or_blocked ==> (
                !spec_authorize_local_board_materialization(local_board_opted_in, policy_tag, is_slashed_or_blocked).0
                && !spec_authorize_local_board_materialization(local_board_opted_in, policy_tag, is_slashed_or_blocked).1
            ),
    {}

    /// Proves monotonic continuity of `emergent_gossip_fanout_kernel(N) == 2 + ilog2(1 + N)`.
    pub proof fn theorem_emergent_gossip_fanout_monotone(n1: usize, n2: usize)
        requires n1 <= n2,
        ensures
            spec_emergent_gossip_fanout(n1 as nat) <= spec_emergent_gossip_fanout(n2 as nat),
            spec_emergent_gossip_fanout(n1 as nat) >= 2nat,
    {
        lemma_spec_ilog2_monotone((n1 as nat) + 1nat, (n2 as nat) + 1nat);
    }
}

#[cfg(all(test, not(verus_keep_ghost)))]
mod tests {
    use super::*;

    #[test]
    fn s1_fabric_kernels_runtime_contracts() {
        assert_eq!(
            classify_vault_boot_disposition(false, false, false, 0),
            (VAULT_BOOT_CLEAN_FRESH, false, false)
        );
        assert_eq!(
            classify_vault_boot_disposition(true, false, false, 0),
            (VAULT_BOOT_QUARANTINE_CORRUPT, true, false)
        );
        assert_eq!(
            classify_vault_boot_disposition(true, true, false, VAULT_VERSION_CURRENT),
            (VAULT_BOOT_QUARANTINE_CORRUPT, true, false)
        );
        assert_eq!(
            classify_vault_boot_disposition(true, true, true, VAULT_VERSION_MIN_SUPPORTED - 1),
            (VAULT_BOOT_QUARANTINE_CORRUPT, true, false)
        );
        assert_eq!(
            classify_vault_boot_disposition(true, true, true, VAULT_VERSION_MIN_SUPPORTED),
            (VAULT_BOOT_MIGRATE_UPGRADE, false, true)
        );
        assert_eq!(
            classify_vault_boot_disposition(true, true, true, VAULT_VERSION_CURRENT),
            (VAULT_BOOT_LOAD_CURRENT, false, false)
        );
        assert_eq!(
            classify_vault_boot_disposition(true, true, true, VAULT_VERSION_CURRENT + 1),
            (VAULT_BOOT_LOAD_FORWARD_COMPAT, false, false)
        );

        // Offline standing friend admitted; offline cached 2-hop FOAF excluded
        assert!(should_admit_contact_candidate_6nf(false, false, false, true, false, false));
        assert!(should_admit_contact_candidate_6nf(false, false, false, false, true, false));
        assert!(should_admit_contact_candidate_6nf(false, false, false, false, false, true));
        assert!(!should_admit_contact_candidate_6nf(false, false, false, false, false, false));
        assert!(!should_admit_contact_candidate_6nf(true, false, false, true, true, true));
        assert!(!should_admit_contact_candidate_6nf(false, true, false, true, true, true));
        assert!(!should_admit_contact_candidate_6nf(false, false, true, true, true, true));

        // Chat send persistence & non-blocking background dial
        assert_eq!(
            decide_chat_send_persistence_and_dial(true, true, true, false),
            (false, false, false)
        );
        assert_eq!(
            decide_chat_send_persistence_and_dial(false, true, true, false),
            (true, false, false)
        );
        assert_eq!(
            decide_chat_send_persistence_and_dial(false, false, true, true),
            (false, true, true)
        );

        let indict_order = plan_indictment_effect_execution_order_kernel(true, true, true, true);
        assert!(indict_order.tier3_slash_phase < indict_order.silent_purge_phase);
        assert!(indict_order.silent_purge_phase < indict_order.group_evict_phase);
        assert!(indict_order.group_evict_phase < indict_order.contact_policy_sync_phase);
        let skip_order = plan_indictment_effect_execution_order_kernel(false, false, false, false);
        assert_eq!(
            skip_order,
            IndictmentEffectPhasePlan {
                tier3_slash_phase: INDICT_PHASE_SKIP,
                silent_purge_phase: INDICT_PHASE_SKIP,
                group_evict_phase: INDICT_PHASE_SKIP,
                contact_policy_sync_phase: INDICT_PHASE_SKIP,
            }
        );
    }
}
