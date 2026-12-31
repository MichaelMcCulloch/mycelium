// SPDX-License-Identifier: AGPL-3.0-or-later
#![cfg_attr(not(verus_keep_ghost), forbid(unsafe_code))]
#![allow(unexpected_cfgs)]
//! Single-AST Private-State Sans-I/O Fabric Mealy Machines & Linear Witnesses (`verified_fabric_fsm`).
//!
//! Formally proves and executes in production:
//! 1. [`VerifiedSessionGateMachine`], [`VerifiedQuarantinedLinkMealy`], and move-only linear
//!    [`VerifiedManifestWitness`]: bounded `<= 256` session slots (evicting oldest `Revoked`
//!    tombstone first), strict Lyapunov decay `Φ = hello_retry_budget <= 6` (`400..6400 ms`
//!    exponential backoff; `terminal_denial` or `budget == 0 -> Evict` with `0` emissions;
//!    `parked_cold -> 0` emissions), and `Quarantined -> Active` promotion impossibility without
//!    a linear [`VerifiedManifestWitness`].
//! 2. [`VerifiedRatelessSyncMachine`] and move-only linear [`FabricSendPermit`]: bounded `<= 256`
//!    peers, `<= 65_536` [`DigestArena`] slots with panic-free GC/recycle, `demand_cells <= 512`,
//!    and **Quiescent Zero-Delta Absorption** (`peel_equal_or_empty ==> 0` sync permits minted).
//! 3. [`VerifiedOscCustodyMachine`] and move-only linear [`VerifiedNullifierPreimageWitness`]:
//!    `custodian_capsules <= 8_192`, `nullified_tombstones <= 4_096`, Little's-Law disk budget,
//!    Spray-and-Focus quota conservation (`keep + give == quota`), 1-RTT `min(sa, sb)` pairwise
//!    OSC secret join-semilattice commutativity/idempotence/associativity, and nullifier tombstone
//!    dominance (`BLAKE3(preimage) == nullifier`).
//! 4. [`VerifiedRecoveryProbeMealy`]: passivity Lyapunov potential `Φ = remaining_probe_rounds <= 6`;
//!    every autonomous probe pulse strictly decrements `Φ`, and `Φ == 0 || recovered ==> 0` packets.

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
                #[derive(Copy, Clone, PartialEq, Eq)]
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
            #[derive(Copy, Clone, Debug, PartialEq, Eq)]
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

macro_rules! dual_linear_structs {
    (
        $(
            $(#[$meta:meta])*
            $vis:vis struct $name:ident {
                $(
                    $(#[$fmeta:meta])*
                    $fname:ident : $fty:ty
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
                        $fname : $fty,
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
                    $fname : $fty,
                )*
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
                clippy::manual_checked_ops,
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
        impl const $ty:ty {
            $(
                $(#[$meta:meta])*
                $vis:vis const fn $name:ident ( $($args:tt)* ) -> ( $ret_name:ident : $ret_ty:ty )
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
                #[allow(
                    clippy::manual_range_contains,
                    clippy::manual_clamp,
                    clippy::manual_checked_ops,
                    clippy::too_many_arguments
                )]
                $(#[$meta])*
                $vis const fn $name ( $($args)* ) -> $ret_ty
                $body
            )*
        }
    };
    (
        impl $ty:ty {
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
                #[allow(
                    clippy::manual_range_contains,
                    clippy::manual_clamp,
                    clippy::manual_checked_ops,
                    clippy::too_many_arguments
                )]
                $(#[$meta])*
                $vis fn $name ( $($args)* ) -> $ret_ty
                $body
            )*
        }
    };
}

dual_consts! {
    /// Hard capacity bound on `SessionGateTable` entries and manifest-digest cache (`256`).
    pub const MAX_SESSION_GATE_PEERS: usize = 256;
    /// Maximum autonomous `PrincipalHello` retry budget per quarantined link (`6`).
    pub const MAX_HELLO_RETRY_BUDGET: u8 = 6;
    /// Initial exponential backoff delay for quarantined `PrincipalHello` retries (`400` ms).
    pub const HELLO_BASE_BACKOFF_MS: u64 = 400;
    /// Maximum exponential backoff delay for quarantined `PrincipalHello` retries (`6,400` ms).
    pub const HELLO_MAX_BACKOFF_MS: u64 = 6_400;
    /// Quarantined retry action: parked cold or waiting (`0` packets emitted).
    pub const SESSION_RETRY_ACTION_PARKED: u8 = 0;
    /// Quarantined retry action: emit exactly one `PrincipalHello` retry (`1` packet emitted).
    pub const SESSION_RETRY_ACTION_EMIT_HELLO: u8 = 1;
    /// Quarantined retry action: terminal denial or exhausted budget -> immediate eviction (`0` packets).
    pub const SESSION_RETRY_ACTION_EVICT: u8 = 2;
    /// Session table slot admission verdict: admitted with free capacity (`< 256`).
    pub const SESSION_SLOT_ADMIT_FREE: u8 = 0;
    /// Session table slot admission verdict: evict oldest `Revoked` tombstone first (`== 256`).
    pub const SESSION_SLOT_EVICT_OLDEST_REVOKED: u8 = 1;
    /// Session table slot admission verdict: evict oldest `Unverified` quarantined link (`== 256`, `0` revoked).
    pub const SESSION_SLOT_EVICT_OLDEST_QUARANTINED: u8 = 2;
    /// Session table slot admission verdict: reject new unverified peer when all `256` slots are `Active`.
    pub const SESSION_SLOT_REJECT_ALL_ACTIVE: u8 = 3;

    /// Hard capacity bound on `RatelessSyncTable` per-peer sketches and quiescent set (`256`).
    pub const MAX_RATELESS_PEERS: usize = 256;
    /// Hard upper bound on cumulative rateless IBLT demand cells per sync round (`512`).
    pub const MAX_RATELESS_DEMAND_CELLS: usize = 512;
    /// Initial prefix rateless IBLT cell count (`64`).
    pub const RATELESS_INITIAL_CELLS: usize = 64;
    /// Serialized wire footprint per `SketchCell` (`44` bytes).
    pub const RATELESS_CELL_WIRE_BYTES: usize = 44;
    /// Hard capacity bound on `DigestArena` slots & free-list (`65,536`).
    pub const MAX_DIGEST_ARENA_SLOTS: usize = 65_536;
    /// `DigestArena` intern decision: reuse slot from `free_list`.
    pub const ARENA_INTERN_POP_FREE: u8 = 0;
    /// `DigestArena` intern decision: append fresh slot (`slots_len < 65_536`).
    pub const ARENA_INTERN_PUSH_NEW: u8 = 1;
    /// `DigestArena` intern decision: arena full (`65,536` live slots), trigger GC / oldest recycle.
    pub const ARENA_INTERN_NEEDS_RECYCLE: u8 = 2;

    /// Hard capacity bound on `OscCustodyStore::custodian_capsules` (`8,192`).
    pub const MAX_OSC_CUSTODIAN_CAPSULES: usize = 8_192;
    /// Hard capacity bound on retained nullified custody tombstones (`4,096`).
    pub const MAX_OSC_NULLIFIED_TOMBSTONES: usize = 4_096;
    /// Hard capacity bound on `OscCustodyStore::pairwise_osc_secrets` (`4,096`).
    pub const MAX_OSC_PAIRWISE_SECRETS: usize = 4_096;
    /// Hard capacity bound on `OscCustodyStore::osc_receive_keys` (`8,192`).
    pub const MAX_OSC_RECEIVE_KEYS: usize = 8_192;
    /// Hard capacity bound on `OscCustodyStore::confirmed_osc_roots` (`4,096`).
    pub const MAX_OSC_CONFIRMED_ROOTS: usize = 4_096;
    /// Hard capacity bound on `OscCustodyStore::outbound_custody_trackers` (`4,096`).
    pub const MAX_OSC_OUTBOUND_TRACKERS: usize = 4_096;
    /// Hard capacity bound on `OscCustodyStore::acked_custody_entities` (`16,384`).
    pub const MAX_OSC_ACKED_ENTITIES: usize = 16_384;
    /// Hard capacity bound on `purged_bao_roots` across custody, transfer, kernel, and hub (`4,096`).
    pub const MAX_PURGED_BAO_ROOTS: usize = 4_096;
    /// Hard capacity bound on `purged_custody_entities` (`16,384`).
    pub const MAX_OSC_PURGED_ENTITIES: usize = 16_384;

    /// Maximum autonomous recovery probe pulses (`Φ <= 6`).
    pub const MAX_RECOVERY_PROBE_ROUNDS: u8 = 6;

    /// Hard capacity bound on `BaoTransferTables::inbound` (`64`).
    pub const MAX_BAO_INBOUND_SESSIONS: usize = 64;
    /// Hard capacity bound on `BaoTransferTables::outbound` (`128`).
    pub const MAX_BAO_OUTBOUND_SESSIONS: usize = 128;
    /// Hard capacity bound on `AirShareSessionManager::receive_windows` (`8`).
    pub const MAX_AIRSHARE_RECEIVE_WINDOWS: usize = 8;
    /// Hard capacity bound on `AirShareSessionManager::pending_offers` (`32`).
    pub const MAX_AIRSHARE_PENDING_OFFERS: usize = 32;
    /// Hard capacity bound on `AirShareSessionManager::outbound_offers` (`32`).
    pub const MAX_AIRSHARE_OUTBOUND_OFFERS: usize = 32;

    /// Hard capacity bound on `FabricCoreKernel::capsules` (`65,536`).
    pub const MAX_KERNEL_CAPSULES: usize = 65_536;
    /// Aggregate serialized capsule + plaintext RAM/vault budget (`24 MiB`, strictly inside `32 MiB` `.mycenc` limit).
    pub const MAX_KERNEL_SERIALIZED_BUDGET_BYTES: usize = 24 * 1024 * 1024;
    /// Hard capacity bound on `known_root_vks` and `known_root_kem_eks` (`4,096`).
    pub const MAX_KERNEL_KNOWN_ROOT_KEYS: usize = 4_096;
    /// Hard capacity bound on `peer_device_manifests` (`4,096`).
    pub const MAX_KERNEL_PEER_MANIFESTS: usize = 4_096;
    /// Hard capacity bound on `scope_commits` tracked scopes (`1,024`).
    pub const MAX_KERNEL_SCOPE_COMMIT_SCOPES: usize = 1_024;
    /// Hard capacity bound on retained epoch commits per scope (`16`).
    pub const MAX_KERNEL_COMMITS_PER_SCOPE: usize = 16;
    /// Hard capacity bound on `local_scope_anchors` (`8,192`).
    pub const MAX_KERNEL_LOCAL_SCOPE_ANCHORS: usize = 8_192;
    /// Hard capacity bound on each `ContactPolicyState` root set (`4,096`).
    pub const MAX_CONTACT_POLICY_SET_ENTRIES: usize = 4_096;
    /// Hard capacity bound on `purged_entities` and `purged_keys` (`16,384`).
    pub const MAX_KERNEL_PURGED_ENTRIES: usize = 16_384;
    /// Hard capacity bound on `app_states` namespaces (`64`).
    pub const MAX_KERNEL_APP_STATES: usize = 64;
    /// Hard capacity bound on `deterministic_pair_seeds` (`4,096`).
    pub const MAX_KERNEL_PAIR_SEEDS: usize = 4_096;
    /// Hard capacity bound on `last_friend_ticket_uris` and `last_recovered_friend_tickets` (`1,024`).
    pub const MAX_KERNEL_FRIEND_TICKETS: usize = 1_024;
    /// Hard capacity bound on `blocked_pseudonyms` (`4,096`).
    pub const MAX_KERNEL_BLOCKED_PSEUDONYMS: usize = 4_096;
    /// Hard capacity bound on `known_cas_cids` (`16,384`).
    pub const MAX_KNOWN_CAS_CIDS: usize = 16_384;

    /// Hard capacity bound on `MeshState::last_manual_pulse_by_peer` (`256`).
    pub const MAX_MESH_MANUAL_PULSE_PEERS: usize = 256;
    /// Hard capacity bound on `peer_active_contact_roots` outer peers (`256`).
    pub const MAX_MESH_PEER_CONTACT_ROOTS_PEERS: usize = 256;
    /// Hard capacity bound on `peer_active_contact_roots` inner roots per peer (`512`).
    pub const MAX_MESH_CONTACT_ROOTS_PER_PEER: usize = 512;
    /// Hard capacity bound on `dht_author_records` / `directory_records` (`4,096`).
    pub const MAX_DHT_AUTHOR_RECORDS: usize = 4_096;
    /// Hard capacity bound on `MeshState::relay_addrs` (`16`).
    pub const MAX_MESH_RELAY_ADDRS: usize = 16;
    /// Hard capacity bound on `MeshState::pending_wal_entries` before auto-flush (`512`).
    pub const MAX_MESH_PENDING_WAL_ENTRIES: usize = 512;
    /// Hard capacity bound on `MeshState::pending_undecrypted_capsules` outer scopes (`256`).
    pub const MAX_MESH_PENDING_UNDECRYPTED_SCOPES: usize = 256;
    /// Hard capacity bound on `MeshState::pending_undecrypted_capsules` per scope (`64`).
    pub const MAX_MESH_PENDING_UNDECRYPTED_PER_SCOPE: usize = 64;
    /// Hard capacity bound on `InFlightRecovery::waiters` (`64`).
    pub const MAX_RECOVERY_WAITERS: usize = 64;

    /// Hard capacity bound on `HubInner::clients` (`1,024`).
    pub const MAX_HUB_CLIENTS: usize = 1_024;
    /// Hard capacity bound on `HubInner::records` and `cold_boot_records` (`65,536`).
    pub const MAX_HUB_RECORDS: usize = 65_536;
    /// Hard capacity bound on `HubInner::tickets` and `recovery_anchors` (`4,096`).
    pub const MAX_HUB_TICKETS: usize = 4_096;

    /// `PrincipalHello` admission reply decision: emit no reply (Flight 3 termination).
    pub const HELLO_ADMIT_REPLY_NONE: u8 = 0;
    /// `PrincipalHello` admission reply decision: emit `HelloDirection::Reply` (`is_reply = true`).
    pub const HELLO_ADMIT_REPLY_AS_REPLY: u8 = 1;
    /// `PrincipalHello` admission reply decision: emit `HelloDirection::Initial` (`is_reply = false`)
    /// on a strict `1 -> 0` downward mutual-attestation drop to recover from out-of-order pre-admission packets.
    pub const HELLO_ADMIT_REPLY_AS_INITIAL_REFRESH: u8 = 2;
    /// Hard capacity bound on `HubInner::revoked_devices` and `indicted_entities` (`16,384`).
    pub const MAX_HUB_REVOKED_DEVICES: usize = 16_384;
}

dual_value_structs! {
    /// Deterministic output of one autonomous `PrincipalHello` retry tick on a quarantined link.
    pub struct SessionRetryStepOut {
        pub action: u8,
        pub emit_packets: u8,
        pub inline_full_manifest: bool,
        pub next_backoff_ms: u64,
    }

    /// Conserved binary Spray-and-Focus quota split (`keep + give == quota`).
    pub struct CustodySpraySplit {
        pub keep: u8,
        pub give: u8,
        pub did_split: bool,
    }

    /// Confluent 1-RTT `min(sa, sb)` pairwise OSC secret join-semilattice transition output.
    pub struct OscHelloJoinOut {
        pub chosen_secret: [u8; 32],
        pub adopt_incoming: bool,
        pub mark_confirmed: bool,
        pub need_echo: bool,
    }

    /// Deterministic output of one autonomous recovery probe tick on [`VerifiedRecoveryProbeMealy`].
    pub struct RecoveryProbeStepOut {
        pub should_emit_probe: bool,
        pub packets_authorized: u8,
        pub remaining_rounds: u8,
    }
}

dual_linear_structs! {
    /// Move-only linear manifest verification witness required to promote `Quarantined -> Active`
    /// inside [`VerifiedSessionGateMachine`].
    ///
    /// Fields are strictly private and `!Copy`/`!Clone`; can only be minted by
    /// [`VerifiedManifestWitness::try_mint`] after verifying signature, device active membership,
    /// root binding, digest equality, non-revocation/non-blocking, and non-regressing epoch.
    #[derive(Debug, PartialEq, Eq)]
    pub struct VerifiedManifestWitness {
        verified_device_id: [u8; 32],
        verified_root_id: [u8; 32],
        manifest_epoch: u64,
    }

    /// Per-link quarantined `PrincipalHello` retry Mealy machine enforcing Lyapunov decay
    /// `Φ = hello_retry_budget <= 6` and exponential backoff in `[400, 6_400]` ms.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct VerifiedQuarantinedLinkMealy {
        hello_retry_budget: u8,
        attempts_made: u8,
        last_backoff_ms: u64,
    }

    /// Private-state `SessionGateTable` Mealy machine enforcing `<= 256` total session entries
    /// (evicting oldest `Revoked` tombstone first), `<= 256` manifest-digest cache slots, and
    /// linear [`VerifiedManifestWitness`]-gated `Quarantined -> Active` promotion.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct VerifiedSessionGateMachine {
        quarantined_count: usize,
        active_count: usize,
        revoked_count: usize,
        manifest_cache_count: usize,
    }

    /// Move-only linear sync emission permit minted exclusively by [`VerifiedRatelessSyncMachine`]
    /// when algebraic IBLT peeling reveals a non-zero delta or bounded rateless extension window.
    ///
    /// Structurally unmintable on quiescent zero-delta (`peel_equal_or_empty ==> None`).
    #[derive(Debug, PartialEq, Eq)]
    pub struct FabricSendPermit {
        demand_cells: usize,
        push_capsules: usize,
        wanted_remote_digests: usize,
        next_window_end: usize,
        wire_bytes: u128,
    }

    /// Private-state rateless set-reconciliation & [`DigestArena`] Mealy machine enforcing
    /// `<= 256` peers, `<= 65_536` arena slots, `demand_cells <= 512`, and Quiescent Zero-Delta Absorption.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct VerifiedRatelessSyncMachine {
        tracked_peers: usize,
        quiescent_peers: usize,
        arena_live_slots: usize,
        arena_free_slots: usize,
    }

    /// Move-only linear preimage witness proving `is_cloaked && !already_nullified && BLAKE3(preimage) == nullifier`.
    #[derive(Debug, PartialEq, Eq)]
    pub struct VerifiedNullifierPreimageWitness {
        preimage: [u8; 32],
        nullifier_entity_id: [u8; 32],
    }

    /// Private-state Oblivious Spacetime Custody Mealy machine enforcing `custodian_capsules <= 8_192`,
    /// `nullified_tombstones <= 4_096`, Little's-Law disk budget, Spray-and-Focus quota conservation,
    /// 1-RTT `min(sa, sb)` join-semilattice confluence, and nullifier tombstone dominance.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct VerifiedOscCustodyMachine {
        live_capsules: usize,
        nullified_tombstones: usize,
        pairwise_secrets_len: usize,
        receive_keys_len: usize,
        confirmed_roots_len: usize,
        outbound_trackers_len: usize,
        acked_entities_len: usize,
        purged_bao_roots_len: usize,
        purged_entities_len: usize,
    }

    /// Private-state autonomous self-recovery probe Mealy machine enforcing passivity potential
    /// `Φ = remaining_probe_rounds <= 6` and `Φ == 0 || recovered ==> 0` packet emissions.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct VerifiedRecoveryProbeMealy {
        remaining_probe_rounds: u8,
        recovered: bool,
    }
}

#[cfg(verus_keep_ghost)]
verus_ghost_block! {
    proof fn lemma_usize_mul_u128_bound(a: usize, b: usize, c: usize)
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

    proof fn lemma_littles_law_disk_budget(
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
        if burden_bps == 0u64 {
            assert(((burden_bps as nat) * (retain_s as nat)) == 0nat) by (nonlinear_arith)
                requires burden_bps == 0u64,;
        } else {
            assert(((burden_bps as nat) * (disk_horizon_s as nat)) <= elastic) by (nonlinear_arith)
                requires
                    (burden_bps as nat) > 0nat,
                    (disk_horizon_s as nat) == elastic / (burden_bps as nat),
            ;
            if retain_s > 60u64 {
                assert(retain_s <= disk_horizon_s);
                assert(((burden_bps as nat) * (retain_s as nat)) <= ((burden_bps as nat) * (disk_horizon_s as nat)))
                    by (nonlinear_arith)
                    requires retain_s <= disk_horizon_s,;
            }
            if ((free_disk_bytes as nat) / 20nat) >= 60nat * (burden_bps as nat) {
                assert(elastic == (free_disk_bytes as nat) / 20nat);
                if retain_s == 60u64 {
                    assert(((burden_bps as nat) * 60nat) <= elastic) by (nonlinear_arith)
                        requires elastic >= 60nat * (burden_bps as nat),;
                } else {
                    assert(retain_s <= disk_horizon_s);
                    assert(((burden_bps as nat) * (retain_s as nat)) <= ((burden_bps as nat) * (disk_horizon_s as nat)))
                        by (nonlinear_arith)
                        requires retain_s <= disk_horizon_s,;
                }
            }
        }
    }

    pub open spec fn spec_hello_backoff_ms(attempt: u8) -> u64 {
        if attempt == 0u8 { 400u64 }
        else if attempt == 1u8 { 800u64 }
        else if attempt == 2u8 { 1_600u64 }
        else if attempt == 3u8 { 3_200u64 }
        else { 6_400u64 }
    }

    pub open spec fn spec_chunk4_cmp(
        a0: u8, a1: u8, a2: u8, a3: u8,
        b0: u8, b1: u8, b2: u8, b3: u8,
    ) -> i8 {
        if a0 != b0 { if a0 < b0 { -1i8 } else { 1i8 } }
        else if a1 != b1 { if a1 < b1 { -1i8 } else { 1i8 } }
        else if a2 != b2 { if a2 < b2 { -1i8 } else { 1i8 } }
        else if a3 != b3 { if a3 < b3 { -1i8 } else { 1i8 } }
        else { 0i8 }
    }

    pub open spec fn spec_bytes32_cmp(a: [u8; 32], b: [u8; 32]) -> i8 {
        let c0 = spec_chunk4_cmp(a[0], a[1], a[2], a[3], b[0], b[1], b[2], b[3]);
        if c0 != 0i8 { c0 } else {
            let c1 = spec_chunk4_cmp(a[4], a[5], a[6], a[7], b[4], b[5], b[6], b[7]);
            if c1 != 0i8 { c1 } else {
                let c2 = spec_chunk4_cmp(a[8], a[9], a[10], a[11], b[8], b[9], b[10], b[11]);
                if c2 != 0i8 { c2 } else {
                    let c3 = spec_chunk4_cmp(a[12], a[13], a[14], a[15], b[12], b[13], b[14], b[15]);
                    if c3 != 0i8 { c3 } else {
                        let c4 = spec_chunk4_cmp(a[16], a[17], a[18], a[19], b[16], b[17], b[18], b[19]);
                        if c4 != 0i8 { c4 } else {
                            let c5 = spec_chunk4_cmp(a[20], a[21], a[22], a[23], b[20], b[21], b[22], b[23]);
                            if c5 != 0i8 { c5 } else {
                                let c6 = spec_chunk4_cmp(a[24], a[25], a[26], a[27], b[24], b[25], b[26], b[27]);
                                if c6 != 0i8 { c6 } else {
                                    spec_chunk4_cmp(a[28], a[29], a[30], a[31], b[28], b[29], b[30], b[31])
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    pub open spec fn spec_bytes32_eq(a: [u8; 32], b: [u8; 32]) -> bool {
        spec_bytes32_cmp(a, b) == 0i8
    }

    pub open spec fn spec_bytes32_lt(a: [u8; 32], b: [u8; 32]) -> bool {
        spec_bytes32_cmp(a, b) < 0i8
    }

    pub open spec fn spec_join_osc_secrets_32(sa: [u8; 32], sb: [u8; 32]) -> [u8; 32] {
        if spec_bytes32_lt(sb, sa) { sb } else { sa }
    }

    proof fn lemma_bytes32_cmp_total_order(a: [u8; 32], b: [u8; 32], c: [u8; 32])
        ensures
            spec_bytes32_cmp(a, a) == 0i8,
            (spec_bytes32_cmp(a, b) == 0i8) <==> (a@ == b@),
            spec_bytes32_cmp(a, b) == -spec_bytes32_cmp(b, a),
            (spec_bytes32_lt(a, b) && spec_bytes32_lt(b, c)) ==> spec_bytes32_lt(a, c),
    {
        if spec_bytes32_cmp(a, b) == 0i8 {
            vstd::seq_lib::assert_seqs_equal!(a@ == b@);
        }
    }

    /// Proves that 32-byte `min(sa, sb)` forms a bounded join-semilattice (idempotent,
    /// commutative, associative) and converges in 1 RTT across simultaneous and asymmetric
    /// `PrincipalHello` exchanges with zero oscillation.
    #[verifier::spinoff_prover]
    pub proof fn theorem_osc_secret_32_semilattice_and_1rtt_confluence(
        sa: [u8; 32],
        sb: [u8; 32],
        sc: [u8; 32],
    )
        ensures
            // 1. Idempotence
            spec_join_osc_secrets_32(sa, sa) == sa,
            // 2. Commutativity
            spec_join_osc_secrets_32(sa, sb)@ == spec_join_osc_secrets_32(sb, sa)@,
            // 3. Associativity
            spec_join_osc_secrets_32(spec_join_osc_secrets_32(sa, sb), sc)@
                == spec_join_osc_secrets_32(sa, spec_join_osc_secrets_32(sb, sc))@,
            // 4. 1-RTT Simultaneous Hello Confluence: after 1 RTT both peers hold min(sa, sb)
            //    and emit 0 further echoes.
            ({
                let a1 = spec_join_osc_secrets_32(sa, sb);
                let b1 = spec_join_osc_secrets_32(sb, sa);
                &&& a1@ == b1@
                &&& spec_join_osc_secrets_32(a1, b1)@ == a1@
                &&& !spec_bytes32_lt(b1, a1)
                &&& !spec_bytes32_lt(a1, b1)
            }),
    {
        lemma_bytes32_cmp_total_order(sa, sb, sc);
        lemma_bytes32_cmp_total_order(sb, sa, sc);
        lemma_bytes32_cmp_total_order(sa, sc, sb);
        lemma_bytes32_cmp_total_order(sc, sb, sa);
        let a1 = spec_join_osc_secrets_32(sa, sb);
        let b1 = spec_join_osc_secrets_32(sb, sa);
        lemma_bytes32_cmp_total_order(a1, b1, a1);
    }

    impl VerifiedManifestWitness {
        pub closed spec fn spec_device_id(&self) -> [u8; 32] { self.verified_device_id }
        pub closed spec fn spec_root_id(&self) -> [u8; 32] { self.verified_root_id }
        pub closed spec fn spec_manifest_epoch(&self) -> u64 { self.manifest_epoch }
        pub open spec fn wf(&self) -> bool { self.spec_manifest_epoch() >= 1u64 }
    }

    impl VerifiedQuarantinedLinkMealy {
        pub closed spec fn spec_budget(&self) -> u8 { self.hello_retry_budget }
        pub closed spec fn spec_attempts(&self) -> u8 { self.attempts_made }
        pub closed spec fn spec_backoff_ms(&self) -> u64 { self.last_backoff_ms }

        /// Law I: Structural Well-Formedness (`budget + attempts == 6`, backoff in `[400, 6400]` ms).
        pub open spec fn wf(&self) -> bool {
            &&& self.spec_budget() <= MAX_HELLO_RETRY_BUDGET
            &&& self.spec_attempts() <= MAX_HELLO_RETRY_BUDGET
            &&& (self.spec_budget() as nat) + (self.spec_attempts() as nat) == (MAX_HELLO_RETRY_BUDGET as nat)
            &&& HELLO_BASE_BACKOFF_MS <= self.spec_backoff_ms()
            &&& self.spec_backoff_ms() <= HELLO_MAX_BACKOFF_MS
        }

        /// Law II: Passivity Lyapunov Potential `Φ = hello_retry_budget <= 6`.
        pub open spec fn phi(&self) -> nat {
            self.spec_budget() as nat
        }
    }

    impl VerifiedSessionGateMachine {
        pub closed spec fn spec_quarantined(&self) -> usize { self.quarantined_count }
        pub closed spec fn spec_active(&self) -> usize { self.active_count }
        pub closed spec fn spec_revoked(&self) -> usize { self.revoked_count }
        pub closed spec fn spec_manifest_cache(&self) -> usize { self.manifest_cache_count }
        pub open spec fn spec_total_entries(&self) -> nat {
            (self.spec_quarantined() as nat) + (self.spec_active() as nat) + (self.spec_revoked() as nat)
        }

        /// Law I: Bounded `entries <= 256` and `peer_known_local_manifest <= 256`.
        pub open spec fn wf(&self) -> bool {
            &&& self.spec_total_entries() <= (MAX_SESSION_GATE_PEERS as nat)
            &&& self.spec_manifest_cache() <= MAX_SESSION_GATE_PEERS
        }
    }

    impl FabricSendPermit {
        pub closed spec fn spec_demand_cells(&self) -> usize { self.demand_cells }
        pub closed spec fn spec_push_capsules(&self) -> usize { self.push_capsules }
        pub closed spec fn spec_wanted_remote(&self) -> usize { self.wanted_remote_digests }
        pub closed spec fn spec_next_window_end(&self) -> usize { self.next_window_end }
        pub closed spec fn spec_wire_bytes(&self) -> u128 { self.wire_bytes }

        pub open spec fn wf(&self) -> bool {
            &&& self.spec_demand_cells() <= MAX_RATELESS_DEMAND_CELLS
            &&& self.spec_next_window_end() <= MAX_RATELESS_DEMAND_CELLS
            &&& (self.spec_wire_bytes() as nat) == (self.spec_next_window_end() as nat) * (RATELESS_CELL_WIRE_BYTES as nat)
            &&& (self.spec_demand_cells() > 0usize || self.spec_push_capsules() > 0usize || self.spec_wanted_remote() > 0usize)
        }
    }

    impl VerifiedRatelessSyncMachine {
        pub closed spec fn spec_tracked_peers(&self) -> usize { self.tracked_peers }
        pub closed spec fn spec_quiescent_peers(&self) -> usize { self.quiescent_peers }
        pub closed spec fn spec_arena_live(&self) -> usize { self.arena_live_slots }
        pub closed spec fn spec_arena_free(&self) -> usize { self.arena_free_slots }

        /// Law I: Bounded `tracked_peers <= 256`, `quiescent_peers <= 256`, and `arena_live + arena_free <= 65_536`.
        pub open spec fn wf(&self) -> bool {
            &&& self.spec_tracked_peers() <= MAX_RATELESS_PEERS
            &&& self.spec_quiescent_peers() <= MAX_RATELESS_PEERS
            &&& self.spec_arena_live() <= MAX_DIGEST_ARENA_SLOTS
            &&& self.spec_arena_free() <= MAX_DIGEST_ARENA_SLOTS
            &&& (self.spec_arena_live() as nat) + (self.spec_arena_free() as nat) <= (MAX_DIGEST_ARENA_SLOTS as nat)
        }
    }

    impl VerifiedNullifierPreimageWitness {
        pub closed spec fn spec_preimage(&self) -> [u8; 32] { self.preimage }
        pub closed spec fn spec_nullifier(&self) -> [u8; 32] { self.nullifier_entity_id }
        pub open spec fn wf(&self) -> bool { true }
    }

    impl VerifiedOscCustodyMachine {
        pub closed spec fn spec_live_capsules(&self) -> usize { self.live_capsules }
        pub closed spec fn spec_nullified_tombstones(&self) -> usize { self.nullified_tombstones }
        pub closed spec fn spec_pairwise_secrets(&self) -> usize { self.pairwise_secrets_len }
        pub closed spec fn spec_receive_keys(&self) -> usize { self.receive_keys_len }
        pub closed spec fn spec_confirmed_roots(&self) -> usize { self.confirmed_roots_len }
        pub closed spec fn spec_outbound_trackers(&self) -> usize { self.outbound_trackers_len }
        pub closed spec fn spec_acked_entities(&self) -> usize { self.acked_entities_len }
        pub closed spec fn spec_purged_bao_roots(&self) -> usize { self.purged_bao_roots_len }
        pub closed spec fn spec_purged_entities(&self) -> usize { self.purged_entities_len }

        pub open spec fn spec_total_capsules(&self) -> nat {
            (self.spec_live_capsules() as nat) + (self.spec_nullified_tombstones() as nat)
        }

        /// Law I: Hard-capped `custodian_capsules <= 8_192`, `nullified_tombstones <= 4_096`, and auxiliary tables.
        pub open spec fn wf(&self) -> bool {
            &&& self.spec_total_capsules() <= (MAX_OSC_CUSTODIAN_CAPSULES as nat)
            &&& self.spec_nullified_tombstones() <= MAX_OSC_NULLIFIED_TOMBSTONES
            &&& self.spec_pairwise_secrets() <= MAX_OSC_PAIRWISE_SECRETS
            &&& self.spec_receive_keys() <= MAX_OSC_RECEIVE_KEYS
            &&& self.spec_confirmed_roots() <= MAX_OSC_CONFIRMED_ROOTS
            &&& self.spec_outbound_trackers() <= MAX_OSC_OUTBOUND_TRACKERS
            &&& self.spec_acked_entities() <= MAX_OSC_ACKED_ENTITIES
            &&& self.spec_purged_bao_roots() <= MAX_PURGED_BAO_ROOTS
            &&& self.spec_purged_entities() <= MAX_OSC_PURGED_ENTITIES
        }
    }

    impl VerifiedRecoveryProbeMealy {
        pub closed spec fn spec_remaining(&self) -> u8 { self.remaining_probe_rounds }
        pub closed spec fn spec_recovered(&self) -> bool { self.recovered }

        /// Law I: `remaining_probe_rounds <= 6` and `recovered ==> remaining_probe_rounds == 0`.
        pub open spec fn wf(&self) -> bool {
            &&& self.spec_remaining() <= MAX_RECOVERY_PROBE_ROUNDS
            &&& (self.spec_recovered() ==> self.spec_remaining() == 0u8)
        }

        /// Law II: Passivity Lyapunov Potential `Φ = remaining_probe_rounds <= 6`.
        pub open spec fn phi(&self) -> nat {
            self.spec_remaining() as nat
        }
    }
}

dual_verified! {
    #[inline]
    #[must_use]
    fn chunk4_cmp_exec(
        a0: u8, a1: u8, a2: u8, a3: u8,
        b0: u8, b1: u8, b2: u8, b3: u8,
    ) -> (c: i8)
        requires []
        ensures [ c == spec_chunk4_cmp(a0, a1, a2, a3, b0, b1, b2, b3) ]
    {
        if a0 != b0 { if a0 < b0 { -1i8 } else { 1i8 } }
        else if a1 != b1 { if a1 < b1 { -1i8 } else { 1i8 } }
        else if a2 != b2 { if a2 < b2 { -1i8 } else { 1i8 } }
        else if a3 != b3 { if a3 < b3 { -1i8 } else { 1i8 } }
        else { 0i8 }
    }

    /// Loop-free verified lexicographic comparator over `[u8; 32]` (`-1`, `0`, `+1`).
    #[inline]
    #[must_use]
    fn bytes32_cmp(a: &[u8; 32], b: &[u8; 32]) -> (c: i8)
        requires []
        ensures [
            c == spec_bytes32_cmp(*a, *b),
            (c == 0i8) <==> (a@ == b@),
        ]
    {
        verus_proof! { lemma_bytes32_cmp_total_order(*a, *b, *a); }
        let c0 = chunk4_cmp_exec(a[0], a[1], a[2], a[3], b[0], b[1], b[2], b[3]);
        if c0 != 0i8 { return c0; }
        let c1 = chunk4_cmp_exec(a[4], a[5], a[6], a[7], b[4], b[5], b[6], b[7]);
        if c1 != 0i8 { return c1; }
        let c2 = chunk4_cmp_exec(a[8], a[9], a[10], a[11], b[8], b[9], b[10], b[11]);
        if c2 != 0i8 { return c2; }
        let c3 = chunk4_cmp_exec(a[12], a[13], a[14], a[15], b[12], b[13], b[14], b[15]);
        if c3 != 0i8 { return c3; }
        let c4 = chunk4_cmp_exec(a[16], a[17], a[18], a[19], b[16], b[17], b[18], b[19]);
        if c4 != 0i8 { return c4; }
        let c5 = chunk4_cmp_exec(a[20], a[21], a[22], a[23], b[20], b[21], b[22], b[23]);
        if c5 != 0i8 { return c5; }
        let c6 = chunk4_cmp_exec(a[24], a[25], a[26], a[27], b[24], b[25], b[26], b[27]);
        if c6 != 0i8 { return c6; }
        chunk4_cmp_exec(a[28], a[29], a[30], a[31], b[28], b[29], b[30], b[31])
    }

    /// Verified 32-byte equality predicate (`*a == *b`).
    #[inline]
    #[must_use]
    fn bytes32_eq(a: &[u8; 32], b: &[u8; 32]) -> (eq: bool)
        requires []
        ensures [ eq <==> (a@ == b@), eq == spec_bytes32_eq(*a, *b) ]
    {
        bytes32_cmp(a, b) == 0i8
    }

    /// Exponential backoff schedule (`400..=6_400` ms) for quarantined `PrincipalHello` attempt `0..=6`.
    #[inline]
    #[must_use]
    pub fn hello_backoff_ms_for_attempt(attempt: u8) -> (ms: u64)
        requires []
        ensures [
            ms == spec_hello_backoff_ms(attempt),
            HELLO_BASE_BACKOFF_MS <= ms && ms <= HELLO_MAX_BACKOFF_MS,
        ]
    {
        if attempt == 0u8 { 400u64 }
        else if attempt == 1u8 { 800u64 }
        else if attempt == 2u8 { 1_600u64 }
        else if attempt == 3u8 { 3_200u64 }
        else { 6_400u64 }
    }
}

// ===========================================================================
// 1. VerifiedSessionGateMachine, VerifiedQuarantinedLinkMealy & VerifiedManifestWitness
// ===========================================================================

dual_impl_verified! {
    impl VerifiedManifestWitness {
        /// Law III Promotion Gate: mints a move-only linear [`VerifiedManifestWitness`] iff
        /// `verified_device_id == expected_device_id`, `verified_root_id == claimed_root_id`,
        /// `manifest_sig_valid`, `device_active_in_manifest`, `digest_matches`,
        /// `not_revoked`, `not_blocked`, `manifest_epoch >= 1`, and `manifest_epoch >= known_epoch`.
        #[inline]
        #[must_use]
        pub fn try_mint(
            verified_device_id: [u8; 32],
            expected_device_id: [u8; 32],
            verified_root_id: [u8; 32],
            claimed_root_id: [u8; 32],
            manifest_sig_valid: bool,
            device_active_in_manifest: bool,
            digest_matches: bool,
            not_revoked: bool,
            not_blocked: bool,
            manifest_epoch: u64,
            known_epoch: u64,
        ) -> (res: Option<VerifiedManifestWitness>)
            requires []
            ensures [
                res.is_some() <==> (
                    verified_device_id@ == expected_device_id@
                    && verified_root_id@ == claimed_root_id@
                    && manifest_sig_valid
                    && device_active_in_manifest
                    && digest_matches
                    && not_revoked
                    && not_blocked
                    && manifest_epoch >= 1u64
                    && manifest_epoch >= known_epoch
                ),
                match res {
                    Some(w) => w.wf()
                        && w.spec_device_id() == expected_device_id
                        && w.spec_root_id() == claimed_root_id
                        && w.spec_manifest_epoch() == manifest_epoch,
                    None => true,
                },
            ]
        {
            if bytes32_eq(&verified_device_id, &expected_device_id)
                && bytes32_eq(&verified_root_id, &claimed_root_id)
                && manifest_sig_valid
                && device_active_in_manifest
                && digest_matches
                && not_revoked
                && not_blocked
                && manifest_epoch >= 1u64
                && manifest_epoch >= known_epoch
            {
                Some(VerifiedManifestWitness {
                    verified_device_id: expected_device_id,
                    verified_root_id: claimed_root_id,
                    manifest_epoch,
                })
            } else {
                None
            }
        }
    }
}

dual_impl_verified! {
    impl const VerifiedQuarantinedLinkMealy {
        /// Construct a fresh quarantined link retry Mealy machine (`Φ = 6`, initial backoff `400 ms`).
        #[inline]
        #[must_use]
        pub const fn new() -> (res: VerifiedQuarantinedLinkMealy)
            requires []
            ensures [
                res.wf(),
                res.phi() == MAX_HELLO_RETRY_BUDGET as nat,
                res.spec_attempts() == 0u8,
                res.spec_backoff_ms() == HELLO_BASE_BACKOFF_MS,
            ]
        {
            VerifiedQuarantinedLinkMealy {
                hello_retry_budget: MAX_HELLO_RETRY_BUDGET,
                attempts_made: 0u8,
                last_backoff_ms: HELLO_BASE_BACKOFF_MS,
            }
        }

        /// Remaining autonomous `PrincipalHello` retry budget (`0..=6`).
        #[inline]
        #[must_use]
        pub const fn remaining_budget(&self) -> (b: u8)
            requires [ self.wf(), ]
            ensures [ b == self.spec_budget(), b <= MAX_HELLO_RETRY_BUDGET ]
        {
            self.hello_retry_budget
        }

        /// Number of autonomous `PrincipalHello` retries emitted so far (`0..=6`).
        #[inline]
        #[must_use]
        pub const fn attempts_made(&self) -> (a: u8)
            requires [ self.wf(), ]
            ensures [ a == self.spec_attempts(), a <= MAX_HELLO_RETRY_BUDGET ]
        {
            self.attempts_made
        }

        /// Current scheduled exponential backoff interval in milliseconds (`400..=6_400`).
        #[inline]
        #[must_use]
        pub const fn current_backoff_ms(&self) -> (ms: u64)
            requires [ self.wf(), ]
            ensures [
                ms == self.spec_backoff_ms(),
                HELLO_BASE_BACKOFF_MS <= ms && ms <= HELLO_MAX_BACKOFF_MS,
            ]
        {
            self.last_backoff_ms
        }
    }
}

dual_impl_verified! {
    impl VerifiedQuarantinedLinkMealy {
        /// Reset retry schedule on an explicit new physical link connection event (`Φ := 6`).
        #[inline]
        pub fn reset_on_reconnect(&mut self) -> (ms: u64)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                final(self).phi() == MAX_HELLO_RETRY_BUDGET as nat,
                final(self).spec_attempts() == 0u8,
                ms == HELLO_BASE_BACKOFF_MS,
            ]
        {
            self.hello_retry_budget = MAX_HELLO_RETRY_BUDGET;
            self.attempts_made = 0u8;
            self.last_backoff_ms = HELLO_BASE_BACKOFF_MS;
            HELLO_BASE_BACKOFF_MS
        }

        /// Law II Autonomous `PrincipalHello` Retry Step:
        /// - `terminal_denial || budget == 0` -> immediate `SESSION_RETRY_ACTION_EVICT` with `0` emissions (`Φ := 0`).
        /// - `parked_cold` -> `SESSION_RETRY_ACTION_PARKED` with `0` emissions (`Φ` unchanged).
        /// - Otherwise -> emits `1` `PrincipalHello` retry, strictly decrements `Φ` (`final.phi() + 1 == old.phi()`),
        ///   and advances exponential backoff in `[400, 6_400]` ms.
        #[inline]
        #[must_use]
        pub fn step_autonomous_hello_retry(
            &mut self,
            terminal_denial: bool,
            parked_cold: bool,
        ) -> (out: SessionRetryStepOut)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                HELLO_BASE_BACKOFF_MS <= out.next_backoff_ms && out.next_backoff_ms <= HELLO_MAX_BACKOFF_MS,
                (terminal_denial || old(self).phi() == 0nat) ==> (
                    out.action == SESSION_RETRY_ACTION_EVICT
                    && out.emit_packets == 0u8
                    && !out.inline_full_manifest
                    && final(self).phi() == 0nat
                ),
                (!terminal_denial && old(self).phi() > 0nat && parked_cold) ==> (
                    out.action == SESSION_RETRY_ACTION_PARKED
                    && out.emit_packets == 0u8
                    && !out.inline_full_manifest
                    && final(self).phi() == old(self).phi()
                ),
                (!terminal_denial && old(self).phi() > 0nat && !parked_cold) ==> (
                    out.action == SESSION_RETRY_ACTION_EMIT_HELLO
                    && out.emit_packets == 1u8
                    && final(self).phi() < old(self).phi()
                    && final(self).phi() + 1nat == old(self).phi()
                ),
            ]
        {
            if terminal_denial || self.hello_retry_budget == 0u8 {
                self.hello_retry_budget = 0u8;
                self.attempts_made = MAX_HELLO_RETRY_BUDGET;
                self.last_backoff_ms = HELLO_MAX_BACKOFF_MS;
                SessionRetryStepOut {
                    action: SESSION_RETRY_ACTION_EVICT,
                    emit_packets: 0u8,
                    inline_full_manifest: false,
                    next_backoff_ms: HELLO_MAX_BACKOFF_MS,
                }
            } else if parked_cold {
                self.last_backoff_ms = HELLO_MAX_BACKOFF_MS;
                SessionRetryStepOut {
                    action: SESSION_RETRY_ACTION_PARKED,
                    emit_packets: 0u8,
                    inline_full_manifest: false,
                    next_backoff_ms: HELLO_MAX_BACKOFF_MS,
                }
            } else {
                let next_attempt = self.attempts_made + 1u8;
                self.hello_retry_budget -= 1u8;
                self.attempts_made = next_attempt;
                let backoff = hello_backoff_ms_for_attempt(next_attempt);
                self.last_backoff_ms = backoff;
                SessionRetryStepOut {
                    action: SESSION_RETRY_ACTION_EMIT_HELLO,
                    emit_packets: 1u8,
                    inline_full_manifest: next_attempt <= 1u8,
                    next_backoff_ms: backoff,
                }
            }
        }
    }
}

dual_impl_verified! {
    impl const VerifiedSessionGateMachine {
        /// Construct an empty [`VerifiedSessionGateMachine`] establishing `wf()`.
        #[inline]
        #[must_use]
        pub const fn new() -> (res: VerifiedSessionGateMachine)
            requires []
            ensures [
                res.wf(),
                res.spec_total_entries() == 0nat,
                res.spec_manifest_cache() == 0usize,
            ]
        {
            VerifiedSessionGateMachine {
                quarantined_count: 0,
                active_count: 0,
                revoked_count: 0,
                manifest_cache_count: 0,
            }
        }

        /// Zero-waste per-peer `PrincipalHello` preimage-anchor synchronization gate:
        /// emits a 1-packet `PrincipalHello(Reply)` to a connected peer iff `local_total_anchors > peer_sent_anchors`
        /// (strictly passive once `peer_sent_anchors >= local_total_anchors`).
        #[inline]
        #[must_use]
        pub const fn should_advertise_new_scope_anchor_hello(
            peer_sent_anchors: usize,
            local_total_anchors: usize,
        ) -> (emit: bool)
            requires []
            ensures [
                emit == (local_total_anchors > peer_sent_anchors),
                (local_total_anchors <= peer_sent_anchors) ==> !emit,
            ]
        {
            local_total_anchors > peer_sent_anchors
        }

        /// Scope-anchor watermark transition rule across `Unverified -> Active` and
        /// `SoftBridge <-> StandingContact` session-gate transitions:
        /// strictly resets the sent-anchor watermark to `0` unless BOTH prior and next states
        /// are `Active(StandingContact)` (`(!was_active_standing || !now_active_standing) ==> 0`).
        #[inline]
        #[must_use]
        pub const fn compute_post_transition_scope_anchor_watermark(
            was_active_standing: bool,
            now_active_standing: bool,
            prev_sent_anchors: usize,
        ) -> (next_sent_anchors: usize)
            requires []
            ensures [
                (!was_active_standing || !now_active_standing) ==> (next_sent_anchors == 0usize),
                (was_active_standing && now_active_standing) ==> (next_sent_anchors == prev_sent_anchors),
            ]
        {
            if was_active_standing && now_active_standing {
                prev_sent_anchors
            } else {
                0
            }
        }

        /// Records `sent_anchors` on a session iff the session is already an admitted
        /// `Active(StandingContact)` (quarantined `UnverifiedLink` and `SoftBridge` links never
        /// optimistically advance the standing scope-anchor watermark).
        #[inline]
        #[must_use]
        pub const fn record_sent_scope_anchors_for_session(
            is_active_standing: bool,
            sent_anchors: usize,
        ) -> (recorded_anchors: usize)
            requires []
            ensures [
                (!is_active_standing) ==> (recorded_anchors == 0usize),
                is_active_standing ==> (recorded_anchors == sent_anchors),
            ]
        {
            if is_active_standing { sent_anchors } else { 0 }
        }

        /// Classifies `Denied(Blocked)` upon receiving a `PrincipalHello`:
        /// an unsolicited `PrincipalHello(Reply)` (`is_reply == true`) on an already-verified link
        /// drops cleanly without tearing down the transport link (preserving unilateral block/unblock
        /// reversibility), whereas any `PrincipalHello(Initial)` dial/reconnect evicts and disconnects.
        #[inline]
        #[must_use]
        pub const fn classify_blocked_hello_denial_action(
            was_already_verified: bool,
            is_reply: bool,
        ) -> (evict_and_disconnect: bool)
            requires []
            ensures [
                (was_already_verified && is_reply) ==> !evict_and_disconnect,
                (!was_already_verified || !is_reply) ==> evict_and_disconnect,
            ]
        {
            !(was_already_verified && is_reply)
        }

        /// Terminating 3-flight mutual-attestation `PrincipalHello` reply predicate:
        /// emits `PrincipalHello(Reply)` on Flight 1 (`!inbound_is_reply`) AND on Flight 2 when
        /// `inbound_is_reply` transitions the remote peer into `Active(StandingContact)`
        /// (`promoted_to_active_standing`), then strictly terminates on Flight 3
        /// (`(inbound_is_reply && !promoted_to_active_standing) ==> !send_reply`).
        #[inline]
        #[must_use]
        pub const fn should_send_hello_reply_on_admit(
            inbound_is_reply: bool,
            promoted_to_active_standing: bool,
        ) -> (send_reply: bool)
            requires []
            ensures [
                send_reply == (!inbound_is_reply || promoted_to_active_standing),
                (inbound_is_reply && !promoted_to_active_standing) ==> !send_reply,
            ]
        {
            !inbound_is_reply || promoted_to_active_standing
        }

        /// Out-of-order-resilient 3-flight `PrincipalHello` reply direction Mealy step:
        /// - Returns `HELLO_ADMIT_REPLY_AS_INITIAL_REFRESH` (`2`) iff an already-standing session
        ///   suffers a `true -> false` drop of mutual standing attestation (`was_active_standing
        ///   && now_active_standing && prev_peer_attested_local && !now_peer_attests_local`), bounded
        ///   to at most 1 refresh RTT by the strict `true -> false` potential drop.
        /// - Otherwise delegates to [`Self::should_send_hello_reply_on_admit`] (`|| need_osc_echo`)
        ///   to return `HELLO_ADMIT_REPLY_AS_REPLY` (`1`) or terminate with `HELLO_ADMIT_REPLY_NONE` (`0`).
        #[inline]
        #[must_use]
        pub const fn decide_hello_reply_on_admit(
            inbound_is_reply: bool,
            was_active_standing: bool,
            now_active_standing: bool,
            prev_peer_attested_local: bool,
            now_peer_attests_local: bool,
            need_osc_echo: bool,
        ) -> (reply_kind: u8)
            requires []
            ensures [
                reply_kind <= HELLO_ADMIT_REPLY_AS_INITIAL_REFRESH,
                (was_active_standing && now_active_standing && prev_peer_attested_local && !now_peer_attests_local)
                    ==> (reply_kind == HELLO_ADMIT_REPLY_AS_INITIAL_REFRESH),
                (!(was_active_standing && now_active_standing && prev_peer_attested_local && !now_peer_attests_local)
                    && (!inbound_is_reply || (!was_active_standing && now_active_standing) || need_osc_echo))
                    ==> (reply_kind == HELLO_ADMIT_REPLY_AS_REPLY),
                (inbound_is_reply
                    && !(!was_active_standing && now_active_standing)
                    && !(was_active_standing && now_active_standing && prev_peer_attested_local && !now_peer_attests_local)
                    && !need_osc_echo)
                    ==> (reply_kind == HELLO_ADMIT_REPLY_NONE),
            ]
        {
            if was_active_standing && now_active_standing && prev_peer_attested_local && !now_peer_attests_local {
                HELLO_ADMIT_REPLY_AS_INITIAL_REFRESH
            } else if Self::should_send_hello_reply_on_admit(inbound_is_reply, !was_active_standing && now_active_standing)
                || need_osc_echo
            {
                HELLO_ADMIT_REPLY_AS_REPLY
            } else {
                HELLO_ADMIT_REPLY_NONE
            }
        }

        /// Canonical presence mode predicate shared across `MeshSpacetimeBackend` (`SessionGate`)
        /// and `ClientServerSpacetimeBackend`:
        /// projects `PairModeKind::StandingContact` iff the peer holds an explicit standing
        /// session/contact witness (`has_standing_link == true`) AND is NOT quarantined in
        /// `soft_bridge_roots` (`!in_soft_bridge_policy`).
        #[inline]
        #[must_use]
        pub const fn classify_effective_presence_standing(
            has_standing_link: bool,
            in_soft_bridge_policy: bool,
        ) -> (is_standing: bool)
            requires []
            ensures [
                is_standing == (has_standing_link && !in_soft_bridge_policy),
                (!has_standing_link) ==> !is_standing,
                in_soft_bridge_policy ==> !is_standing,
            ]
        {
            has_standing_link && !in_soft_bridge_policy
        }

        /// Canonical session/link mode transition on `update_contact_policy` shared across
        /// `MeshSpacetimeBackend` (`SessionGate::apply_contact_policy`) and `ClientServerSpacetimeBackend`:
        /// preserves quarantine on unpromoted inbound `SoftBridge` links (`quarantine_invites == true
        /// && !was_standing_link ==> !now_standing_link`) even if `update_contact_policy` runs before
        /// the inbound invite capsule arrives, while promoting when `!quarantine_invites && !in_soft_bridge_policy`.
        #[inline]
        #[must_use]
        pub const fn reconcile_session_standing_on_policy_update(
            was_standing_link: bool,
            in_soft_bridge_policy: bool,
            quarantine_invites: bool,
        ) -> (now_standing_link: bool)
            requires []
            ensures [
                in_soft_bridge_policy ==> !now_standing_link,
                (!in_soft_bridge_policy && !quarantine_invites) ==> now_standing_link,
                (!in_soft_bridge_policy && quarantine_invites) ==> (now_standing_link == was_standing_link),
                (!was_standing_link && quarantine_invites) ==> !now_standing_link,
            ]
        {
            if in_soft_bridge_policy {
                false
            } else if !quarantine_invites {
                true
            } else {
                was_standing_link
            }
        }

        /// Total tracked entries (`quarantined + active + revoked <= 256`).
        #[inline]
        #[must_use]
        pub const fn total_entries(&self) -> (n: usize)
            requires [ self.wf(), ]
            ensures [ (n as nat) == self.spec_total_entries(), n <= MAX_SESSION_GATE_PEERS ]
        {
            self.quarantined_count + self.active_count + self.revoked_count
        }
    }
}

dual_impl_verified! {
    impl VerifiedSessionGateMachine {
        /// Admit a newly connected quarantined link into `SessionGateTable` (`<= 256` entries),
        /// evicting the oldest `Revoked` tombstone FIRST when full so `Revoked` tombstones
        /// never leak unboundedly, or the oldest `Unverified` entry if `0` revoked entries exist.
        #[inline]
        #[must_use]
        pub fn admit_new_quarantined_slot(&mut self) -> (verdict: u8)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                final(self).spec_total_entries() <= (MAX_SESSION_GATE_PEERS as nat),
                (old(self).spec_total_entries() < (MAX_SESSION_GATE_PEERS as nat)) ==> (
                    verdict == SESSION_SLOT_ADMIT_FREE
                    && final(self).spec_quarantined() == old(self).spec_quarantined() + 1
                    && final(self).spec_active() == old(self).spec_active()
                    && final(self).spec_revoked() == old(self).spec_revoked()
                ),
                (old(self).spec_total_entries() == (MAX_SESSION_GATE_PEERS as nat) && old(self).spec_revoked() > 0usize) ==> (
                    verdict == SESSION_SLOT_EVICT_OLDEST_REVOKED
                    && final(self).spec_revoked() + 1 == old(self).spec_revoked()
                    && final(self).spec_quarantined() == old(self).spec_quarantined() + 1
                    && final(self).spec_active() == old(self).spec_active()
                ),
                (old(self).spec_total_entries() == (MAX_SESSION_GATE_PEERS as nat)
                    && old(self).spec_revoked() == 0usize
                    && old(self).spec_quarantined() > 0usize) ==> (
                    verdict == SESSION_SLOT_EVICT_OLDEST_QUARANTINED
                    && final(self).spec_quarantined() == old(self).spec_quarantined()
                    && final(self).spec_active() == old(self).spec_active()
                ),
                (old(self).spec_total_entries() == (MAX_SESSION_GATE_PEERS as nat)
                    && old(self).spec_revoked() == 0usize
                    && old(self).spec_quarantined() == 0usize) ==> (
                    verdict == SESSION_SLOT_REJECT_ALL_ACTIVE
                    && final(self).spec_active() == MAX_SESSION_GATE_PEERS
                ),
            ]
        {
            let total = self.quarantined_count + self.active_count + self.revoked_count;
            if total < MAX_SESSION_GATE_PEERS {
                self.quarantined_count += 1;
                SESSION_SLOT_ADMIT_FREE
            } else if self.revoked_count > 0 {
                self.revoked_count -= 1;
                self.quarantined_count += 1;
                SESSION_SLOT_EVICT_OLDEST_REVOKED
            } else if self.quarantined_count > 0 {
                SESSION_SLOT_EVICT_OLDEST_QUARANTINED
            } else {
                SESSION_SLOT_REJECT_ALL_ACTIVE
            }
        }

        /// Law III Promotion: promotes a `Quarantined` slot to `Active` iff supplied a move-only
        /// linear [`VerifiedManifestWitness`] whose `verified_device_id == expected_device_id`
        /// and `verified_root_id == expected_root_id`.
        #[inline]
        #[must_use]
        pub fn promote_quarantined_with_witness(
            &mut self,
            expected_device_id: [u8; 32],
            expected_root_id: [u8; 32],
            witness: VerifiedManifestWitness,
        ) -> (ok: bool)
            requires [
                old(self).wf(),
                witness.wf(),
            ]
            ensures [
                final(self).wf(),
                ok <==> (
                    old(self).spec_quarantined() > 0usize
                    && witness.spec_device_id()@ == expected_device_id@
                    && witness.spec_root_id()@ == expected_root_id@
                ),
                ok ==> (
                    final(self).spec_quarantined() + 1 == old(self).spec_quarantined()
                    && final(self).spec_active() == old(self).spec_active() + 1
                    && final(self).spec_revoked() == old(self).spec_revoked()
                ),
                !ok ==> (
                    final(self).spec_quarantined() == old(self).spec_quarantined()
                    && final(self).spec_active() == old(self).spec_active()
                    && final(self).spec_revoked() == old(self).spec_revoked()
                ),
            ]
        {
            if self.quarantined_count > 0
                && bytes32_eq(&witness.verified_device_id, &expected_device_id)
                && bytes32_eq(&witness.verified_root_id, &expected_root_id)
            {
                self.quarantined_count -= 1;
                self.active_count += 1;
                true
            } else {
                false
            }
        }

        /// Law III Active Refresh: validates an in-place manifest upgrade on an already-`Active`
        /// session by consuming a move-only linear [`VerifiedManifestWitness`].
        #[inline]
        #[must_use]
        pub fn refresh_active_with_witness(
            &mut self,
            expected_device_id: [u8; 32],
            expected_root_id: [u8; 32],
            witness: VerifiedManifestWitness,
        ) -> (ok: bool)
            requires [
                old(self).wf(),
                witness.wf(),
            ]
            ensures [
                final(self).wf(),
                ok <==> (
                    old(self).spec_active() > 0usize
                    && witness.spec_device_id()@ == expected_device_id@
                    && witness.spec_root_id()@ == expected_root_id@
                ),
                final(self).spec_total_entries() == old(self).spec_total_entries(),
            ]
        {
            self.active_count > 0
                && bytes32_eq(&witness.verified_device_id, &expected_device_id)
                && bytes32_eq(&witness.verified_root_id, &expected_root_id)
        }

        /// Transition one `Active` session into `Revoked`.
        #[inline]
        pub fn transition_active_to_revoked(&mut self) -> (done: ())
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                final(self).spec_total_entries() == old(self).spec_total_entries(),
            ]
        {
            if self.active_count > 0 {
                self.active_count -= 1;
                self.revoked_count += 1;
            }
        }

        /// Transition one `Quarantined` link into `Revoked`.
        #[inline]
        pub fn transition_quarantined_to_revoked(&mut self) -> (done: ())
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                final(self).spec_total_entries() == old(self).spec_total_entries(),
            ]
        {
            if self.quarantined_count > 0 {
                self.quarantined_count -= 1;
                self.revoked_count += 1;
            }
        }

        /// Remove one `Quarantined` link slot.
        #[inline]
        pub fn remove_quarantined_slot(&mut self) -> (done: ())
            requires [ old(self).wf(), ]
            ensures [ final(self).wf(), final(self).spec_total_entries() <= old(self).spec_total_entries() ]
        {
            if self.quarantined_count > 0 {
                self.quarantined_count -= 1;
            }
        }

        /// Remove one `Active` session slot.
        #[inline]
        pub fn remove_active_slot(&mut self) -> (done: ())
            requires [ old(self).wf(), ]
            ensures [ final(self).wf(), final(self).spec_total_entries() <= old(self).spec_total_entries() ]
        {
            if self.active_count > 0 {
                self.active_count -= 1;
            }
        }

        /// Remove one `Revoked` tombstone slot.
        #[inline]
        pub fn remove_revoked_slot(&mut self) -> (done: ())
            requires [ old(self).wf(), ]
            ensures [ final(self).wf(), final(self).spec_total_entries() <= old(self).spec_total_entries() ]
        {
            if self.revoked_count > 0 {
                self.revoked_count -= 1;
            }
        }

        /// Bounded admission step for `peer_known_local_manifest` (`<= 256`), returning `evict_one_before_insert`.
        #[inline]
        #[must_use]
        pub fn admit_manifest_cache_slot(&mut self, already_present: bool) -> (evict_one: bool)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                final(self).spec_manifest_cache() <= MAX_SESSION_GATE_PEERS,
                already_present ==> (!evict_one && final(self).spec_manifest_cache() == old(self).spec_manifest_cache()),
                (!already_present && old(self).spec_manifest_cache() < MAX_SESSION_GATE_PEERS)
                    ==> (!evict_one && final(self).spec_manifest_cache() == old(self).spec_manifest_cache() + 1),
                (!already_present && old(self).spec_manifest_cache() == MAX_SESSION_GATE_PEERS)
                    ==> (evict_one && final(self).spec_manifest_cache() == MAX_SESSION_GATE_PEERS),
            ]
        {
            if already_present {
                false
            } else if self.manifest_cache_count < MAX_SESSION_GATE_PEERS {
                self.manifest_cache_count += 1;
                false
            } else {
                true
            }
        }

        /// Record removal of one `peer_known_local_manifest` slot.
        #[inline]
        pub fn remove_manifest_cache_slot(&mut self, was_present: bool) -> (done: ())
            requires [ old(self).wf(), ]
            ensures [ final(self).wf() ]
        {
            if was_present && self.manifest_cache_count > 0 {
                self.manifest_cache_count -= 1;
            }
        }

        /// Clear all `peer_known_local_manifest` cache entries.
        #[inline]
        pub fn clear_manifest_cache(&mut self) -> (done: ())
            requires [ old(self).wf(), ]
            ensures [ final(self).wf(), final(self).spec_manifest_cache() == 0usize ]
        {
            self.manifest_cache_count = 0;
        }
    }
}

// ===========================================================================
// 2. VerifiedRatelessSyncMachine & Linear FabricSendPermit
// ===========================================================================

dual_impl_verified! {
    impl const FabricSendPermit {
        /// Incremental rateless symbols demanded (`0..=512`).
        #[inline]
        #[must_use]
        pub const fn demand_cells(&self) -> (n: usize)
            requires [ self.wf(), ]
            ensures [ n == self.spec_demand_cells(), n <= MAX_RATELESS_DEMAND_CELLS ]
        {
            self.demand_cells
        }

        /// Authorized local-only capsules to push directly.
        #[inline]
        #[must_use]
        pub const fn push_capsules(&self) -> (n: usize)
            requires [ self.wf(), ]
            ensures [ n == self.spec_push_capsules() ]
        {
            self.push_capsules
        }

        /// Remote-only digests requested via `RatelessDemandFrame`.
        #[inline]
        #[must_use]
        pub const fn wanted_remote_digests(&self) -> (n: usize)
            requires [ self.wf(), ]
            ensures [ n == self.spec_wanted_remote() ]
        {
            self.wanted_remote_digests
        }

        /// Cumulative `0..next_window_end` rateless cell window (`<= 512`).
        #[inline]
        #[must_use]
        pub const fn next_window_end(&self) -> (n: usize)
            requires [ self.wf(), ]
            ensures [ n == self.spec_next_window_end(), n <= MAX_RATELESS_DEMAND_CELLS ]
        {
            self.next_window_end
        }

        /// Exact wire byte footprint for `next_window_end` cells (`<= 512 * 44`).
        #[inline]
        #[must_use]
        pub const fn wire_bytes(&self) -> (b: u128)
            requires [ self.wf(), ]
            ensures [
                b == self.spec_wire_bytes(),
                (b as nat) <= (MAX_RATELESS_DEMAND_CELLS as nat) * (RATELESS_CELL_WIRE_BYTES as nat),
            ]
        {
            self.wire_bytes
        }
    }
}

dual_impl_verified! {
    impl const VerifiedRatelessSyncMachine {
        /// Construct an empty [`VerifiedRatelessSyncMachine`] establishing `wf()`.
        #[inline]
        #[must_use]
        pub const fn new() -> (res: VerifiedRatelessSyncMachine)
            requires []
            ensures [
                res.wf(),
                res.spec_tracked_peers() == 0usize,
                res.spec_quiescent_peers() == 0usize,
                res.spec_arena_live() == 0usize,
                res.spec_arena_free() == 0usize,
            ]
        {
            VerifiedRatelessSyncMachine {
                tracked_peers: 0,
                quiescent_peers: 0,
                arena_live_slots: 0,
                arena_free_slots: 0,
            }
        }

        /// Custody-seal batch quiescence & consensus-generation passivity gate:
        /// advances `consensus_gen` and allows waking quiescent peers iff at least one strictly new custody
        /// digest was admitted (`strict_delta_admitted_count > 0`) AND `target_allows_quiescence_wake` holds
        /// (`true` on inbound custodian admit/nullifier, or on outbound custody seal for at least one non-connected target).
        #[inline]
        #[must_use]
        pub const fn should_advance_consensus_gen_on_custody_batch(
            strict_delta_admitted_count: usize,
            target_allows_quiescence_wake: bool,
        ) -> (advance: bool)
            requires []
            ensures [
                (strict_delta_admitted_count == 0usize || !target_allows_quiescence_wake) ==> !advance,
                advance == (strict_delta_admitted_count > 0usize && target_allows_quiescence_wake),
            ]
        {
            strict_delta_admitted_count > 0usize && target_allows_quiescence_wake
        }
    }
}

dual_impl_verified! {
    impl VerifiedRatelessSyncMachine {
        /// Bounded admission for `peer_stores` (`<= 256`), returning `evict_one_before_insert`.
        #[inline]
        #[must_use]
        pub fn admit_peer_store(&mut self, already_present: bool) -> (evict_one: bool)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                final(self).spec_tracked_peers() <= MAX_RATELESS_PEERS,
                already_present ==> (!evict_one && final(self).spec_tracked_peers() == old(self).spec_tracked_peers()),
                (!already_present && old(self).spec_tracked_peers() < MAX_RATELESS_PEERS)
                    ==> (!evict_one && final(self).spec_tracked_peers() == old(self).spec_tracked_peers() + 1),
                (!already_present && old(self).spec_tracked_peers() == MAX_RATELESS_PEERS)
                    ==> (evict_one && final(self).spec_tracked_peers() == MAX_RATELESS_PEERS),
            ]
        {
            if already_present {
                false
            } else if self.tracked_peers < MAX_RATELESS_PEERS {
                self.tracked_peers += 1;
                false
            } else {
                true
            }
        }

        /// Bounded admission for `quiescent_peers` (`<= 256`), returning `evict_one_before_insert`.
        #[inline]
        #[must_use]
        pub fn mark_peer_quiescent_slot(&mut self, already_quiescent: bool) -> (evict_one: bool)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                final(self).spec_quiescent_peers() <= MAX_RATELESS_PEERS,
                already_quiescent ==> (!evict_one && final(self).spec_quiescent_peers() == old(self).spec_quiescent_peers()),
                (!already_quiescent && old(self).spec_quiescent_peers() < MAX_RATELESS_PEERS)
                    ==> (!evict_one && final(self).spec_quiescent_peers() == old(self).spec_quiescent_peers() + 1),
                (!already_quiescent && old(self).spec_quiescent_peers() == MAX_RATELESS_PEERS)
                    ==> (evict_one && final(self).spec_quiescent_peers() == MAX_RATELESS_PEERS),
            ]
        {
            if already_quiescent {
                false
            } else if self.quiescent_peers < MAX_RATELESS_PEERS {
                self.quiescent_peers += 1;
                false
            } else {
                true
            }
        }

        /// Clear quiescence for a single peer.
        #[inline]
        pub fn clear_peer_quiescent_slot(&mut self, was_quiescent: bool) -> (done: ())
            requires [ old(self).wf(), ]
            ensures [ final(self).wf() ]
        {
            if was_quiescent && self.quiescent_peers > 0 {
                self.quiescent_peers -= 1;
            }
        }

        /// Custody-digest quiescence transition enforcing zero-delta & connected-target passivity:
        /// never clears a peer's quiescence unless a strictly new custody digest was admitted
        /// (`has_strict_digest_delta == true`), `target_allows_quiescence_wake == true`, AND the peer
        /// is an eligible carrier (`peer_carrier_eligible == true`).
        #[inline]
        #[must_use]
        pub fn step_wake_peer_on_strict_custody_delta(
            &mut self,
            peer_was_quiescent: bool,
            has_strict_digest_delta: bool,
            target_allows_quiescence_wake: bool,
            peer_carrier_eligible: bool,
        ) -> (woke: bool)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                (!has_strict_digest_delta
                    || !target_allows_quiescence_wake
                    || !peer_carrier_eligible
                    || !peer_was_quiescent) ==> (
                    !woke
                    && final(self).spec_quiescent_peers() == old(self).spec_quiescent_peers()
                    && final(self).spec_tracked_peers() == old(self).spec_tracked_peers()
                    && final(self).spec_arena_live() == old(self).spec_arena_live()
                    && final(self).spec_arena_free() == old(self).spec_arena_free()
                ),
                (has_strict_digest_delta
                    && target_allows_quiescence_wake
                    && peer_carrier_eligible
                    && peer_was_quiescent) ==> woke,
            ]
        {
            if has_strict_digest_delta
                && target_allows_quiescence_wake
                && peer_carrier_eligible
                && peer_was_quiescent
            {
                self.clear_peer_quiescent_slot(true);
                true
            } else {
                false
            }
        }

        /// Clear all quiescent peer markers.
        #[inline]
        pub fn clear_all_quiescent(&mut self) -> (done: ())
            requires [ old(self).wf(), ]
            ensures [ final(self).wf(), final(self).spec_quiescent_peers() == 0usize ]
        {
            self.quiescent_peers = 0;
        }

        /// Remove one peer from `peer_stores` and `quiescent_peers`.
        #[inline]
        pub fn remove_peer_slot(&mut self, had_store: bool, was_quiescent: bool) -> (done: ())
            requires [ old(self).wf(), ]
            ensures [ final(self).wf() ]
        {
            if had_store && self.tracked_peers > 0 {
                self.tracked_peers -= 1;
            }
            if was_quiescent && self.quiescent_peers > 0 {
                self.quiescent_peers -= 1;
            }
        }

        /// Reset all peer stores and arena slots.
        #[inline]
        pub fn clear_all_stores_and_arena(&mut self) -> (done: ())
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                final(self).spec_tracked_peers() == 0usize,
                final(self).spec_arena_live() == 0usize,
                final(self).spec_arena_free() == 0usize,
            ]
        {
            self.tracked_peers = 0;
            self.arena_live_slots = 0;
            self.arena_free_slots = 0;
        }

        /// Reset only the `DigestArena` counters.
        #[inline]
        pub fn clear_arena_only(&mut self) -> (done: ())
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                final(self).spec_arena_live() == 0usize,
                final(self).spec_arena_free() == 0usize,
            ]
        {
            self.arena_live_slots = 0;
            self.arena_free_slots = 0;
        }

        /// Panic-free `DigestArena` slot allocation step enforcing `live + free <= 65_536`.
        #[inline]
        #[must_use]
        pub fn arena_alloc_slot_step(&mut self) -> (decision: u8)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                (old(self).spec_arena_free() > 0usize) ==> (
                    decision == ARENA_INTERN_POP_FREE
                    && final(self).spec_arena_free() + 1 == old(self).spec_arena_free()
                    && final(self).spec_arena_live() == old(self).spec_arena_live() + 1
                ),
                (old(self).spec_arena_free() == 0usize && old(self).spec_arena_live() < MAX_DIGEST_ARENA_SLOTS) ==> (
                    decision == ARENA_INTERN_PUSH_NEW
                    && final(self).spec_arena_live() == old(self).spec_arena_live() + 1
                    && final(self).spec_arena_free() == 0usize
                ),
                (old(self).spec_arena_free() == 0usize && old(self).spec_arena_live() == MAX_DIGEST_ARENA_SLOTS) ==> (
                    decision == ARENA_INTERN_NEEDS_RECYCLE
                    && final(self).spec_arena_live() == MAX_DIGEST_ARENA_SLOTS
                    && final(self).spec_arena_free() == 0usize
                ),
            ]
        {
            if self.arena_free_slots > 0 {
                self.arena_free_slots -= 1;
                self.arena_live_slots += 1;
                ARENA_INTERN_POP_FREE
            } else if self.arena_live_slots < MAX_DIGEST_ARENA_SLOTS {
                self.arena_live_slots += 1;
                ARENA_INTERN_PUSH_NEW
            } else {
                ARENA_INTERN_NEEDS_RECYCLE
            }
        }

        /// Release one live `DigestArena` slot onto `free_list`, preserving `live + free <= 65_536`.
        #[inline]
        pub fn arena_release_slot_step(&mut self) -> (done: ())
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                final(self).spec_arena_free() <= MAX_DIGEST_ARENA_SLOTS,
            ]
        {
            if self.arena_live_slots > 0 {
                self.arena_live_slots -= 1;
                self.arena_free_slots += 1;
            }
        }

        /// Compute a bounded cumulative `0..next_cells` rateless demand window (`next_cells <= 512`).
        #[inline]
        #[must_use]
        pub fn bound_cumulative_demand_window(
            prev_cells: usize,
            step_cells: usize,
        ) -> (window: (usize, usize, u128))
            requires []
            ensures [
                window.0 == 0usize,
                window.1 <= MAX_RATELESS_DEMAND_CELLS,
                (prev_cells < MAX_RATELESS_DEMAND_CELLS) ==> (window.1 > prev_cells),
                (window.2 as nat) == (window.1 as nat) * (RATELESS_CELL_WIRE_BYTES as nat),
                (window.2 as nat) <= (MAX_RATELESS_DEMAND_CELLS as nat) * (RATELESS_CELL_WIRE_BYTES as nat),
            ]
        {
            let next_cells = if prev_cells >= MAX_RATELESS_DEMAND_CELLS {
                MAX_RATELESS_DEMAND_CELLS
            } else {
                let eff_step = if step_cells == 0usize { 1usize } else { step_cells };
                let added = prev_cells.saturating_add(eff_step);
                if added > MAX_RATELESS_DEMAND_CELLS { MAX_RATELESS_DEMAND_CELLS } else { added }
            };
            verus_proof! {
                lemma_usize_mul_u128_bound(next_cells, MAX_RATELESS_DEMAND_CELLS, RATELESS_CELL_WIRE_BYTES);
            }
            let wire_bytes = (next_cells as u128) * (RATELESS_CELL_WIRE_BYTES as u128);
            (0usize, next_cells, wire_bytes)
        }

        /// Mint a bounded [`FabricSendPermit`] for an extended rateless peel round when
        /// `prev_cells < MAX_RATELESS_DEMAND_CELLS` (`512`).
        #[inline]
        #[must_use]
        pub fn mint_extended_demand_permit(
            &mut self,
            peer_was_quiescent: bool,
            prev_cells: usize,
            step_cells: usize,
        ) -> (permit: Option<FabricSendPermit>)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                (prev_cells >= MAX_RATELESS_DEMAND_CELLS) ==> permit.is_none(),
                (prev_cells < MAX_RATELESS_DEMAND_CELLS) ==> permit.is_some(),
                match permit {
                    Some(p) => p.wf() && p.spec_next_window_end() > prev_cells,
                    None => true,
                },
            ]
        {
            if peer_was_quiescent && self.quiescent_peers > 0 {
                self.quiescent_peers -= 1;
            }
            if prev_cells >= MAX_RATELESS_DEMAND_CELLS {
                return None;
            }
            let (_, next_end, wire_bytes) = Self::bound_cumulative_demand_window(prev_cells, step_cells);
            let demand = next_end - prev_cells;
            Some(FabricSendPermit {
                demand_cells: demand,
                push_capsules: 0usize,
                wanted_remote_digests: 0usize,
                next_window_end: next_end,
                wire_bytes,
            })
        }

        /// **Quiescent Zero-Delta Absorption & Bounded Rateless Peel Step**:
        /// - When `peel_equal_or_empty` (`peeled_cleanly && local_only_count == 0 && remote_only_count == 0`),
        ///   transitions the peer into `quiescent_peers` and mints **ZERO** sync permits (`res.1.is_none()`).
        /// - Otherwise clears peer quiescence and mints a bounded [`FabricSendPermit`] (`demand_cells <= 512`,
        ///   `next_window_end <= 512`) iff non-zero capsules, remote demands, or extension symbols are needed.
        #[inline]
        #[must_use]
        pub fn evaluate_peel_step(
            &mut self,
            peer_was_quiescent: bool,
            peeled_cleanly: bool,
            local_only_count: usize,
            remote_only_count: usize,
            prev_cells: usize,
        ) -> (res: (bool, Option<FabricSendPermit>))
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                (peeled_cleanly && local_only_count == 0usize && remote_only_count == 0usize)
                    ==> res.1.is_none(),
                !(peeled_cleanly && local_only_count == 0usize && remote_only_count == 0usize)
                    ==> !res.0,
                match res.1 {
                    Some(p) => p.wf()
                        && p.spec_demand_cells() <= MAX_RATELESS_DEMAND_CELLS
                        && p.spec_next_window_end() <= MAX_RATELESS_DEMAND_CELLS,
                    None => true,
                },
            ]
        {
            if peeled_cleanly && local_only_count == 0usize && remote_only_count == 0usize {
                let evict_quiescent = self.mark_peer_quiescent_slot(peer_was_quiescent);
                return (evict_quiescent, None);
            }
            self.clear_peer_quiescent_slot(peer_was_quiescent);
            if peeled_cleanly {
                return (
                    false,
                    Some(FabricSendPermit {
                        demand_cells: 0usize,
                        push_capsules: local_only_count,
                        wanted_remote_digests: remote_only_count,
                        next_window_end: 0usize,
                        wire_bytes: 0u128,
                    }),
                );
            }
            if prev_cells >= MAX_RATELESS_DEMAND_CELLS {
                return (false, None);
            }
            let next_target = if prev_cells == 0usize {
                RATELESS_INITIAL_CELLS
            } else {
                let doubled = prev_cells.saturating_mul(2usize);
                if doubled > MAX_RATELESS_DEMAND_CELLS { MAX_RATELESS_DEMAND_CELLS } else { doubled }
            };
            let step = next_target - prev_cells;
            let (_, next_end, wire_bytes) = Self::bound_cumulative_demand_window(prev_cells, step);
            let demand = next_end - prev_cells;
            (
                false,
                Some(FabricSendPermit {
                    demand_cells: demand,
                    push_capsules: 0usize,
                    wanted_remote_digests: 0usize,
                    next_window_end: next_end,
                    wire_bytes,
                }),
            )
        }
    }
}

// ===========================================================================
// 3. VerifiedOscCustodyMachine & Linear VerifiedNullifierPreimageWitness
// ===========================================================================

dual_impl_verified! {
    impl VerifiedNullifierPreimageWitness {
        /// Mints a move-only linear [`VerifiedNullifierPreimageWitness`] iff `is_cloaked`,
        /// `!already_nullified` (tombstone dominance: nullified tombstones never re-transition!),
        /// and `computed_blake3_of_preimage == target_nullifier_entity_id` (`BLAKE3(preimage) == nullifier`).
        #[inline]
        #[must_use]
        pub fn try_mint(
            is_cloaked: bool,
            already_nullified: bool,
            preimage: [u8; 32],
            computed_blake3_of_preimage: [u8; 32],
            target_nullifier_entity_id: [u8; 32],
        ) -> (res: Option<VerifiedNullifierPreimageWitness>)
            requires []
            ensures [
                res.is_some() <==> (
                    is_cloaked
                    && !already_nullified
                    && computed_blake3_of_preimage@ == target_nullifier_entity_id@
                ),
                already_nullified ==> res.is_none(),
                match res {
                    Some(w) => w.wf()
                        && w.spec_preimage() == preimage
                        && w.spec_nullifier() == target_nullifier_entity_id,
                    None => true,
                },
            ]
        {
            if is_cloaked
                && !already_nullified
                && bytes32_eq(&computed_blake3_of_preimage, &target_nullifier_entity_id)
            {
                Some(VerifiedNullifierPreimageWitness {
                    preimage,
                    nullifier_entity_id: target_nullifier_entity_id,
                })
            } else {
                None
            }
        }

        /// Borrow the verified 32-byte nullifier preimage.
        #[inline]
        #[must_use]
        pub fn preimage(&self) -> (p: [u8; 32])
            requires [ self.wf(), ]
            ensures [ p == self.spec_preimage() ]
        {
            self.preimage
        }
    }
}

dual_impl_verified! {
    impl const VerifiedOscCustodyMachine {
        /// Construct an empty [`VerifiedOscCustodyMachine`] establishing `wf()`.
        #[inline]
        #[must_use]
        pub const fn new() -> (res: VerifiedOscCustodyMachine)
            requires []
            ensures [
                res.wf(),
                res.spec_total_capsules() == 0nat,
                res.spec_nullified_tombstones() == 0usize,
            ]
        {
            VerifiedOscCustodyMachine {
                live_capsules: 0,
                nullified_tombstones: 0,
                pairwise_secrets_len: 0,
                receive_keys_len: 0,
                confirmed_roots_len: 0,
                outbound_trackers_len: 0,
                acked_entities_len: 0,
                purged_bao_roots_len: 0,
                purged_entities_len: 0,
            }
        }

        /// Irreflexive & non-connected-target quiescence-wake custody-seal classification:
        /// - Always seals outbound custody drops for non-self, non-blocked/non-revoked targets (`out.0 == should_seal`)
        ///   so connectionless UDP peer drops never lose offline custody resilience.
        /// - Authorizes rateless quiescence wake (`out.1 == wake_rateless_quiescence`) ONLY when `should_seal` holds AND
        ///   the target is non-connected (`connected_direct_device_count == 0`, has an offline manifest device,
        ///   lacks mutual standing attestation, or requires `ScopePolicy::BlindCustody`).
        #[inline]
        #[must_use]
        pub const fn classify_custody_seal_and_quiescence_wake(
            is_self_root: bool,
            is_blocked_or_revoked: bool,
            policy_requires_blind_custody: bool,
            peer_attested_mutual_standing: bool,
            connected_direct_device_count: usize,
            known_active_manifest_devices: usize,
        ) -> (out: (bool, bool))
            requires []
            ensures [
                is_self_root ==> (!out.0 && !out.1),
                is_blocked_or_revoked ==> (!out.0 && !out.1),
                out.1 ==> out.0,
                out.0 == (!is_self_root && !is_blocked_or_revoked),
                (!policy_requires_blind_custody
                    && peer_attested_mutual_standing
                    && connected_direct_device_count > 0usize
                    && known_active_manifest_devices <= connected_direct_device_count)
                    ==> !out.1,
                out.1 == (
                    !is_self_root
                    && !is_blocked_or_revoked
                    && (policy_requires_blind_custody
                        || !peer_attested_mutual_standing
                        || connected_direct_device_count == 0usize
                        || known_active_manifest_devices > connected_direct_device_count)
                ),
            ]
        {
            let should_seal = !is_self_root && !is_blocked_or_revoked;
            let wake_quiescence = should_seal
                && (policy_requires_blind_custody
                    || !peer_attested_mutual_standing
                    || connected_direct_device_count == 0usize
                    || known_active_manifest_devices > connected_direct_device_count);
            (should_seal, wake_quiescence)
        }
    }
}

dual_impl_verified! {
    impl VerifiedOscCustodyMachine {
        /// Synchronize bounded collection counts after bulk persistence load or batch pruning,
        /// clamping within Law I hard ceilings.
        #[inline]
        pub fn sync_clamped_counts(
            &mut self,
            live_capsules: usize,
            nullified_tombstones: usize,
            pairwise_secrets_len: usize,
            receive_keys_len: usize,
            confirmed_roots_len: usize,
            outbound_trackers_len: usize,
            acked_entities_len: usize,
            purged_bao_roots_len: usize,
            purged_entities_len: usize,
        ) -> (done: ())
            requires []
            ensures [ final(self).wf(), ]
        {
            let tombs = if nullified_tombstones > MAX_OSC_NULLIFIED_TOMBSTONES {
                MAX_OSC_NULLIFIED_TOMBSTONES
            } else {
                nullified_tombstones
            };
            let max_live = MAX_OSC_CUSTODIAN_CAPSULES - tombs;
            self.nullified_tombstones = tombs;
            self.live_capsules = if live_capsules > max_live { max_live } else { live_capsules };
            self.pairwise_secrets_len = if pairwise_secrets_len > MAX_OSC_PAIRWISE_SECRETS {
                MAX_OSC_PAIRWISE_SECRETS
            } else {
                pairwise_secrets_len
            };
            self.receive_keys_len = if receive_keys_len > MAX_OSC_RECEIVE_KEYS {
                MAX_OSC_RECEIVE_KEYS
            } else {
                receive_keys_len
            };
            self.confirmed_roots_len = if confirmed_roots_len > MAX_OSC_CONFIRMED_ROOTS {
                MAX_OSC_CONFIRMED_ROOTS
            } else {
                confirmed_roots_len
            };
            self.outbound_trackers_len = if outbound_trackers_len > MAX_OSC_OUTBOUND_TRACKERS {
                MAX_OSC_OUTBOUND_TRACKERS
            } else {
                outbound_trackers_len
            };
            self.acked_entities_len = if acked_entities_len > MAX_OSC_ACKED_ENTITIES {
                MAX_OSC_ACKED_ENTITIES
            } else {
                acked_entities_len
            };
            self.purged_bao_roots_len = if purged_bao_roots_len > MAX_PURGED_BAO_ROOTS {
                MAX_PURGED_BAO_ROOTS
            } else {
                purged_bao_roots_len
            };
            self.purged_entities_len = if purged_entities_len > MAX_OSC_PURGED_ENTITIES {
                MAX_OSC_PURGED_ENTITIES
            } else {
                purged_entities_len
            };
        }

        /// Plan capacity enforcement before inserting a fresh custody slot (`!already_present`),
        /// returning `(evict_oldest_tombstone, evict_oldest_live)` while preserving
        /// `live + tombstones <= 8_192` and `tombstones <= 4_096`.
        #[inline]
        #[must_use]
        pub fn admit_custody_slot_step(
            &mut self,
            incoming_is_tombstone: bool,
        ) -> (evict: (bool, bool))
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                final(self).spec_total_capsules() <= (MAX_OSC_CUSTODIAN_CAPSULES as nat),
                final(self).spec_nullified_tombstones() <= MAX_OSC_NULLIFIED_TOMBSTONES,
            ]
        {
            if incoming_is_tombstone {
                if self.nullified_tombstones == MAX_OSC_NULLIFIED_TOMBSTONES {
                    // Evict oldest tombstone to make room for incoming tombstone.
                    (true, false)
                } else if self.live_capsules + self.nullified_tombstones == MAX_OSC_CUSTODIAN_CAPSULES {
                    // nullified_tombstones < 4_096 and total == 8_192 ==> live_capsules > 4_096 >= 1.
                    self.live_capsules -= 1;
                    self.nullified_tombstones += 1;
                    (false, true)
                } else {
                    self.nullified_tombstones += 1;
                    (false, false)
                }
            } else if self.live_capsules + self.nullified_tombstones < MAX_OSC_CUSTODIAN_CAPSULES {
                self.live_capsules += 1;
                (false, false)
            } else if self.nullified_tombstones > 0 {
                self.nullified_tombstones -= 1;
                self.live_capsules += 1;
                (true, false)
            } else {
                (false, true)
            }
        }

        /// Consume a move-only linear [`VerifiedNullifierPreimageWitness`] to transition a live
        /// custody capsule into a nullified tombstone (or insert a standalone verified tombstone),
        /// returning `(evict_oldest_tombstone, evict_oldest_live, preimage)`.
        #[inline]
        #[must_use]
        pub fn apply_nullifier_with_witness(
            &mut self,
            had_existing_live: bool,
            witness: VerifiedNullifierPreimageWitness,
        ) -> (out: (bool, bool, [u8; 32]))
            requires [
                old(self).wf(),
                witness.wf(),
            ]
            ensures [
                final(self).wf(),
                final(self).spec_total_capsules() <= (MAX_OSC_CUSTODIAN_CAPSULES as nat),
                final(self).spec_nullified_tombstones() <= MAX_OSC_NULLIFIED_TOMBSTONES,
                out.2 == witness.spec_preimage(),
            ]
        {
            let preimage = witness.preimage();
            if had_existing_live {
                if self.live_capsules > 0 {
                    self.live_capsules -= 1;
                }
                if self.nullified_tombstones < MAX_OSC_NULLIFIED_TOMBSTONES {
                    self.nullified_tombstones += 1;
                    (false, false, preimage)
                } else {
                    (true, false, preimage)
                }
            } else {
                let (ev_tomb, ev_live) = self.admit_custody_slot_step(true);
                (ev_tomb, ev_live, preimage)
            }
        }

        /// Little's-Law Custody Retention & Disk Budget (`retain_s >= 60`, `steady_bytes <= free_disk / 20` when `retain_s > 60`).
        #[inline]
        #[must_use]
        pub fn compute_littles_law_budget(
            srtt_s: u64,
            rttvar_s: u64,
            free_disk_bytes: u64,
            burden_bps: u64,
        ) -> (out: (u64, u128))
            requires []
            ensures [
                out.0 >= 60u64,
                out.1 == (burden_bps as u128) * (out.0 as u128),
                (burden_bps == 0u64) ==> (out.1 == 0u128),
                (out.0 > 60u64) ==> (out.1 <= (free_disk_bytes / 20u64) as u128),
                (((free_disk_bytes as u128) / 20u128) >= 60u128 * (burden_bps as u128))
                    ==> (out.1 <= (free_disk_bytes / 20u64) as u128),
            ]
        {
            let var4: u64 = if rttvar_s > u64::MAX / 4u64 { u64::MAX } else { rttvar_s * 4u64 };
            let raw_sojourn: u64 = if srtt_s > u64::MAX - var4 { u64::MAX } else { srtt_s + var4 };
            let sojourn_s: u64 = if raw_sojourn < 3_600u64 { 3_600u64 } else { raw_sojourn };
            let elastic_bytes: u64 = free_disk_bytes / 20u64;
            let disk_horizon_s: u64 = if burden_bps == 0u64 {
                u64::MAX
            } else {
                elastic_bytes / burden_bps
            };
            let bounded: u64 = if sojourn_s < disk_horizon_s { sojourn_s } else { disk_horizon_s };
            let retain_s: u64 = if bounded < 60u64 { 60u64 } else { bounded };
            verus_proof! {
                lemma_littles_law_disk_budget(free_disk_bytes, burden_bps, retain_s, sojourn_s, disk_horizon_s);
            }
            let steady_bytes: u128 = (burden_bps as u128) * (retain_s as u128);
            (retain_s, steady_bytes)
        }

        /// Conserved Binary Spray-and-Focus Quota Split:
        /// proves `keep + give == quota && (did_split ==> (give >= 1 && keep < quota))`.
        #[inline]
        #[must_use]
        pub fn split_spray_quota(
            quota: u8,
            peer_closer_or_trusted: bool,
        ) -> (out: CustodySpraySplit)
            requires []
            ensures [
                (out.keep as nat) + (out.give as nat) == (quota as nat),
                out.did_split ==> (out.give >= 1u8 && out.keep < quota),
                (quota >= 2u8) ==> (out.did_split && out.keep >= 1u8 && out.give >= 1u8 && out.keep < quota),
                (quota == 1u8 && peer_closer_or_trusted) ==> (out.did_split && out.keep == 0u8 && out.give == 1u8),
                (quota == 1u8 && !peer_closer_or_trusted) ==> (!out.did_split && out.keep == 1u8 && out.give == 0u8),
                (quota == 0u8) ==> (!out.did_split && out.keep == 0u8 && out.give == 0u8),
            ]
        {
            if quota == 0u8 {
                CustodySpraySplit { keep: 0u8, give: 0u8, did_split: false }
            } else if quota == 1u8 {
                if peer_closer_or_trusted {
                    CustodySpraySplit { keep: 0u8, give: 1u8, did_split: true }
                } else {
                    CustodySpraySplit { keep: 1u8, give: 0u8, did_split: false }
                }
            } else {
                let give: u8 = quota / 2u8;
                let keep: u8 = quota - give;
                CustodySpraySplit { keep, give, did_split: true }
            }
        }

        /// Confluent 1-RTT `min(sa, sb)` Pairwise OSC Secret Join-Semilattice Transition.
        #[inline]
        #[must_use]
        pub fn join_osc_pair_secret_hello(
            local_secret: Option<[u8; 32]>,
            incoming_secret: [u8; 32],
            is_reply: bool,
        ) -> (out: OscHelloJoinOut)
            requires []
            ensures [
                match local_secret {
                    None => out.chosen_secret == incoming_secret
                        && out.adopt_incoming
                        && out.mark_confirmed
                        && out.need_echo,
                    Some(sa) => out.chosen_secret == spec_join_osc_secrets_32(sa, incoming_secret)
                        && out.chosen_secret@ == spec_join_osc_secrets_32(incoming_secret, sa)@
                        && ((sa@ == incoming_secret@) ==> (!out.adopt_incoming && out.mark_confirmed && (out.need_echo == !is_reply)))
                        && (spec_bytes32_lt(incoming_secret, sa) ==> (out.adopt_incoming && out.mark_confirmed && out.need_echo))
                        && ((!spec_bytes32_lt(incoming_secret, sa) && sa@ != incoming_secret@) ==> (!out.adopt_incoming && !out.mark_confirmed && out.need_echo)),
                },
            ]
        {
            match local_secret {
                None => OscHelloJoinOut {
                    chosen_secret: incoming_secret,
                    adopt_incoming: true,
                    mark_confirmed: true,
                    need_echo: true,
                },
                Some(sa) => {
                    verus_proof! { lemma_bytes32_cmp_total_order(sa, incoming_secret, sa); }
                    let cmp = bytes32_cmp(&incoming_secret, &sa);
                    if cmp == 0i8 {
                        OscHelloJoinOut {
                            chosen_secret: sa,
                            adopt_incoming: false,
                            mark_confirmed: true,
                            need_echo: !is_reply,
                        }
                    } else if cmp < 0i8 {
                        OscHelloJoinOut {
                            chosen_secret: incoming_secret,
                            adopt_incoming: true,
                            mark_confirmed: true,
                            need_echo: true,
                        }
                    } else {
                        OscHelloJoinOut {
                            chosen_secret: sa,
                            adopt_incoming: false,
                            mark_confirmed: false,
                            need_echo: true,
                        }
                    }
                }
            }
        }

        /// Suppresses redundant full friend-custodian shard pushes when `>= 1` sibling mirror is online and DHT-published.
        #[inline]
        #[must_use]
        pub fn should_suppress_custody_shard_push(
            online_sibling_mirror_count: usize,
            dht_published: bool,
        ) -> (suppress: bool)
            requires []
            ensures [ suppress == (online_sibling_mirror_count >= 1usize && dht_published) ]
        {
            online_sibling_mirror_count >= 1usize && dht_published
        }
    }
}

// ===========================================================================
// 4. VerifiedRecoveryProbeMealy
// ===========================================================================

dual_impl_verified! {
    impl const VerifiedRecoveryProbeMealy {
        /// Construct a fresh [`VerifiedRecoveryProbeMealy`] (`Φ = MAX_RECOVERY_PROBE_ROUNDS = 6`).
        #[inline]
        #[must_use]
        pub const fn new() -> (res: VerifiedRecoveryProbeMealy)
            requires []
            ensures [
                res.wf(),
                res.phi() == MAX_RECOVERY_PROBE_ROUNDS as nat,
                !res.spec_recovered(),
            ]
        {
            VerifiedRecoveryProbeMealy {
                remaining_probe_rounds: MAX_RECOVERY_PROBE_ROUNDS,
                recovered: false,
            }
        }

        /// Remaining autonomous probe rounds (`0..=6`).
        #[inline]
        #[must_use]
        pub const fn remaining_rounds(&self) -> (r: u8)
            requires [ self.wf(), ]
            ensures [ r == self.spec_remaining(), r <= MAX_RECOVERY_PROBE_ROUNDS ]
        {
            self.remaining_probe_rounds
        }

        /// Returns `true` iff `recovered` or `Φ == 0`.
        #[inline]
        #[must_use]
        pub const fn is_quiescent(&self) -> (q: bool)
            requires [ self.wf(), ]
            ensures [ q <==> (self.phi() == 0nat || self.spec_recovered()) ]
        {
            self.recovered || self.remaining_probe_rounds == 0u8
        }
    }
}

dual_impl_verified! {
    impl VerifiedRecoveryProbeMealy {
        /// Transition permanently into `recovered = true, Φ = 0` upon opening a verified recovery bundle.
        #[inline]
        pub fn mark_recovered(&mut self) -> (done: ())
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                final(self).spec_recovered(),
                final(self).phi() == 0nat,
            ]
        {
            self.recovered = true;
            self.remaining_probe_rounds = 0u8;
        }

        /// Law II Autonomous Recovery Probe Pulse:
        /// - `Φ == 0 || recovered || deadline_expired` -> `0` packets authorized (`!should_emit_probe`).
        /// - Otherwise -> authorizes `1` probe pulse and strictly decrements `Φ` (`final.phi() + 1 == old.phi()`).
        #[inline]
        #[must_use]
        pub fn step_probe_pulse(
            &mut self,
            deadline_expired: bool,
        ) -> (out: RecoveryProbeStepOut)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                (old(self).phi() == 0nat || old(self).spec_recovered() || deadline_expired) ==> (
                    !out.should_emit_probe
                    && out.packets_authorized == 0u8
                    && final(self).phi() == 0nat
                ),
                (old(self).phi() > 0nat && !old(self).spec_recovered() && !deadline_expired) ==> (
                    out.should_emit_probe
                    && out.packets_authorized == 1u8
                    && final(self).phi() < old(self).phi()
                    && final(self).phi() + 1nat == old(self).phi()
                    && (out.remaining_rounds as nat) == final(self).phi()
                ),
            ]
        {
            if self.recovered || self.remaining_probe_rounds == 0u8 || deadline_expired {
                self.remaining_probe_rounds = 0u8;
                RecoveryProbeStepOut {
                    should_emit_probe: false,
                    packets_authorized: 0u8,
                    remaining_rounds: 0u8,
                }
            } else {
                self.remaining_probe_rounds -= 1u8;
                RecoveryProbeStepOut {
                    should_emit_probe: true,
                    packets_authorized: 1u8,
                    remaining_rounds: self.remaining_probe_rounds,
                }
            }
        }
    }
}

#[cfg(not(verus_keep_ghost))]
impl Default for VerifiedQuarantinedLinkMealy {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(not(verus_keep_ghost))]
impl Default for VerifiedSessionGateMachine {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(not(verus_keep_ghost))]
impl Default for VerifiedRatelessSyncMachine {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(not(verus_keep_ghost))]
impl Default for VerifiedOscCustodyMachine {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(not(verus_keep_ghost))]
impl Default for VerifiedRecoveryProbeMealy {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(all(test, not(verus_keep_ghost)))]
mod tests {
    use super::*;

    #[test]
    fn session_gate_mealy_lyapunov_decay_eviction_and_linear_witness_promotion() {
        let mut link = VerifiedQuarantinedLinkMealy::new();
        assert_eq!(link.remaining_budget(), 6);
        let parked = link.step_autonomous_hello_retry(false, true);
        assert_eq!(parked.action, SESSION_RETRY_ACTION_PARKED);
        assert_eq!(parked.emit_packets, 0);
        assert_eq!(link.remaining_budget(), 6);

        let expected_backoffs = [800, 1_600, 3_200, 6_400, 6_400, 6_400];
        for (i, &exp_ms) in expected_backoffs.iter().enumerate() {
            let step = link.step_autonomous_hello_retry(false, false);
            assert_eq!(step.action, SESSION_RETRY_ACTION_EMIT_HELLO);
            assert_eq!(step.emit_packets, 1);
            assert_eq!(step.inline_full_manifest, i == 0);
            assert_eq!(step.next_backoff_ms, exp_ms);
        }
        assert_eq!(link.remaining_budget(), 0);
        let exhausted = link.step_autonomous_hello_retry(false, false);
        assert_eq!(exhausted.action, SESSION_RETRY_ACTION_EVICT);
        assert_eq!(exhausted.emit_packets, 0);

        let mut gate = VerifiedSessionGateMachine::new();
        assert_eq!(gate.admit_new_quarantined_slot(), SESSION_SLOT_ADMIT_FREE);
        let dev = [0x11; 32];
        let root = [0x22; 32];
        assert!(VerifiedManifestWitness::try_mint(dev, dev, root, root, false, true, true, true, true, 1, 0).is_none());
        let witness = VerifiedManifestWitness::try_mint(dev, dev, root, root, true, true, true, true, true, 2, 1)
            .expect("valid witness");
        assert!(gate.promote_quarantined_with_witness(dev, root, witness));
        assert_eq!(gate.total_entries(), 1);
    }

    #[test]
    fn rateless_sync_quiescent_zero_delta_mints_zero_permits() {
        let mut sync = VerifiedRatelessSyncMachine::new();
        let (_, permit_eq) = sync.evaluate_peel_step(false, true, 0, 0, 64);
        assert!(permit_eq.is_none(), "zero-delta peel must mint zero permits");
        let (_, permit_delta) = sync.evaluate_peel_step(true, false, 0, 0, 64);
        let p = permit_delta.expect("incomplete peel under 512 cells must mint bounded demand permit");
        assert_eq!(p.demand_cells(), 64);
        assert_eq!(p.next_window_end(), 128);
        assert_eq!(p.wire_bytes(), 128 * 44);
        assert!(!VerifiedRatelessSyncMachine::should_advance_consensus_gen_on_custody_batch(0, true));
        assert!(!VerifiedRatelessSyncMachine::should_advance_consensus_gen_on_custody_batch(2, false));
        assert!(VerifiedRatelessSyncMachine::should_advance_consensus_gen_on_custody_batch(1, true));
        let _ = sync.mark_peer_quiescent_slot(false);
        assert!(!sync.step_wake_peer_on_strict_custody_delta(true, false, true, true));
        assert!(!sync.step_wake_peer_on_strict_custody_delta(true, true, false, true));
        assert!(!sync.step_wake_peer_on_strict_custody_delta(true, true, true, false));
        assert!(sync.step_wake_peer_on_strict_custody_delta(true, true, true, true));
        assert_eq!(VerifiedOscCustodyMachine::classify_custody_seal_and_quiescence_wake(true, false, false, true, 0, 1), (false, false));
        assert_eq!(VerifiedOscCustodyMachine::classify_custody_seal_and_quiescence_wake(false, true, false, true, 0, 1), (false, false));
        assert_eq!(VerifiedOscCustodyMachine::classify_custody_seal_and_quiescence_wake(false, false, false, true, 1, 1), (true, false));
        assert_eq!(VerifiedOscCustodyMachine::classify_custody_seal_and_quiescence_wake(false, false, false, false, 1, 1), (true, true));
        assert_eq!(VerifiedOscCustodyMachine::classify_custody_seal_and_quiescence_wake(false, false, false, true, 0, 1), (true, true));
        assert_eq!(VerifiedOscCustodyMachine::classify_custody_seal_and_quiescence_wake(false, false, false, true, 1, 2), (true, true));
        assert_eq!(VerifiedOscCustodyMachine::classify_custody_seal_and_quiescence_wake(false, false, true, true, 1, 1), (true, true));
        assert!(!VerifiedSessionGateMachine::should_advertise_new_scope_anchor_hello(2, 2));
        assert!(!VerifiedSessionGateMachine::should_advertise_new_scope_anchor_hello(3, 2));
        assert!(VerifiedSessionGateMachine::should_advertise_new_scope_anchor_hello(2, 3));
        assert_eq!(VerifiedSessionGateMachine::compute_post_transition_scope_anchor_watermark(false, true, 4), 0);
        assert_eq!(VerifiedSessionGateMachine::compute_post_transition_scope_anchor_watermark(true, false, 4), 0);
        assert_eq!(VerifiedSessionGateMachine::compute_post_transition_scope_anchor_watermark(true, true, 4), 4);
        assert_eq!(VerifiedSessionGateMachine::record_sent_scope_anchors_for_session(false, 5), 0);
        assert_eq!(VerifiedSessionGateMachine::record_sent_scope_anchors_for_session(true, 5), 5);
        assert!(!VerifiedSessionGateMachine::classify_blocked_hello_denial_action(true, true));
        assert!(VerifiedSessionGateMachine::classify_blocked_hello_denial_action(true, false));
        assert!(VerifiedSessionGateMachine::classify_blocked_hello_denial_action(false, true));
        assert!(VerifiedSessionGateMachine::should_send_hello_reply_on_admit(false, false));
        assert!(VerifiedSessionGateMachine::should_send_hello_reply_on_admit(true, true));
        assert!(!VerifiedSessionGateMachine::should_send_hello_reply_on_admit(true, false));
        assert_eq!(
            VerifiedSessionGateMachine::decide_hello_reply_on_admit(true, true, true, true, false, false),
            HELLO_ADMIT_REPLY_AS_INITIAL_REFRESH
        );
        assert_eq!(
            VerifiedSessionGateMachine::decide_hello_reply_on_admit(true, false, true, false, true, false),
            HELLO_ADMIT_REPLY_AS_REPLY
        );
        assert_eq!(
            VerifiedSessionGateMachine::decide_hello_reply_on_admit(true, true, true, false, false, false),
            HELLO_ADMIT_REPLY_NONE
        );
        assert!(!VerifiedSessionGateMachine::classify_effective_presence_standing(false, false));
        assert!(!VerifiedSessionGateMachine::classify_effective_presence_standing(true, true));
        assert!(VerifiedSessionGateMachine::classify_effective_presence_standing(true, false));
        assert!(!VerifiedSessionGateMachine::reconcile_session_standing_on_policy_update(false, false, true));
        assert!(VerifiedSessionGateMachine::reconcile_session_standing_on_policy_update(false, false, false));
        assert!(VerifiedSessionGateMachine::reconcile_session_standing_on_policy_update(true, false, true));
        assert!(!VerifiedSessionGateMachine::reconcile_session_standing_on_policy_update(true, true, false));
    }

    #[test]
    fn osc_custody_semilattice_spray_conservation_and_nullifier_witness() {
        let sa = [0x10; 32];
        let sb = [0x20; 32];
        let j_ab = VerifiedOscCustodyMachine::join_osc_pair_secret_hello(Some(sa), sb, false);
        let j_ba = VerifiedOscCustodyMachine::join_osc_pair_secret_hello(Some(sb), sa, false);
        assert_eq!(j_ab.chosen_secret, sa);
        assert_eq!(j_ab.chosen_secret, j_ba.chosen_secret);
        assert!(!j_ab.adopt_incoming && j_ba.adopt_incoming);
        let j_reply = VerifiedOscCustodyMachine::join_osc_pair_secret_hello(Some(sa), sa, true);
        assert!(j_reply.mark_confirmed && !j_reply.need_echo);

        for q in 0u8..=16 {
            let s = VerifiedOscCustodyMachine::split_spray_quota(q, true);
            assert_eq!(s.keep + s.give, q);
            if s.did_split {
                assert!(s.give >= 1 && s.keep < q);
            }
        }

        let pre = [0x55; 32];
        let h = [
            0xa8, 0x06, 0x99, 0x3b, 0x40, 0x3c, 0x7c, 0x95, 0x91, 0x2f, 0x77, 0x15, 0x62, 0x01, 0xd8, 0x9a,
            0x28, 0x6c, 0x3b, 0x40, 0x2b, 0x9c, 0x4f, 0xe8, 0x92, 0x1d, 0x07, 0x49, 0x3e, 0x8b, 0x11, 0x7f,
        ];
        let wrong_h = [0xAA; 32];
        assert!(VerifiedNullifierPreimageWitness::try_mint(true, false, pre, h, wrong_h).is_none());
        assert!(VerifiedNullifierPreimageWitness::try_mint(false, false, pre, h, h).is_none());
        assert!(VerifiedNullifierPreimageWitness::try_mint(true, true, pre, h, h).is_none());
        let w = VerifiedNullifierPreimageWitness::try_mint(true, false, pre, h, h).expect("valid nullifier witness");
        let mut osc = VerifiedOscCustodyMachine::new();
        let _ = osc.admit_custody_slot_step(false);
        let (_, _, out_pre) = osc.apply_nullifier_with_witness(true, w);
        assert_eq!(out_pre, pre);

        let (retain_s, steady) = VerifiedOscCustodyMachine::compute_littles_law_budget(120, 30, 200_000_000, 1_000);
        assert!(retain_s >= 3_600);
        assert!(steady <= 10_000_000);
    }

    #[test]
    fn session_gate_256_evicts_revoked_first_and_parked_emits_zero() {
        let mut link = VerifiedQuarantinedLinkMealy::new();
        let parked = link.step_autonomous_hello_retry(false, true);
        assert_eq!(parked.action, SESSION_RETRY_ACTION_PARKED);
        assert_eq!(parked.emit_packets, 0);
        assert_eq!(link.remaining_budget(), 6);
        let denied = link.step_autonomous_hello_retry(true, false);
        assert_eq!(denied.action, SESSION_RETRY_ACTION_EVICT);
        assert_eq!(denied.emit_packets, 0);
        assert_eq!(link.remaining_budget(), 0);

        let mut gate = VerifiedSessionGateMachine::new();
        for i in 0..MAX_SESSION_GATE_PEERS {
            assert_eq!(gate.admit_new_quarantined_slot(), SESSION_SLOT_ADMIT_FREE);
            if i < 4 {
                gate.transition_quarantined_to_revoked();
            }
        }
        assert_eq!(gate.total_entries(), MAX_SESSION_GATE_PEERS);
        assert_eq!(gate.admit_new_quarantined_slot(), SESSION_SLOT_EVICT_OLDEST_REVOKED);
        assert_eq!(gate.total_entries(), MAX_SESSION_GATE_PEERS);
    }

    #[test]
    fn digest_arena_65536_recycle_and_512_demand_cap() {
        let mut sync = VerifiedRatelessSyncMachine::new();
        for _ in 0..MAX_DIGEST_ARENA_SLOTS {
            assert_eq!(sync.arena_alloc_slot_step(), ARENA_INTERN_PUSH_NEW);
        }
        assert_eq!(sync.arena_alloc_slot_step(), ARENA_INTERN_NEEDS_RECYCLE);
        sync.arena_release_slot_step();
        assert_eq!(sync.arena_alloc_slot_step(), ARENA_INTERN_POP_FREE);
        assert!(sync.mint_extended_demand_permit(false, MAX_RATELESS_DEMAND_CELLS, 64).is_none());
        let (_, fallback_none) = sync.evaluate_peel_step(false, false, 0, 0, MAX_RATELESS_DEMAND_CELLS);
        assert!(fallback_none.is_none());
    }

    #[test]
    fn recovery_probe_mealy_strictly_decays_to_zero_packets() {
        let mut probe = VerifiedRecoveryProbeMealy::new();
        for expected_rem in (0u8..6).rev() {
            let step = probe.step_probe_pulse(false);
            assert!(step.should_emit_probe);
            assert_eq!(step.packets_authorized, 1);
            assert_eq!(step.remaining_rounds, expected_rem);
        }
        assert!(probe.is_quiescent());
        let done = probe.step_probe_pulse(false);
        assert!(!done.should_emit_probe && done.packets_authorized == 0);

        let mut early = VerifiedRecoveryProbeMealy::new();
        early.mark_recovered();
        assert!(early.is_quiescent());
        let post_rec = early.step_probe_pulse(false);
        assert!(!post_rec.should_emit_probe && post_rec.packets_authorized == 0);
    }
}
