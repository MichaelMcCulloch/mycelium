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
//! Single-AST Verus-Verified Transport, Relay, Kirchhoff, BGP Prefix-Trie, ARQ & NAT Kernels.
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
    proof fn lemma_yukawa_wave_step_bounds(
        wave_energy_q16: u32,
        g: u32,
        rho: u32,
        k: u128,
        split_degree: usize,
    )
        requires
            wave_energy_q16 >= 1024u32,
            g <= 65_536u32,
            rho <= 1_024u32,
            1u128 <= k,
            k <= 65_536u128,
            split_degree >= 1usize,
            (split_degree <= 65_536usize) ==> (k == split_degree as u128),
            (split_degree > 65_536usize) ==> (k == 65_536u128),
        ensures
            ((wave_energy_q16 as nat) * (g as nat)) <= (u128::MAX as nat),
            (((wave_energy_q16 as nat) * (g as nat)) * 3nat) <= (u128::MAX as nat),
            ((((wave_energy_q16 as nat) * (g as nat)) * 3nat) * 256nat) <= (u128::MAX as nat),
            ((rho as nat) * (rho as nat)) <= 1_048_576nat,
            ((k as nat) * 65_536nat) <= (u128::MAX as nat),
            (((k as nat) * 65_536nat) * 4nat) <= (u128::MAX as nat),
            ((((k as nat) * 65_536nat) * 4nat) * (256nat + (rho as nat) * (rho as nat))) > 0nat,
            ((((k as nat) * 65_536nat) * 4nat) * (256nat + (rho as nat) * (rho as nat))) <= (u128::MAX as nat),
            ({
                let num: nat = (((wave_energy_q16 as nat) * (g as nat)) * 3nat) * 256nat;
                let den: nat = (((k as nat) * 65_536nat) * 4nat) * (256nat + (rho as nat) * (rho as nat));
                let raw: nat = num / den;
                raw <= ((wave_energy_q16 as nat) * 3nat) / 4nat
                    && raw < (wave_energy_q16 as nat)
                    && raw <= (u32::MAX as nat)
                    && ((raw as nat) * (k as nat)) <= ((wave_energy_q16 as nat) * 3nat) / 4nat
                    && ((split_degree > 65_536usize && wave_energy_q16 <= 65_536u32) ==> raw < 1024nat)
            }),
    {
        assert(
            ((wave_energy_q16 as nat) * (g as nat)) <= (u128::MAX as nat)
            && (((wave_energy_q16 as nat) * (g as nat)) * 3nat) <= (u128::MAX as nat)
            && ((((wave_energy_q16 as nat) * (g as nat)) * 3nat) * 256nat) <= (u128::MAX as nat)
            && ((rho as nat) * (rho as nat)) <= 1_048_576nat
            && ((k as nat) * 65_536nat) <= (u128::MAX as nat)
            && (((k as nat) * 65_536nat) * 4nat) <= (u128::MAX as nat)
            && ((((k as nat) * 65_536nat) * 4nat) * (256nat + (rho as nat) * (rho as nat))) > 0nat
            && ((((k as nat) * 65_536nat) * 4nat) * (256nat + (rho as nat) * (rho as nat))) <= (u128::MAX as nat)
        ) by (nonlinear_arith)
            requires
                (wave_energy_q16 as nat) <= (u32::MAX as nat),
                (g as nat) <= 65_536nat,
                (rho as nat) <= 1_024nat,
                1nat <= (k as nat),
                (k as nat) <= 65_536nat,
                (u32::MAX as nat) == 0xFFFF_FFFFnat,
                (u128::MAX as nat) == 0xFFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFFnat,
        ;
        let num: nat = (((wave_energy_q16 as nat) * (g as nat)) * 3nat) * 256nat;
        let den: nat = (((k as nat) * 65_536nat) * 4nat) * (256nat + (rho as nat) * (rho as nat));
        let raw: nat = num / den;
        assert(
            raw * (k as nat) <= ((wave_energy_q16 as nat) * 3nat) / 4nat
            && raw <= ((wave_energy_q16 as nat) * 3nat) / 4nat
            && raw < (wave_energy_q16 as nat)
            && raw <= (u32::MAX as nat)
        ) by (nonlinear_arith)
            requires
                wave_energy_q16 >= 1024u32,
                (g as nat) <= 65_536nat,
                1nat <= (k as nat),
                (k as nat) <= 65_536nat,
                num == (((wave_energy_q16 as nat) * (g as nat)) * 3nat) * 256nat,
                den == (((k as nat) * 65_536nat) * 4nat) * (256nat + (rho as nat) * (rho as nat)),
                raw == num / den,
                (u32::MAX as nat) == 0xFFFF_FFFFnat,
        ;
        if split_degree > 65_536usize && wave_energy_q16 <= 65_536u32 {
            assert(raw < 1024nat) by (nonlinear_arith)
                requires
                    wave_energy_q16 <= 65_536u32,
                    (g as nat) <= 65_536nat,
                    k == 65_536u128,
                    num == (((wave_energy_q16 as nat) * (g as nat)) * 3nat) * 256nat,
                    den == (((k as nat) * 65_536nat) * 4nat) * (256nat + (rho as nat) * (rho as nat)),
                    raw == num / den,
            ;
        }
    }

    proof fn lemma_scaled_token_bucket_refill_bounds(
        cur: u32,
        elapsed_us: u64,
        rate_pps: u32,
        burst_cap: u32,
    )
        requires
            rate_pps > 0u32,
            burst_cap > 0u32,
            cur <= burst_cap,
        ensures ({
            let full_secs: u64 = elapsed_us / 1_000_000u64;
            let cap_secs: u64 = if full_secs > 1_000_000u64 { 1_000_000u64 } else { full_secs };
            let rem_us: u64 = elapsed_us % 1_000_000u64;
            let mul1: nat = (cap_secs as nat) * (rate_pps as nat);
            let mul2: nat = (rem_us as nat) * (rate_pps as nat);
            let add_nat: nat = mul1 + mul2 / 1_000_000nat;
            let total_nat: nat = (cur as nat) + add_nat;
            &&& mul1 <= (u128::MAX as nat)
            &&& mul2 <= (u128::MAX as nat)
            &&& (mul1 + mul2 / 1_000_000nat) <= (u128::MAX as nat)
            &&& total_nat <= (u128::MAX as nat)
            &&& (elapsed_us == 0u64 ==> add_nat == 0nat)
            &&& ((elapsed_us >= 1_000_000u64 && rate_pps >= burst_cap) ==> add_nat >= (burst_cap as nat))
        }),
    {
        let full_secs: u64 = elapsed_us / 1_000_000u64;
        let cap_secs: u64 = if full_secs > 1_000_000u64 { 1_000_000u64 } else { full_secs };
        let rem_us: u64 = elapsed_us % 1_000_000u64;
        let mul1: nat = (cap_secs as nat) * (rate_pps as nat);
        let mul2: nat = (rem_us as nat) * (rate_pps as nat);
        let add_nat: nat = mul1 + mul2 / 1_000_000nat;
        assert(
            ((cap_secs as nat) * (rate_pps as nat)) <= (u128::MAX as nat)
            && ((rem_us as nat) * (rate_pps as nat)) <= (u128::MAX as nat)
            && ((cap_secs as nat) * (rate_pps as nat) + ((rem_us as nat) * (rate_pps as nat)) / 1_000_000nat) <= (u128::MAX as nat)
            && ((cur as nat) + ((cap_secs as nat) * (rate_pps as nat) + ((rem_us as nat) * (rate_pps as nat)) / 1_000_000nat)) <= (u128::MAX as nat)
        ) by (nonlinear_arith)
            requires
                (cap_secs as nat) <= 1_000_000nat,
                (rem_us as nat) < 1_000_000nat,
                (rate_pps as nat) <= (u32::MAX as nat),
                (cur as nat) <= (u32::MAX as nat),
                (u32::MAX as nat) == 0xFFFF_FFFFnat,
                (u128::MAX as nat) == 0xFFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFFnat,
        ;
        if elapsed_us == 0u64 {
            assert(full_secs == 0u64 && cap_secs == 0u64 && rem_us == 0u64 && add_nat == 0nat) by (nonlinear_arith)
                requires
                    elapsed_us == 0u64,
                    full_secs == elapsed_us / 1_000_000u64,
                    cap_secs == (if full_secs > 1_000_000u64 { 1_000_000u64 } else { full_secs }),
                    rem_us == elapsed_us % 1_000_000u64,
                    mul1 == (cap_secs as nat) * (rate_pps as nat),
                    mul2 == (rem_us as nat) * (rate_pps as nat),
                    add_nat == mul1 + mul2 / 1_000_000nat,
            ;
        }
        if elapsed_us >= 1_000_000u64 && rate_pps >= burst_cap {
            assert(full_secs >= 1u64 && cap_secs >= 1u64 && mul1 >= (burst_cap as nat) && add_nat >= (burst_cap as nat)) by (nonlinear_arith)
                requires
                    elapsed_us >= 1_000_000u64,
                    rate_pps >= burst_cap,
                    full_secs == elapsed_us / 1_000_000u64,
                    cap_secs == (if full_secs > 1_000_000u64 { 1_000_000u64 } else { full_secs }),
                    mul1 == (cap_secs as nat) * (rate_pps as nat),
                    mul2 == (rem_us as nat) * (rate_pps as nat),
                    add_nat == mul1 + mul2 / 1_000_000nat,
            ;
        }
    }

    proof fn lemma_u64_shl_7_bounds(shift: u32)
        requires shift <= 7u32,
        ensures
            (1u64 << shift) >= 1u64,
            (1u64 << shift) <= 128u64,
            (shift == 7u32) ==> ((1u64 << shift) == 128u64),
    {
        assert(
            (1u64 << shift) >= 1u64
            && (1u64 << shift) <= 128u64
            && ((shift == 7u32) ==> ((1u64 << shift) == 128u64))
        ) by (bit_vector)
            requires shift <= 7u32,;
    }

    proof fn lemma_u8_mask_0x3f(x: u8)
        ensures (x & 0x3Fu8) <= 63u8,
    {
        assert((x & 0x3Fu8) <= 63u8) by (bit_vector);
    }

    proof fn lemma_prefix_trie_cap_le_128(eff_depth: u64, eff_k: u64)
        requires
            eff_depth <= 64u64,
            eff_k <= 2u64,
        ensures
            ((eff_depth as nat) * (eff_k as nat)) <= 128nat,
    {
        assert(((eff_depth as nat) * (eff_k as nat)) <= 128nat) by (nonlinear_arith)
            requires eff_depth <= 64u64, eff_k <= 2u64,;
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
    /// Physical bearer transport profile governing MTU, AIMD congestion window, PTO, and keepalive cadence.
    pub struct VerifiedBearerProfile {
        pub max_dgram_bytes: usize,
        pub initial_cwnd_chunks: usize,
        pub max_cwnd_chunks: usize,
        pub initial_pto_ms: u64,
        pub keepalive_secs: u64,
    }
}

dual_consts! {
    /// Maximum hop TTL for routed unicast `SocialRelayPacket` forwarding (`<= 8`, matching `MAX_AS_HOPS = 8`).
    pub const MAX_ROUTED_RELAY_TTL: u8 = 8;
    /// Maximum hop TTL for blind rendezvous exploration (`<= 2`).
    pub const MAX_BLIND_RELAY_TTL: u8 = 2;
    /// Maximum per-hop neighbor fanout during blind rendezvous exploration (`<= 6`).
    pub const MAX_BLIND_RELAY_FANOUT: usize = 6;
    /// Hard transit `SocialRelayPacket` datagrams forwarded per second per node (`32 pkt/s`).
    pub const MAX_RELAY_PKTS_PER_SEC: u32 = 32;
    /// Hard token-bucket burst ceiling for transit relay packets (`32` packets).
    pub const MAX_RELAY_BURST_PKTS: u64 = 32;
    /// Hard outer UDP datagram MTU ceiling (`1,372 B`).
    pub const MAX_OUTER_UDP_MTU_BYTES: usize = 1_372;
    /// Initial Q16.16 wave energy at hop 0 for `SocialRelayPacket` diffusion (`1.0 = 65_536`).
    pub const INITIAL_WAVE_ENERGY_Q16: u32 = 65_536;
    /// Minimum quantum wave-energy floor (`1_024 = 1/64`) below which relay wave extinguishes.
    const WAVE_QUANTUM_FLOOR_Q16: u32 = 1_024;
    /// Self-centered binary-trie leaf quantum (`4` peers per prefix leaf).
    pub const PREFIX_TRIE_LEAF_QUANTUM: usize = 4;
    /// Prefix-trie routing degree bounds (`depth <= 64`, `k_per_prefix <= 2`, `active <= 128`).
    pub const PREFIX_TRIE_MAX_DEPTH: u8 = 64;
    pub const PREFIX_TRIE_MAX_K_PER_PREFIX: u8 = 2;
    pub const PREFIX_TRIE_MAX_ACTIVE_NEIGHBORS: u64 = 128;
    /// Maximum Kirchhoff witness conductance in `Q0.16` (`1.0 = 65_536`).
    pub const KIRCHHOFF_MAX_CONDUCTANCE_Q16: u32 = 65_536;
    /// Minimum diurnal persistence floor in `Q0.16` (`4_096 = 1/16`).
    pub const MIN_DIURNAL_PERSISTENCE_Q16: u32 = 4_096;
    /// Out-of-mesh Home Relay floor conductance in `Q0.16` (`512 = 1/128`).
    pub const OUT_OF_MESH_RELAY_FLOOR_CONDUCTANCE_Q16: u32 = 512;
    /// Aggregate transit forwarding ceiling for dedicated Home Relays (`16,384 pkt/s`).
    pub const MAX_RELAY_SERVER_AGGREGATE_PKTS_PER_SEC: u32 = 16_384;
    /// Aggregate transit forwarding ceiling for sovereign peer witnesses / mobile nodes (`256 pkt/s`).
    pub const MAX_WITNESS_AGGREGATE_PKTS_PER_SEC: u32 = 256;
    /// Per-source-IP (CGNAT gateway) forwarding ceiling on dedicated Home Relays (`4,096 pkt/s`).
    pub const MAX_RELAY_PER_IP_SERVER_PKTS_PER_SEC: u32 = 4_096;
    /// Per-source socket forwarding ceiling on dedicated Home Relays (`256 pkt/s`).
    pub const MAX_RELAY_SERVER_SOURCE_PKTS_PER_SEC: u32 = 256;
    /// Maximum tracked per-source token buckets on mobile/client nodes (`1,024`).
    pub const MAX_RELAY_PER_SOURCE_BUCKETS_CLIENT: usize = 1_024;
    /// Maximum tracked per-source token buckets on dedicated Home Relays (`65,536`).
    pub const MAX_RELAY_PER_SOURCE_BUCKETS_SERVER: usize = 65_536;
    /// Maximum blinded rendezvous route entries on mobile/client nodes (`1,024`).
    pub const MAX_RENDEZVOUS_ROUTES_CLIENT: usize = 1_024;
    /// Maximum blinded rendezvous route entries on dedicated Home Relays (`65,536`).
    pub const MAX_RENDEZVOUS_ROUTES_SERVER: usize = 65_536;
    /// Maximum exponential ARQ retry backoff ceiling (`30,000 ms`).
    pub const ARQ_MAX_BACKOFF_MS: u64 = 30_000;
    /// Maximum age in seconds before expiring stalled outbound transfer (`120 s`).
    pub const ARQ_MAX_AGE_SECS: u64 = 120;
    /// Delay before emitting the one-shot `RendezvousRegister(reflect_req=false)` NAT assurance packet (`2,500 ms`).
    pub const NAT_ASSURE_STREAM_DELAY_MS: u64 = 2_500;
    /// Physical bearer medium tags for [`bearer_profile_for_medium_kernel`].
    pub const BEARER_MEDIUM_BLE: u8 = 0;
    pub const BEARER_MEDIUM_SHADOW_TCP: u8 = 1;
    pub const BEARER_MEDIUM_LAN_DIRECT: u8 = 2;
    pub const BEARER_MEDIUM_WAN_UDP: u8 = 3;
}

dual_verified! {
    /// Roaming UDP address migration gate: upgrades `sess.addr` only after post-AEAD
    /// authentication and replay-window freshness.
    #[inline] #[must_use]
    pub fn authorize_roaming_addr_migration(
        peer_revoked: bool, stealth_aead_valid: bool, replay_fresh: bool,
    ) -> (allowed: bool)
        requires []
        ensures [allowed == (!peer_revoked && stealth_aead_valid && replay_fresh)]
    {
        !peer_revoked && stealth_aead_valid && replay_fresh
    }

    /// Zero-knowledge `SocialRelayPacket` hop-forwarding & strict TTL-descent gate.
    #[inline] #[must_use]
    pub fn authorize_social_relay_forward(
        ttl: u8, max_ttl: u8, already_seen: bool, sender_revoked: bool,
    ) -> (next_ttl: Option<u8>)
        requires []
        ensures [
            match next_ttl {
                Some(n) => ttl > 0 && ttl <= max_ttl && !already_seen && !sender_revoked && n == ttl - 1 && n < ttl,
                None => ttl == 0 || ttl > max_ttl || already_seen || sender_revoked,
            },
        ]
    {
        if ttl > 0 && ttl <= max_ttl && !already_seen && !sender_revoked {
            Some(ttl - 1)
        } else {
            None
        }
    }

    /// Seen-cache at-most-once forwarding gate with strict TTL decrement (`!already_seen && incoming_ttl > 0`).
    #[inline] #[must_use]
    pub fn evaluate_relay_hop_gate(already_seen: bool, incoming_ttl: u64) -> (res: (bool, u64))
        requires []
        ensures [
            !(already_seen || incoming_ttl == 0u64) || (!res.0 && res.1 == 0u64),
            !(!already_seen && incoming_ttl > 0u64) || (res.0 && res.1 == incoming_ttl - 1u64 && res.1 < incoming_ttl),
        ]
    {
        if already_seen || incoming_ttl == 0u64 {
            (false, 0u64)
        } else {
            (true, incoming_ttl - 1u64)
        }
    }

    /// Hard `32 pkt/s` (`MAX_RELAY_BURST_PKTS = 32`) transit relay token-bucket step kernel.
    #[inline] #[must_use]
    pub fn token_bucket_step_exec(tokens: u64, offered_pkts: u64) -> (res: (u64, u64))
        requires [tokens <= MAX_RELAY_BURST_PKTS]
        ensures [
            res.0 <= tokens + (MAX_RELAY_PKTS_PER_SEC as u64),
            res.1 <= MAX_RELAY_BURST_PKTS,
            res.0 + res.1 <= tokens + (MAX_RELAY_PKTS_PER_SEC as u64),
        ]
    {
        let spendable: u64 = tokens + (MAX_RELAY_PKTS_PER_SEC as u64);
        let admitted: u64 = if offered_pkts <= spendable { offered_pkts } else { spendable };
        let remaining: u64 = spendable - admitted;
        let next_tokens: u64 = if remaining <= MAX_RELAY_BURST_PKTS { remaining } else { MAX_RELAY_BURST_PKTS };
        (admitted, next_tokens)
    }

    /// `N = 1,000,000`-node storm-free `SocialRelayPacket` forwarding planner returning `(fanout, next_ttl)`:
    /// routed unicast uses `fanout = 1` up to `MAX_ROUTED_RELAY_TTL = 8` hops; blind exploration uses `<= 6` fanout up to `2` hops.
    #[inline] #[must_use]
    pub fn compute_social_relay_plan(
        has_known_route: bool,
        eligible_neighbors: usize,
        incoming_ttl: u8,
        rate_tokens_remaining: u32,
        already_seen: bool,
        sender_revoked: bool,
    ) -> (plan: (usize, u8))
        requires []
        ensures [
            !(already_seen || sender_revoked || incoming_ttl == 0 || rate_tokens_remaining == 0 || eligible_neighbors == 0) || (plan.0 == 0 && plan.1 == 0),
            plan.0 <= eligible_neighbors,
            !has_known_route || plan.0 <= 1,
            has_known_route || plan.0 <= 6,
            !(plan.0 > 0) || (
                !already_seen && !sender_revoked && incoming_ttl > 0 && rate_tokens_remaining > 0
                && plan.1 < incoming_ttl && (!has_known_route || plan.1 < MAX_ROUTED_RELAY_TTL) && (has_known_route || plan.1 < MAX_BLIND_RELAY_TTL)
            ),
        ]
    {
        if already_seen || sender_revoked || incoming_ttl == 0 || rate_tokens_remaining == 0 || eligible_neighbors == 0 {
            (0, 0)
        } else if has_known_route {
            let eff = if incoming_ttl > MAX_ROUTED_RELAY_TTL { MAX_ROUTED_RELAY_TTL } else { incoming_ttl };
            (1, eff - 1)
        } else {
            let eff = if incoming_ttl > MAX_BLIND_RELAY_TTL { MAX_BLIND_RELAY_TTL } else { incoming_ttl };
            let fanout = if eligible_neighbors > MAX_BLIND_RELAY_FANOUT { MAX_BLIND_RELAY_FANOUT } else { eligible_neighbors };
            (fanout, eff - 1)
        }
    }

    /// Shear-thickening Mycorrhizal Conductance `G` in `Q0.16` (`1..=65_536`).
    #[cfg_attr(verus_keep_ghost, verifier::nonlinear)]
    #[inline] #[must_use]
    pub fn mycorrhizal_conductance_q16(flux_in: u64, flux_out: u64) -> (g_q16: u32)
        requires []
        ensures [0 < g_q16 && g_q16 <= 65_536, !(flux_in == flux_out) || g_q16 == 32_768]
    {
        let num: u128 = (flux_in as u128) + 1u128;
        let den: u128 = (flux_in as u128) + (flux_out as u128) + 2u128;
        let raw: u128 = (num * 65_536u128) / den;
        if raw == 0 { 1u32 } else { raw as u32 }
    }

    /// Lyapunov potential strict descent check over the leading 64-bit Kademlia XOR distance.
    #[inline] #[must_use]
    pub fn lyapunov_xor_step_descends(curr_dist_hi64: u64, next_dist_hi64: u64) -> (descends: bool)
        requires []
        ensures [descends == (next_dist_hi64 < curr_dist_hi64)]
    {
        next_dist_hi64 < curr_dist_hi64
    }

    /// Conserved Wave-Energy + Subcritical Yukawa Screening (`3/4`) + Smooth Quadratic Turgor.
    #[inline] #[must_use]
    pub fn yukawa_wave_relay_step_q16(
        wave_energy_q16: u32,
        link_conductance_q16: u32,
        split_degree: usize,
        transit_pkts_per_sec: u32,
    ) -> (next_energy_q16: u32)
        requires []
        ensures [
            next_energy_q16 <= (wave_energy_q16 * 3) / 4,
            !(wave_energy_q16 > 0) || next_energy_q16 < wave_energy_q16,
            !(split_degree >= 1 && split_degree <= 65_536) || next_energy_q16 * split_degree <= (wave_energy_q16 * 3) / 4,
            !(split_degree >= 1 && wave_energy_q16 <= INITIAL_WAVE_ENERGY_Q16) || next_energy_q16 * split_degree <= (wave_energy_q16 * 3) / 4,
            !(wave_energy_q16 < 1_024 || split_degree == 0 || link_conductance_q16 == 0) || next_energy_q16 == 0,
            next_energy_q16 == 0 || next_energy_q16 >= 1_024,
        ]
    {
        if wave_energy_q16 < WAVE_QUANTUM_FLOOR_Q16 || split_degree == 0 || link_conductance_q16 == 0 {
            0
        } else {
            let g: u32 = if link_conductance_q16 > 65_536 { 65_536 } else { link_conductance_q16 };
            let rho: u32 = if transit_pkts_per_sec > 1_024 { 1_024 } else { transit_pkts_per_sec };
            let k: u128 = if split_degree > 65_536 { 65_536u128 } else { split_degree as u128 };
            verus_proof! {
                lemma_yukawa_wave_step_bounds(wave_energy_q16, g, rho, k, split_degree);
            }
            let num: u128 = (wave_energy_q16 as u128) * (g as u128) * 3u128 * 256u128;
            let den: u128 = k * 65_536u128 * 4u128 * (256u128 + (rho as u128) * (rho as u128));
            let raw: u32 = (num / den) as u32;
            if raw < WAVE_QUANTUM_FLOOR_Q16 { 0 } else { raw }
        }
    }

    /// WireGuard-style stealth ingress authorization kernel for world-exposed Home Relays.
    #[inline] #[must_use]
    pub fn authorize_world_relay_ingress(
        requires_relay_key: bool,
        has_valid_relay_mac: bool,
        timestamp_skew_ok: bool,
        is_replay: bool,
    ) -> (allowed: bool)
        requires []
        ensures [
            allowed == (!requires_relay_key || (has_valid_relay_mac && timestamp_skew_ok && !is_replay)),
            !(requires_relay_key && !has_valid_relay_mac) || !allowed,
            !(requires_relay_key && (!timestamp_skew_ok || is_replay)) || !allowed,
        ]
    {
        !requires_relay_key || (has_valid_relay_mac && timestamp_skew_ok && !is_replay)
    }

    /// Cross-zone relay egress SSRF prevention kernel.
    #[inline] #[must_use]
    pub fn authorize_relay_egress_target(
        relay_server_mode: bool,
        dst_is_invalid_special: bool,
        src_is_public_wan: bool,
        dst_is_private_lan: bool,
        dst_authenticated_with_relay_key: bool,
    ) -> (allowed: bool)
        requires []
        ensures [
            !dst_is_invalid_special || !allowed,
            !(relay_server_mode && src_is_public_wan && dst_is_private_lan && !dst_authenticated_with_relay_key) || !allowed,
        ]
    {
        !dst_is_invalid_special && !(relay_server_mode && src_is_public_wan && dst_is_private_lan && !dst_authenticated_with_relay_key)
    }

    /// Kirchhoff Parallel-Conductance Rendezvous Witness Score in `Q0.16`.
    #[cfg_attr(verus_keep_ghost, verifier::nonlinear)]
    #[inline] #[must_use]
    pub fn witness_anchor_conductance_q16(
        unsolicited_inbound_verified: bool,
        availability_ewma_q16: u32,
        diurnal_persistence_q16: u32,
        same_prefix_peer_count: u32,
    ) -> (conductance: u32)
        requires []
        ensures [
            unsolicited_inbound_verified || conductance == 0,
            same_prefix_peer_count > 0 || conductance == 0,
            conductance <= 65_536,
        ]
    {
        if !unsolicited_inbound_verified || same_prefix_peer_count == 0 {
            0u32
        } else {
            let avail: u64 = if availability_ewma_q16 > 65_536 { 65_536u64 } else { availability_ewma_q16 as u64 };
            let diurnal: u64 = if diurnal_persistence_q16 > 65_536 {
                65_536u64
            } else if diurnal_persistence_q16 < 4_096 {
                4_096u64
            } else {
                diurnal_persistence_q16 as u64
            };
            let raw: u64 = (avail * diurnal) / 65_536u64;
            let diversified: u64 = raw / (same_prefix_peer_count as u64);
            diversified as u32
        }
    }

    /// Kirchhoff parallel boundary + interior bridge slot selector for pairing tickets:
    /// self-obviates the out-of-mesh relay boundary slot (`(false, 2)`) whenever at least two
    /// in-mesh sovereign witnesses meet or exceed `OUT_OF_MESH_RELAY_FLOOR_CONDUCTANCE_Q16`.
    #[inline] #[must_use]
    pub fn select_kirchhoff_boundary_and_interior_slots(
        has_out_of_mesh_relay: bool,
        top_in_mesh_g1: u32,
        top_in_mesh_g2: u32,
    ) -> (out: (bool, u8))
        requires []
        ensures [
            out.1 <= 2u8,
            !(top_in_mesh_g1 >= OUT_OF_MESH_RELAY_FLOOR_CONDUCTANCE_Q16
                && top_in_mesh_g2 >= OUT_OF_MESH_RELAY_FLOOR_CONDUCTANCE_Q16)
                || (!out.0 && out.1 == 2u8),
            (top_in_mesh_g1 >= OUT_OF_MESH_RELAY_FLOOR_CONDUCTANCE_Q16
                && top_in_mesh_g2 >= OUT_OF_MESH_RELAY_FLOOR_CONDUCTANCE_Q16)
                || (out.0 == has_out_of_mesh_relay),
            !(has_out_of_mesh_relay
                && !(top_in_mesh_g1 >= OUT_OF_MESH_RELAY_FLOOR_CONDUCTANCE_Q16
                    && top_in_mesh_g2 >= OUT_OF_MESH_RELAY_FLOOR_CONDUCTANCE_Q16)
                && top_in_mesh_g1 > 0u32) || (out.0 && out.1 == 1u8),
            !(has_out_of_mesh_relay && top_in_mesh_g1 == 0u32
                && top_in_mesh_g2 < OUT_OF_MESH_RELAY_FLOOR_CONDUCTANCE_Q16) || (out.0 && out.1 == 0u8),
            !(!has_out_of_mesh_relay && top_in_mesh_g2 > 0u32) || (!out.0 && out.1 == 2u8),
            !(!has_out_of_mesh_relay && top_in_mesh_g2 == 0u32 && top_in_mesh_g1 > 0u32) || (!out.0 && out.1 == 1u8),
            !(!has_out_of_mesh_relay && top_in_mesh_g2 == 0u32 && top_in_mesh_g1 == 0u32) || (!out.0 && out.1 == 0u8),
            (if out.0 { 1usize } else { 0usize }) + (out.1 as usize) <= 2usize,
        ]
    {
        if top_in_mesh_g1 >= OUT_OF_MESH_RELAY_FLOOR_CONDUCTANCE_Q16
            && top_in_mesh_g2 >= OUT_OF_MESH_RELAY_FLOOR_CONDUCTANCE_Q16
        {
            (false, 2u8)
        } else if has_out_of_mesh_relay {
            if top_in_mesh_g1 > 0u32 { (true, 1u8) } else { (true, 0u8) }
        } else if top_in_mesh_g2 > 0u32 {
            (false, 2u8)
        } else if top_in_mesh_g1 > 0u32 {
            (false, 1u8)
        } else {
            (false, 0u8)
        }
    }

    /// Explicit first-party pairing precedence gate over rejected third-party introductions.
    #[inline] #[must_use]
    pub fn decide_explicit_pair_vs_intro_gate(
        is_blocked_or_device_revoked: bool,
        is_already_friend: bool,
        is_soft_bridge_handshake: bool,
        has_rejected_3p_intro: bool,
    ) -> (admit: bool)
        requires []
        ensures [
            admit == (!is_blocked_or_device_revoked && (is_already_friend || !(is_soft_bridge_handshake && has_rejected_3p_intro))),
            !is_blocked_or_device_revoked || !admit,
            !(!is_blocked_or_device_revoked && !is_soft_bridge_handshake) || admit,
            !(!is_blocked_or_device_revoked && !is_already_friend && is_soft_bridge_handshake && has_rejected_3p_intro) || !admit,
        ]
    {
        if is_blocked_or_device_revoked {
            false
        } else if is_already_friend {
            true
        } else {
            !(is_soft_bridge_handshake && has_rejected_3p_intro)
        }
    }

    /// Returns `true` iff `peer_coord` shares the top `depth` bits with `self_coord` and differs at bit `63 - depth`.
    #[inline] #[must_use]
    fn prefix_trie_in_sibling_leaf(self_coord: u64, peer_coord: u64, depth: u8) -> (in_sib: bool)
        requires [depth < 64u8]
        ensures [
            in_sib == ((depth == 0u8 || ((self_coord ^ peer_coord) >> (64u8 - depth)) == 0u64)
                && (((self_coord ^ peer_coord) >> (63u8 - depth)) & 1u64) == 1u64),
        ]
    {
        let diff: u64 = self_coord ^ peer_coord;
        let top_ok: bool = if depth == 0 { true } else { (diff >> (64u8 - depth)) == 0u64 };
        let bit_diff: bool = ((diff >> (63u8 - depth)) & 1u64) == 1u64;
        top_ok && bit_diff
    }

    /// Logarithmic Prefix-Trie Active Routing Degree Bound.
    #[inline] #[must_use]
    pub fn bound_prefix_trie_active_neighbors(
        n_peers: u64,
        depth: u8,
        k_per_prefix: u8,
    ) -> (active: u64)
        requires []
        ensures [
            active <= PREFIX_TRIE_MAX_ACTIVE_NEIGHBORS,
            active <= n_peers,
            !(depth <= PREFIX_TRIE_MAX_DEPTH && k_per_prefix <= PREFIX_TRIE_MAX_K_PER_PREFIX)
                || active <= (depth as u64) * (k_per_prefix as u64),
        ]
    {
        let eff_depth: u64 = if depth > PREFIX_TRIE_MAX_DEPTH {
            PREFIX_TRIE_MAX_DEPTH as u64
        } else {
            depth as u64
        };
        let eff_k: u64 = if k_per_prefix > PREFIX_TRIE_MAX_K_PER_PREFIX {
            PREFIX_TRIE_MAX_K_PER_PREFIX as u64
        } else {
            k_per_prefix as u64
        };
        verus_proof! {
            lemma_prefix_trie_cap_le_128(eff_depth, eff_k);
        }
        let cap: u64 = eff_depth * eff_k;
        if n_peers < cap { n_peers } else { cap }
    }

    /// Jacobson-Karels / RFC 6298 Adaptive PTO RTT estimator (`(new_srtt_ms, new_rttvar_ms, pto_ms)`).
    #[inline] #[must_use]
    pub fn update_jacobson_karels_rtt(
        srtt_ms: u64,
        rttvar_ms: u64,
        sample_rtt_ms: u64,
    ) -> (out: (u64, u64, u64))
        requires []
        ensures [
            60u64 <= out.2 && out.2 <= 3_000u64,
            srtt_ms != 0u64 || (
                out.0 == (if sample_rtt_ms < 5u64 { 5u64 } else if sample_rtt_ms > 10_000u64 { 10_000u64 } else { sample_rtt_ms })
                && out.1 == out.0 / 2u64
            ),
        ]
    {
        let sample: u64 = if sample_rtt_ms < 5u64 {
            5u64
        } else if sample_rtt_ms > 10_000u64 {
            10_000u64
        } else {
            sample_rtt_ms
        };
        let (new_srtt, new_rttvar): (u64, u64) = if srtt_ms == 0u64 {
            (sample, sample / 2u64)
        } else {
            let err: u64 = if sample >= srtt_ms { sample - srtt_ms } else { srtt_ms - sample };
            let s128: u128 = (7u128 * (srtt_ms as u128) + (sample as u128)) / 8u128;
            let v128: u128 = (3u128 * (rttvar_ms as u128) + (err as u128)) / 4u128;
            (s128 as u64, v128 as u64)
        };
        let var_floor: u64 = if new_rttvar > 10u64 { new_rttvar } else { 10u64 };
        let raw_pto: u128 = (new_srtt as u128) + 4u128 * (var_floor as u128);
        let pto_ms: u64 = if raw_pto < 60u128 {
            60u64
        } else if raw_pto > 3_000u128 {
            3_000u64
        } else {
            raw_pto as u64
        };
        (new_srtt, new_rttvar, pto_ms)
    }

    /// Computes remaining hosted bootstrap relay slots needed (`target_witness_leases.saturating_sub(verified_peer_witnesses)`).
    #[inline] #[must_use]
    pub fn compute_bootstrap_relay_shortfall(
        verified_peer_witnesses: usize,
        target_witness_leases: usize,
    ) -> (bootstrap_slots: usize)
        requires []
        ensures [
            bootstrap_slots <= target_witness_leases,
            !(verified_peer_witnesses >= target_witness_leases) || (bootstrap_slots == 0),
        ]
    {
        target_witness_leases.saturating_sub(verified_peer_witnesses)
    }

    /// Aggregate transit forwarding rate ceiling (`16,384 pkt/s` on Home Relays, `256 pkt/s` on witness/mobile nodes).
    #[inline] #[must_use]
    pub fn effective_relay_aggregate_cap_pps(relay_server_mode: bool) -> (cap: u32)
        requires []
        ensures [
            !relay_server_mode || cap == MAX_RELAY_SERVER_AGGREGATE_PKTS_PER_SEC,
            relay_server_mode || cap == MAX_WITNESS_AGGREGATE_PKTS_PER_SEC,
            cap >= MAX_RELAY_PKTS_PER_SEC,
        ]
    {
        if relay_server_mode { MAX_RELAY_SERVER_AGGREGATE_PKTS_PER_SEC } else { MAX_WITNESS_AGGREGATE_PKTS_PER_SEC }
    }

    /// Per-source socket transit forwarding rate ceiling (`256 pkt/s` on Home Relays, `32 pkt/s` on witness/mobile nodes).
    #[inline] #[must_use]
    pub fn effective_relay_source_cap_pps(relay_server_mode: bool) -> (cap: u32)
        requires []
        ensures [
            !relay_server_mode || cap == MAX_RELAY_SERVER_SOURCE_PKTS_PER_SEC,
            relay_server_mode || cap == MAX_RELAY_PKTS_PER_SEC,
            cap >= MAX_RELAY_PKTS_PER_SEC,
            cap <= MAX_RELAY_PER_IP_SERVER_PKTS_PER_SEC,
        ]
    {
        if relay_server_mode { MAX_RELAY_SERVER_SOURCE_PKTS_PER_SEC } else { MAX_RELAY_PKTS_PER_SEC }
    }

    /// Blinded rendezvous route table capacity (`65,536` on Home Relays, `1,024` on mobile/client nodes).
    #[inline] #[must_use]
    pub fn effective_rendezvous_route_cap(relay_server_mode: bool) -> (cap: usize)
        requires []
        ensures [
            !relay_server_mode || cap == MAX_RENDEZVOUS_ROUTES_SERVER,
            relay_server_mode || cap == MAX_RENDEZVOUS_ROUTES_CLIENT,
            cap >= MAX_RENDEZVOUS_ROUTES_CLIENT,
        ]
    {
        if relay_server_mode { MAX_RENDEZVOUS_ROUTES_SERVER } else { MAX_RENDEZVOUS_ROUTES_CLIENT }
    }

    /// Per-source relay token-bucket table capacity (`65,536` on Home Relays, `1,024` on mobile/client nodes).
    #[inline] #[must_use]
    pub fn effective_relay_bucket_table_cap(relay_server_mode: bool) -> (cap: usize)
        requires []
        ensures [
            !relay_server_mode || cap == MAX_RELAY_PER_SOURCE_BUCKETS_SERVER,
            relay_server_mode || cap == MAX_RELAY_PER_SOURCE_BUCKETS_CLIENT,
            cap >= MAX_RELAY_PER_SOURCE_BUCKETS_CLIENT,
        ]
    {
        if relay_server_mode { MAX_RELAY_PER_SOURCE_BUCKETS_SERVER } else { MAX_RELAY_PER_SOURCE_BUCKETS_CLIENT }
    }

    /// Overflow-free high-rate token-bucket refill in `u128`.
    #[inline] #[must_use]
    pub fn scaled_token_bucket_refill(
        current_tokens: u32,
        elapsed_us: u64,
        rate_pps: u32,
        burst_cap: u32,
    ) -> (next_tokens: u32)
        requires [rate_pps > 0u32, burst_cap > 0u32]
        ensures [
            next_tokens <= burst_cap,
            !(current_tokens <= burst_cap) || next_tokens >= current_tokens,
            !(elapsed_us == 0u64 && current_tokens <= burst_cap) || next_tokens == current_tokens,
            !(elapsed_us >= 1_000_000u64 && rate_pps >= burst_cap) || next_tokens == burst_cap,
        ]
    {
        let cur: u32 = if current_tokens > burst_cap { burst_cap } else { current_tokens };
        verus_proof! {
            lemma_scaled_token_bucket_refill_bounds(cur, elapsed_us, rate_pps, burst_cap);
        }
        let full_secs: u64 = elapsed_us / 1_000_000u64;
        let cap_secs: u64 = if full_secs > 1_000_000u64 { 1_000_000u64 } else { full_secs };
        let rem_us: u64 = elapsed_us % 1_000_000u64;
        let add_u128: u128 = (cap_secs as u128) * (rate_pps as u128) + ((rem_us as u128) * (rate_pps as u128)) / 1_000_000u128;
        let total_u128: u128 = (cur as u128) + add_u128;
        let cap_u128: u128 = burst_cap as u128;
        if total_u128 >= cap_u128 { burst_cap } else { total_u128 as u32 }
    }

    /// Yukawa wave congestion density `rho` in `0..=32` from remaining token-bucket capacity.
    #[cfg_attr(verus_keep_ghost, verifier::nonlinear)]
    #[inline] #[must_use]
    pub fn compute_yukawa_congestion_rho(
        tokens_remaining: u32,
        bucket_cap: u32,
    ) -> (rho: u32)
        requires []
        ensures [
            rho <= 32u32,
            !(bucket_cap > 0u32 && tokens_remaining >= bucket_cap) || rho == 0u32,
            !(tokens_remaining == 0u32) || rho == 32u32,
        ]
    {
        if bucket_cap == 0u32 {
            32u32
        } else {
            let clamped: u32 = if tokens_remaining > bucket_cap { bucket_cap } else { tokens_remaining };
            let used: u64 = (bucket_cap - clamped) as u64;
            ((used * 32u64) / (bucket_cap as u64)) as u32
        }
    }

    /// Exponential ARQ retry backoff with deterministic bounded jitter, clamped to `[100 ms, ARQ_MAX_BACKOFF_MS]`.
    #[cfg_attr(verus_keep_ghost, verifier::nonlinear)]
    #[inline] #[must_use]
    pub fn compute_arq_retry_backoff_ms(
        pto_ms: u64,
        tx_attempts: u32,
        jitter_seed: u8,
    ) -> (backoff_ms: u64)
        requires []
        ensures [
            backoff_ms >= 100u64,
            backoff_ms <= ARQ_MAX_BACKOFF_MS,
            !(pto_ms >= 100u64 && pto_ms <= ARQ_MAX_BACKOFF_MS) || backoff_ms >= pto_ms,
            !(tx_attempts >= 7u32 && pto_ms >= 235u64) || backoff_ms == ARQ_MAX_BACKOFF_MS,
        ]
    {
        let base_pto: u64 = if pto_ms < 100u64 {
            100u64
        } else if pto_ms > ARQ_MAX_BACKOFF_MS {
            ARQ_MAX_BACKOFF_MS
        } else {
            pto_ms
        };
        let shift: u32 = if tx_attempts > 7u32 { 7u32 } else { tx_attempts };
        verus_proof! {
            lemma_u64_shl_7_bounds(shift);
            lemma_u8_mask_0x3f(jitter_seed);
        }
        let mult: u64 = 1u64 << shift;
        let raw_scaled: u64 = base_pto * mult;
        let scaled: u64 = if raw_scaled > ARQ_MAX_BACKOFF_MS { ARQ_MAX_BACKOFF_MS } else { raw_scaled };
        let jitter_factor: u64 = (jitter_seed & 0x3Fu8) as u64;
        let jitter: u64 = (scaled * jitter_factor) / 256u64;
        let with_jitter: u64 = scaled + jitter;
        if with_jitter > ARQ_MAX_BACKOFF_MS { ARQ_MAX_BACKOFF_MS } else { with_jitter }
    }

    /// Congestion-safe ARQ retransmission chunk count.
    #[inline] #[must_use]
    pub fn select_arq_retransmit_chunk_count(
        total_chunks: usize,
        tx_attempts: u32,
        direct_verified: bool,
    ) -> (count: usize)
        requires []
        ensures [
            count <= total_chunks,
            !(total_chunks > 0usize) || count >= 1usize,
            !(!direct_verified && tx_attempts >= 2u32 && total_chunks > 0usize) || count == 1usize,
            !(!direct_verified && total_chunks > 0usize) || count <= 2usize,
        ]
    {
        if total_chunks == 0usize {
            0usize
        } else if direct_verified {
            let cap: usize = if tx_attempts <= 1u32 { 6usize } else { 12usize };
            if total_chunks < cap { total_chunks } else { cap }
        } else if tx_attempts <= 1u32 {
            if total_chunks < 2usize { total_chunks } else { 2usize }
        } else {
            1usize
        }
    }

    /// Authoritative default Home Relay seeding gate.
    #[inline] #[must_use]
    pub fn should_seed_default_home_relay(
        has_persisted_relays: bool,
        explicitly_cleared: bool,
        is_loopback_bind: bool,
        is_relay_server_mode: bool,
        has_default_spec: bool,
    ) -> (seed: bool)
        requires []
        ensures [
            seed == (!has_persisted_relays && !explicitly_cleared && !is_loopback_bind && !is_relay_server_mode && has_default_spec),
        ]
    {
        !has_persisted_relays && !explicitly_cleared && !is_loopback_bind && !is_relay_server_mode && has_default_spec
    }

    /// Bilateral Cross-Dial Session Install Gate.
    #[inline] #[must_use]
    pub fn decide_bilateral_cross_dial_session_install(
        local_pid_lt_remote: bool,
        has_existing_session: bool,
        existing_is_outbound: bool,
        incoming_is_outbound: bool,
        same_addr: bool,
        within_cross_dial_window: bool,
        is_simultaneous_cross_dial: bool,
    ) -> (install_incoming: bool)
        requires []
        ensures [
            has_existing_session || install_incoming,
            same_addr || install_incoming,
            within_cross_dial_window || install_incoming,
            is_simultaneous_cross_dial || install_incoming,
            !(has_existing_session && same_addr && within_cross_dial_window && is_simultaneous_cross_dial) || (
                install_incoming == !(
                    (local_pid_lt_remote == existing_is_outbound)
                    && (local_pid_lt_remote != incoming_is_outbound)
                )
            ),
            install_incoming == spec_decide_bilateral_cross_dial_session_install(
                local_pid_lt_remote,
                has_existing_session,
                existing_is_outbound,
                incoming_is_outbound,
                same_addr,
                within_cross_dial_window,
                is_simultaneous_cross_dial,
            ),
        ]
    {
        if !has_existing_session || !same_addr || !within_cross_dial_window || !is_simultaneous_cross_dial {
            true
        } else {
            let existing_initiated_by_lo = local_pid_lt_remote == existing_is_outbound;
            let incoming_initiated_by_lo = local_pid_lt_remote == incoming_is_outbound;
            !(existing_initiated_by_lo && !incoming_initiated_by_lo)
        }
    }

    /// Inbound Pairing Quarantine Gate.
    #[inline] #[must_use]
    pub fn classify_inbound_pair_lease_mode(
        already_standing_endpoint: bool,
        quarantine_shareable_invites: bool,
        matched_standing_invite_psk: bool,
        initiator_requested_soft_bridge: bool,
    ) -> (force_soft_bridge: bool)
        requires []
        ensures [
            force_soft_bridge == (
                !already_standing_endpoint
                && ((quarantine_shareable_invites && matched_standing_invite_psk) || initiator_requested_soft_bridge)
            ),
            !already_standing_endpoint || !force_soft_bridge,
            !(!already_standing_endpoint && quarantine_shareable_invites && matched_standing_invite_psk) || force_soft_bridge,
        ]
    {
        !already_standing_endpoint
            && ((quarantine_shareable_invites && matched_standing_invite_psk) || initiator_requested_soft_bridge)
    }

    /// S2 Physical Bearer Profile Kernel: selects MTU, initial/max AIMD congestion window,
    /// initial PTO, and keepalive cadence across BLE, ShadowTCP, LAN Direct, and WAN UDP bearers.
    #[inline] #[must_use]
    pub fn bearer_profile_for_medium_kernel(
        medium_tag: u8,
        relayed: bool,
    ) -> (prof: VerifiedBearerProfile)
        requires []
        ensures [
            1_200usize <= prof.max_dgram_bytes && prof.max_dgram_bytes <= MAX_OUTER_UDP_MTU_BYTES,
            1usize <= prof.initial_cwnd_chunks && prof.initial_cwnd_chunks <= prof.max_cwnd_chunks,
            prof.max_cwnd_chunks <= 32usize,
            60u64 <= prof.initial_pto_ms && prof.initial_pto_ms <= 3_000u64,
            15u64 <= prof.keepalive_secs && prof.keepalive_secs <= 60u64,
            !relayed || (prof.initial_cwnd_chunks == 2usize && prof.max_cwnd_chunks == 8usize),
        ]
    {
        if relayed {
            VerifiedBearerProfile {
                max_dgram_bytes: MAX_OUTER_UDP_MTU_BYTES,
                initial_cwnd_chunks: 2usize,
                max_cwnd_chunks: 8usize,
                initial_pto_ms: 350u64,
                keepalive_secs: 25u64,
            }
        } else if medium_tag == BEARER_MEDIUM_BLE {
            VerifiedBearerProfile {
                max_dgram_bytes: 1_280usize,
                initial_cwnd_chunks: 2usize,
                max_cwnd_chunks: 6usize,
                initial_pto_ms: 400u64,
                keepalive_secs: 30u64,
            }
        } else if medium_tag == BEARER_MEDIUM_LAN_DIRECT {
            VerifiedBearerProfile {
                max_dgram_bytes: MAX_OUTER_UDP_MTU_BYTES,
                initial_cwnd_chunks: 8usize,
                max_cwnd_chunks: 32usize,
                initial_pto_ms: 120u64,
                keepalive_secs: 20u64,
            }
        } else {
            VerifiedBearerProfile {
                max_dgram_bytes: MAX_OUTER_UDP_MTU_BYTES,
                initial_cwnd_chunks: 4usize,
                max_cwnd_chunks: 24usize,
                initial_pto_ms: 250u64,
                keepalive_secs: 20u64,
            }
        }
    }

    /// S2 64-Shard Per-Prefix (`/24` IPv4, `/48` IPv6) Fair-Share Relay Rate Ceiling Kernel.
    #[inline] #[must_use]
    pub fn compute_prefix_fair_share_rate_kernel(
        agg_rate: u32,
        active_shards: u32,
        per_ip_rate: u32,
    ) -> (rate: u32)
        requires []
        ensures [
            rate <= per_ip_rate,
            !(per_ip_rate > 0u32) || rate >= 1u32,
            !(per_ip_rate == 0u32) || rate == 0u32,
        ]
    {
        if per_ip_rate == 0u32 {
            0u32
        } else {
            let eff_shards: u32 = if active_shards == 0u32 {
                1u32
            } else if active_shards > 64u32 {
                64u32
            } else {
                active_shards
            };
            let fair: u32 = agg_rate / eff_shards;
            let floored: u32 = if fair < MAX_RELAY_PKTS_PER_SEC {
                MAX_RELAY_PKTS_PER_SEC
            } else {
                fair
            };
            let capped: u32 = if floored > per_ip_rate { per_ip_rate } else { floored };
            if capped == 0u32 { 1u32 } else { capped }
        }
    }

    /// S2 Per-Session AIMD Congestion Window Step Kernel returning `(next_cwnd, next_ssthresh)`.
    #[inline] #[must_use]
    pub fn aimd_cwnd_step_kernel(
        cwnd: usize,
        ssthresh: usize,
        max_cwnd: usize,
        acked: usize,
        loss_event: bool,
    ) -> (out: (usize, usize))
        requires []
        ensures [
            1usize <= out.0 && out.0 <= 64usize,
            2usize <= out.1 && out.1 <= 64usize,
            !(1usize <= max_cwnd && max_cwnd <= 64usize) || out.0 <= max_cwnd,
            !(loss_event && 2usize <= cwnd && cwnd <= max_cwnd && max_cwnd <= 64usize) || out.0 < cwnd,
        ]
    {
        let eff_max: usize = if max_cwnd < 2usize {
            if max_cwnd < 1usize { 1usize } else { 1usize }
        } else if max_cwnd > 64usize {
            64usize
        } else {
            max_cwnd
        };
        let cur_c: usize = if cwnd < 1usize {
            1usize
        } else if cwnd > eff_max {
            eff_max
        } else {
            cwnd
        };
        let ss_max: usize = if eff_max < 2usize { 2usize } else { eff_max };
        let cur_ss: usize = if ssthresh < 2usize {
            2usize
        } else if ssthresh > ss_max {
            ss_max
        } else {
            ssthresh
        };
        if loss_event {
            let half: usize = cur_c / 2usize;
            let next_c: usize = if half < 1usize { 1usize } else { half };
            let next_ss: usize = if half < 2usize { 2usize } else { half };
            (next_c, next_ss)
        } else if acked == 0usize {
            (cur_c, cur_ss)
        } else if cur_c < cur_ss {
            let room: usize = eff_max - cur_c;
            let next_c: usize = if acked >= room { eff_max } else { cur_c + acked };
            (next_c, cur_ss)
        } else {
            let next_c: usize = if cur_c >= eff_max { eff_max } else { cur_c + 1usize };
            (next_c, cur_ss)
        }
    }
}

#[cfg(verus_keep_ghost)]
verus_ghost_block! {
    pub open spec fn spec_social_relay_forward(
        ttl: u8, max_ttl: u8, already_seen: bool, sender_revoked: bool,
    ) -> Option<u8> {
        if ttl > 0 && ttl <= max_ttl && !already_seen && !sender_revoked {
            Some((ttl - 1) as u8)
        } else {
            None
        }
    }

    /// Theorem 3: Proves breakaway social relay loop-freedom, revoked-peer blocking, and MITM safety.
    pub proof fn theorem_production_breakaway_relay_loop_freedom_and_mitm_safety(
        ttl: u8,
        max_ttl: u8,
        already_seen: bool,
        peer_revoked: bool,
        self_pair: bool,
        ek_pin_matches: bool,
        psk_mac_valid: bool,
        stealth_aead_valid: bool,
        replay_fresh: bool,
    )
        ensures
            match spec_social_relay_forward(ttl, max_ttl, already_seen, peer_revoked) {
                Some(next_ttl) => next_ttl < ttl && next_ttl < max_ttl && !already_seen && !peer_revoked,
                None => true,
            },
            peer_revoked ==> (
                !(!self_pair && !peer_revoked && ek_pin_matches && psk_mac_valid)
                && !(!peer_revoked && stealth_aead_valid && replay_fresh)
                && spec_social_relay_forward(ttl, max_ttl, already_seen, peer_revoked).is_none()
            ),
            (!stealth_aead_valid || !replay_fresh) ==> !(!peer_revoked && stealth_aead_valid && replay_fresh),
            (!ek_pin_matches || !psk_mac_valid || self_pair) ==> !(!self_pair && !peer_revoked && ek_pin_matches && psk_mac_valid),
    {}

    pub open spec fn spec_compute_social_relay_plan(
        has_known_route: bool,
        eligible_neighbors: usize,
        incoming_ttl: u8,
        rate_tokens_remaining: u32,
        already_seen: bool,
        sender_revoked: bool,
    ) -> (usize, u8) {
        if already_seen || sender_revoked || incoming_ttl == 0 || rate_tokens_remaining == 0 || eligible_neighbors == 0 {
            (0, 0)
        } else if has_known_route {
            let eff = if incoming_ttl > MAX_ROUTED_RELAY_TTL { MAX_ROUTED_RELAY_TTL } else { incoming_ttl };
            (1, (eff - 1) as u8)
        } else {
            let eff = if incoming_ttl > MAX_BLIND_RELAY_TTL { MAX_BLIND_RELAY_TTL } else { incoming_ttl };
            let fanout = if eligible_neighbors > MAX_BLIND_RELAY_FANOUT { MAX_BLIND_RELAY_FANOUT } else { eligible_neighbors };
            (fanout, (eff - 1) as u8)
        }
    }

    /// Theorem 4 (`N = 1,000,000` Broadcast Storm Impossibility):
    pub proof fn theorem_million_node_broadcast_storm_impossible(
        n_global: nat,
        social_degree: usize,
        incoming_ttl: u8,
        rate_tokens: u32,
        already_seen: bool,
        sender_revoked: bool,
    )
        requires
            n_global >= 1_000_000,
            rate_tokens <= 32,
        ensures ({
            let hop1_blind = spec_compute_social_relay_plan(false, social_degree, incoming_ttl, rate_tokens, already_seen, sender_revoked);
            let hop2_blind = spec_compute_social_relay_plan(false, social_degree, hop1_blind.1, rate_tokens, false, false);
            let hop3_blind = spec_compute_social_relay_plan(false, social_degree, hop2_blind.1, rate_tokens, false, false);
            let routed = spec_compute_social_relay_plan(true, social_degree, incoming_ttl, rate_tokens, already_seen, sender_revoked);
            &&& hop1_blind.0 <= 6
            &&& hop2_blind.0 <= 6
            &&& hop3_blind.0 == 0
            &&& hop1_blind.0 + hop1_blind.0 * hop2_blind.0 <= 42
            &&& routed.0 <= 1
            &&& (hop1_blind.0 > 0 ==> hop1_blind.1 < incoming_ttl)
            &&& (routed.0 > 0 ==> (routed.1 < incoming_ttl && routed.1 < MAX_ROUTED_RELAY_TTL))
            &&& (rate_tokens as nat) * (MAX_OUTER_UDP_MTU_BYTES as nat) <= 43_904
        }),
    {
        let hop1_blind = spec_compute_social_relay_plan(false, social_degree, incoming_ttl, rate_tokens, already_seen, sender_revoked);
        let hop2_blind = spec_compute_social_relay_plan(false, social_degree, hop1_blind.1, rate_tokens, false, false);
        let h1: nat = hop1_blind.0 as nat;
        let h2: nat = hop2_blind.0 as nat;
        assert(h1 <= 6 && h2 <= 6);
        assert(h1 + h1 * h2 <= 42) by (nonlinear_arith) requires h1 <= 6, h2 <= 6,;
        let rt: nat = rate_tokens as nat;
        assert(rt * 1_372 <= 43_904) by (nonlinear_arith) requires rt <= 32,;
    }

    pub open spec fn spec_mycorrhizal_conductance_q16(flux_in: nat, flux_out: nat) -> nat {
        let raw = ((flux_in + 1) * 65_536) / (flux_in + flux_out + 2);
        if raw == 0 { 1 } else { raw }
    }

    /// Theorem 7: Proves Lyapunov XOR potential descent is strictly acyclic & Mycorrhizal Conductance monotone.
    pub proof fn theorem_lyapunov_potential_descent_and_mycorrhizal_conductance(
        d0: u64, d1: u64, d2: u64, in_lo: u64, in_hi: u64, out_lo: u64, out_hi: u64,
    )
        requires
            in_lo <= in_hi,
            out_lo <= out_hi,
        ensures
            (d0 < d0) == false,
            (d1 < d0) ==> ((d0 < d1) == false),
            (d2 < d1 && d1 < d0) ==> (d2 < d0),
            1 <= spec_mycorrhizal_conductance_q16(in_lo as nat, out_lo as nat)
                && spec_mycorrhizal_conductance_q16(in_lo as nat, out_lo as nat) <= 65_536,
            spec_mycorrhizal_conductance_q16(in_lo as nat, in_lo as nat) == 32_768,
            spec_mycorrhizal_conductance_q16(in_lo as nat, out_lo as nat)
                <= spec_mycorrhizal_conductance_q16(in_hi as nat, out_lo as nat),
            spec_mycorrhizal_conductance_q16(in_lo as nat, out_hi as nat)
                <= spec_mycorrhizal_conductance_q16(in_lo as nat, out_lo as nat),
    {
        let a1: nat = (in_lo as nat) + 1;
        let a2: nat = (in_hi as nat) + 1;
        let b1: nat = (out_lo as nat) + 1;
        let b2: nat = (out_hi as nat) + 1;
        let q_in_lo: nat = (a1 * 65_536) / (a1 + b1);
        let q_in_hi: nat = (a2 * 65_536) / (a2 + b1);
        assert(q_in_lo <= q_in_hi) by (nonlinear_arith)
            requires 1 <= a1, a1 <= a2, 1 <= b1, q_in_lo == (a1 * 65_536) / (a1 + b1), q_in_hi == (a2 * 65_536) / (a2 + b1),;
        let q_out_hi: nat = (a1 * 65_536) / (a1 + b2);
        assert(q_out_hi <= q_in_lo) by (nonlinear_arith)
            requires 1 <= a1, 1 <= b1, b1 <= b2, q_in_lo == (a1 * 65_536) / (a1 + b1), q_out_hi == (a1 * 65_536) / (a1 + b2),;
        assert(q_in_lo < 65_536) by (nonlinear_arith)
            requires 1 <= a1, 1 <= b1, q_in_lo == (a1 * 65_536) / (a1 + b1),;
        let q_eq: nat = (a1 * 65_536) / (a1 + a1);
        assert(q_eq == 32_768) by (nonlinear_arith)
            requires 1 <= a1, q_eq == (a1 * 65_536) / (a1 + a1),;
    }

    pub open spec fn spec_yukawa_wave_relay_step_q16(
        wave_energy_q16: u32,
        link_conductance_q16: u32,
        split_degree: usize,
        transit_pkts_per_sec: u32,
    ) -> nat {
        if wave_energy_q16 < 1_024 || split_degree == 0 || link_conductance_q16 == 0 {
            0
        } else {
            let g: nat = if link_conductance_q16 > 65_536 { 65_536 } else { link_conductance_q16 as nat };
            let rho: nat = if transit_pkts_per_sec > 1_024 { 1_024 } else { transit_pkts_per_sec as nat };
            let k: nat = if split_degree > 65_536 { 65_536 } else { split_degree as nat };
            let num: nat = (wave_energy_q16 as nat) * g * 3 * 256;
            let den: nat = k * 65_536 * 4 * (256 + rho * rho);
            let raw: nat = num / den;
            if raw < 1_024nat { 0 } else { raw }
        }
    }

    /// Theorem 9 (Conserved Wave-Energy, Yukawa Screening, and Quadratic Turgor Contraction):
    pub proof fn theorem_yukawa_wave_energy_conservation_and_contraction(
        wave_energy_q16: u32,
        link_conductance_q16: u32,
        split_degree: usize,
        transit_pkts_per_sec: u32,
    )
        requires
            split_degree >= 1,
            split_degree <= 65_536 || wave_energy_q16 <= INITIAL_WAVE_ENERGY_Q16,
        ensures ({
            let next_e = spec_yukawa_wave_relay_step_q16(wave_energy_q16, link_conductance_q16, split_degree, transit_pkts_per_sec);
            &&& next_e <= ((wave_energy_q16 as nat) * 3) / 4
            &&& (wave_energy_q16 > 0 ==> next_e < (wave_energy_q16 as nat))
            &&& next_e * (split_degree as nat) <= ((wave_energy_q16 as nat) * 3) / 4
        }),
    {
        if !(wave_energy_q16 < WAVE_QUANTUM_FLOOR_Q16 || split_degree == 0 || link_conductance_q16 == 0) {
            let g: nat = if link_conductance_q16 > 65_536 { 65_536 } else { link_conductance_q16 as nat };
            let rho: nat = if transit_pkts_per_sec > 1_024 { 1_024 } else { transit_pkts_per_sec as nat };
            let k: nat = if split_degree > 65_536 { 65_536 } else { split_degree as nat };
            let e: nat = wave_energy_q16 as nat;
            let num: nat = e * g * 3 * 256;
            let den: nat = k * 65_536 * 4 * (256 + rho * rho);
            let raw: nat = num / den;
            assert(raw * k <= (e * 3) / 4) by (nonlinear_arith)
                requires 1 <= k, 1 <= g && g <= 65_536, num == e * g * 3 * 256, den == k * 65_536 * 4 * (256 + rho * rho), raw == num / den,;
            assert(raw <= (e * 3) / 4) by (nonlinear_arith)
                requires 1 <= k, raw * k <= (e * 3) / 4,;
            assert(e > 0 ==> raw < e) by (nonlinear_arith)
                requires raw <= (e * 3) / 4,;
            if split_degree > 65_536 {
                assert(e <= 65_536 && k == 65_536);
                assert(raw == 0) by (nonlinear_arith)
                    requires e <= 65_536, k == 65_536, g <= 65_536, num == e * g * 3 * 256, den == k * 65_536 * 4 * (256 + rho * rho), raw == num / den,;
            }
        }
    }

    pub open spec fn spec_witness_anchor_conductance_q16(
        unsolicited_inbound_verified: bool,
        availability_ewma_q16: u32,
        diurnal_persistence_q16: u32,
        same_prefix_peer_count: u32,
    ) -> nat {
        if !unsolicited_inbound_verified || same_prefix_peer_count == 0 {
            0nat
        } else {
            let avail: nat = if availability_ewma_q16 > 65_536 { 65_536nat } else { availability_ewma_q16 as nat };
            let diurnal: nat = if diurnal_persistence_q16 > 65_536 {
                65_536nat
            } else if diurnal_persistence_q16 < 4_096 {
                4_096nat
            } else {
                diurnal_persistence_q16 as nat
            };
            let raw: nat = (avail * diurnal) / 65_536nat;
            raw / (same_prefix_peer_count as nat)
        }
    }

    /// Theorem 13 (Kirchhoff Witness Conductance NAT-Asymmetry Soundness & Prefix Attenuation):
    #[verifier::spinoff_prover]
    pub proof fn theorem_kirchhoff_witness_conductance_nat_soundness_and_prefix_attenuation(
        u: bool, a: u32, d: u32, n: u32, n1: u32, n2: u32,
    )
        ensures
            !u ==> (spec_witness_anchor_conductance_q16(false, a, d, n) == 0 && 0 < OUT_OF_MESH_RELAY_FLOOR_CONDUCTANCE_Q16),
            spec_witness_anchor_conductance_q16(u, a, d, n) <= 65_536,
            (n1 >= 1 && n2 > n1) ==> (spec_witness_anchor_conductance_q16(true, a, d, n2) <= spec_witness_anchor_conductance_q16(true, a, d, n1)),
            (u && a >= 32_768 && d >= 16_384 && 1 <= n && n <= 4) ==> (
                spec_witness_anchor_conductance_q16(true, a, d, n)
                    > OUT_OF_MESH_RELAY_FLOOR_CONDUCTANCE_Q16 as nat
            ),
    {
        let avail: nat = if a > 65_536 { 65_536nat } else { a as nat };
        let diurnal: nat = if d > 65_536 { 65_536nat } else if d < 4_096 { 4_096nat } else { d as nat };
        let raw: nat = (avail * diurnal) / 65_536nat;
        assert(raw <= 65_536nat) by (nonlinear_arith)
            requires avail <= 65_536nat, diurnal <= 65_536nat, raw == (avail * diurnal) / 65_536nat,;
        if u && n >= 1 {
            let div_n = raw / (n as nat);
            assert(div_n <= 65_536nat) by (nonlinear_arith)
                requires raw <= 65_536nat, n >= 1, div_n == raw / (n as nat),;
        }
        if n1 >= 1 && n2 > n1 {
            assert(raw / (n2 as nat) <= raw / (n1 as nat)) by (nonlinear_arith)
                requires n1 >= 1, n2 > n1,;
        }
        if u && a >= 32_768 && d >= 16_384 && 1 <= n && n <= 4 {
            assert(avail >= 32_768nat && diurnal >= 16_384nat);
            assert(raw >= 8_192nat) by (nonlinear_arith)
                requires avail >= 32_768nat, diurnal >= 16_384nat, raw == (avail * diurnal) / 65_536nat,;
            assert(raw / (n as nat) >= 2_048nat) by (nonlinear_arith)
                requires raw >= 8_192nat, 1 <= n && n <= 4,;
        }
    }

    pub open spec fn spec_select_kirchhoff_boundary_and_interior_slots(
        has_out_of_mesh_relay: bool,
        top_in_mesh_g1: u32,
        top_in_mesh_g2: u32,
    ) -> (bool, u8) {
        if top_in_mesh_g1 >= OUT_OF_MESH_RELAY_FLOOR_CONDUCTANCE_Q16
            && top_in_mesh_g2 >= OUT_OF_MESH_RELAY_FLOOR_CONDUCTANCE_Q16
        {
            (false, 2u8)
        } else if has_out_of_mesh_relay {
            if top_in_mesh_g1 > 0u32 { (true, 1u8) } else { (true, 0u8) }
        } else if top_in_mesh_g2 > 0u32 {
            (false, 2u8)
        } else if top_in_mesh_g1 > 0u32 {
            (false, 1u8)
        } else {
            (false, 0u8)
        }
    }

    /// Theorem 30a (Kirchhoff Parallel Boundary Completeness & Sovereign Witness Self-Obviation):
    pub proof fn theorem_kirchhoff_parallel_boundary_completeness_and_self_obviation(
        has_out_of_mesh_relay: bool,
        top_in_mesh_g1: u32,
        top_in_mesh_g2: u32,
    )
        ensures ({
            let s = spec_select_kirchhoff_boundary_and_interior_slots(has_out_of_mesh_relay, top_in_mesh_g1, top_in_mesh_g2);
            &&& ((top_in_mesh_g1 >= OUT_OF_MESH_RELAY_FLOOR_CONDUCTANCE_Q16
                && top_in_mesh_g2 >= OUT_OF_MESH_RELAY_FLOOR_CONDUCTANCE_Q16) ==> (!s.0 && s.1 == 2u8))
            &&& ((has_out_of_mesh_relay
                && !(top_in_mesh_g1 >= OUT_OF_MESH_RELAY_FLOOR_CONDUCTANCE_Q16
                    && top_in_mesh_g2 >= OUT_OF_MESH_RELAY_FLOOR_CONDUCTANCE_Q16)) ==> s.0)
            &&& ((!has_out_of_mesh_relay && top_in_mesh_g2 > 0u32) ==> (!s.0 && s.1 == 2u8))
            &&& ((if s.0 { 1nat } else { 0nat }) + (s.1 as nat) <= 2nat)
        }),
    {}

    pub open spec fn spec_decide_explicit_pair_vs_intro_gate(
        is_blocked_or_device_revoked: bool,
        is_already_friend: bool,
        is_soft_bridge_handshake: bool,
        has_rejected_3p_intro: bool,
    ) -> bool {
        if is_blocked_or_device_revoked {
            false
        } else if is_already_friend {
            true
        } else if is_soft_bridge_handshake && has_rejected_3p_intro {
            false
        } else {
            true
        }
    }

    /// Theorem 31 (First-Party Explicit Pairing Precedence Over Third-Party Intro Rejection):
    pub proof fn theorem_first_party_pair_precedence_over_3p_intro_rejection(
        is_blocked_or_device_revoked: bool,
        is_already_friend: bool,
        is_soft_bridge_handshake: bool,
        has_rejected_3p_intro: bool,
    )
        ensures
            is_blocked_or_device_revoked ==>
                !spec_decide_explicit_pair_vs_intro_gate(is_blocked_or_device_revoked, is_already_friend, is_soft_bridge_handshake, has_rejected_3p_intro),
            (!is_blocked_or_device_revoked && !is_soft_bridge_handshake) ==>
                spec_decide_explicit_pair_vs_intro_gate(is_blocked_or_device_revoked, is_already_friend, is_soft_bridge_handshake, has_rejected_3p_intro),
            (!is_blocked_or_device_revoked && is_already_friend) ==>
                spec_decide_explicit_pair_vs_intro_gate(is_blocked_or_device_revoked, is_already_friend, is_soft_bridge_handshake, has_rejected_3p_intro),
            (!is_blocked_or_device_revoked && !is_already_friend && is_soft_bridge_handshake && has_rejected_3p_intro) ==>
                !spec_decide_explicit_pair_vs_intro_gate(is_blocked_or_device_revoked, is_already_friend, is_soft_bridge_handshake, has_rejected_3p_intro),
    {}

    pub open spec fn spec_prefix_trie_shares_prefix(self_coord: u64, peer_coord: u64, depth: u8) -> bool {
        depth == 0u8 || ((self_coord ^ peer_coord) >> (64u8 - depth)) == 0u64
    }

    pub open spec fn spec_prefix_trie_in_sibling_leaf(self_coord: u64, peer_coord: u64, depth: u8) -> bool {
        depth < 64u8
            && spec_prefix_trie_shares_prefix(self_coord, peer_coord, depth)
            && (((self_coord ^ peer_coord) >> (63u8 - depth)) & 1u64) == 1u64
    }

    pub proof fn lemma_prefix_trie_split_partition(self_coord: u64, peer_coord: u64, depth: u8)
        requires depth < 64u8,
        ensures
            spec_prefix_trie_shares_prefix(self_coord, peer_coord, depth) <==> (
                spec_prefix_trie_in_sibling_leaf(self_coord, peer_coord, depth)
                || spec_prefix_trie_shares_prefix(self_coord, peer_coord, (depth + 1u8) as u8)
            ),
            !(spec_prefix_trie_in_sibling_leaf(self_coord, peer_coord, depth)
                && spec_prefix_trie_shares_prefix(self_coord, peer_coord, (depth + 1u8) as u8)),
    {
        let diff = self_coord ^ peer_coord;
        if depth == 0u8 {
            assert((((diff >> 63u8) & 1u64) == 1u64) <==> !((diff >> 63u8) == 0u64)) by (bit_vector);
        } else {
            let s_cur = (64u8 - depth) as u64;
            let s_next = (63u8 - depth) as u64;
            assert(s_cur == s_next + 1u64 && s_next < 64u64);
            assert(((diff >> s_cur) == 0u64) <==> (
                (((diff >> s_cur) == 0u64) && (((diff >> s_next) & 1u64) == 1u64)) || ((diff >> s_next) == 0u64)
            )) by (bit_vector) requires s_cur == s_next + 1u64 && s_next < 64u64;
            assert(!(((diff >> s_cur) == 0u64) && (((diff >> s_next) & 1u64) == 1u64) && ((diff >> s_next) == 0u64))) by (bit_vector)
                requires s_cur == s_next + 1u64 && s_next < 64u64;
        }
    }

    pub open spec fn spec_all_distinct_indices(s: Seq<usize>) -> bool {
        forall|a: int, b: int| 0 <= a < b < s.len() ==> s[a] != s[b]
    }
    pub open spec fn spec_all_lt(s: Seq<usize>, bound: nat) -> bool {
        forall|k: int| 0 <= k < s.len() ==> (#[trigger] s[k]) < bound
    }
    pub open spec fn spec_disjoint_seqs(a: Seq<usize>, b: Seq<usize>) -> bool {
        forall|i: int, j: int| 0 <= i < a.len() && 0 <= j < b.len() ==> a[i] != b[j]
    }
    pub open spec fn spec_subset(sub: Seq<usize>, sup: Seq<usize>) -> bool {
        forall|k: int| 0 <= k < sub.len() ==> sup.contains(#[trigger] sub[k])
    }

    fn select_top_quantum_indices(leaf: &Vec<usize>, coords_and_scores: &[(u64, u64)]) -> (picked: Vec<usize>)
        requires
            spec_all_lt(leaf@, coords_and_scores@.len()),
            spec_all_distinct_indices(leaf@),
        ensures
            picked@.len() <= PREFIX_TRIE_LEAF_QUANTUM,
            picked@.len() <= leaf@.len(),
            leaf@.len() <= PREFIX_TRIE_LEAF_QUANTUM ==> picked@.len() == leaf@.len(),
            spec_all_lt(picked@, coords_and_scores@.len()),
            spec_all_distinct_indices(picked@),
            spec_subset(picked@, leaf@),
    {
        if leaf.len() <= PREFIX_TRIE_LEAF_QUANTUM {
            let mut out: Vec<usize> = Vec::with_capacity(leaf.len());
            let mut i: usize = 0;
            while i < leaf.len()
                invariant
                    0 <= i <= leaf@.len(),
                    out@.len() == i,
                    forall|k: int| 0 <= k < i ==> out@[k] == leaf@[k],
                decreases leaf@.len() - i,
            {
                out.push(leaf[i]);
                i += 1;
            }
            proof {
                assert forall|k: int| 0 <= k < out@.len() implies leaf@.contains(#[trigger] out@[k]) by {
                    assert(leaf@[k] == out@[k]);
                };
            }
            return out;
        }
        let n = leaf.len();
        let mut used: Vec<bool> = Vec::with_capacity(n);
        let mut init_i: usize = 0;
        while init_i < n
            invariant
                0 <= init_i <= n,
                used@.len() == init_i,
                forall|k: int| 0 <= k < init_i ==> !used@[k],
            decreases n - init_i,
        {
            used.push(false);
            init_i += 1;
        }
        let mut out: Vec<usize> = Vec::with_capacity(PREFIX_TRIE_LEAF_QUANTUM);
        let mut picked_pos: Vec<usize> = Vec::with_capacity(PREFIX_TRIE_LEAF_QUANTUM);
        let mut pass: usize = 0;
        while pass < PREFIX_TRIE_LEAF_QUANTUM
            invariant
                0 <= pass <= PREFIX_TRIE_LEAF_QUANTUM,
                n == leaf@.len(),
                n > PREFIX_TRIE_LEAF_QUANTUM,
                used@.len() == n,
                out@.len() == pass,
                picked_pos@.len() == pass,
                spec_all_lt(leaf@, coords_and_scores@.len()),
                spec_all_distinct_indices(leaf@),
                forall|p: int| 0 <= p < pass ==> (
                    #[trigger] picked_pos@[p] < n
                    && used@[picked_pos@[p] as int]
                    && out@[p] == leaf@[picked_pos@[p] as int]
                ),
                forall|a: int, b: int| 0 <= a < b < pass ==> picked_pos@[a] != picked_pos@[b],
                spec_all_distinct_indices(out@),
            decreases PREFIX_TRIE_LEAF_QUANTUM - pass,
        {
            let mut best_pos: usize = n;
            let mut best_score: u64 = 0;
            let mut best_idx: usize = usize::MAX;
            let mut i: usize = 0;
            while i < n
                invariant
                    0 <= i <= n,
                    n == leaf@.len(),
                    used@.len() == n,
                    best_pos == n || (best_pos < i && !used@[best_pos as int]),
                    spec_all_lt(leaf@, coords_and_scores@.len()),
                decreases n - i,
            {
                if !used[i] {
                    let idx = leaf[i];
                    let score = coords_and_scores[idx].1;
                    if best_pos == n || score > best_score || (score == best_score && idx < best_idx) {
                        best_pos = i;
                        best_score = score;
                        best_idx = idx;
                    }
                }
                i += 1;
            }
            if best_pos < n {
                proof {
                    assert forall|p: int| 0 <= p < pass implies out@[p] != leaf@[best_pos as int] by {
                        assert(used@[picked_pos@[p] as int]);
                        assert(!used@[best_pos as int]);
                        assert(picked_pos@[p] != best_pos);
                    };
                }
                used.set(best_pos, true);
                out.push(leaf[best_pos]);
                picked_pos.push(best_pos);
                pass += 1;
            } else {
                break;
            }
        }
        proof {
            assert forall|k: int| 0 <= k < out@.len() implies leaf@.contains(#[trigger] out@[k]) by {
                let j = picked_pos@[k] as int;
                assert(leaf@[j] == out@[k]);
            };
        }
        out
    }

    /// Self-centered binary-trie prefix-splitting BGP peering selector.
    pub fn select_prefix_trie_bgp_indices(
        self_coord: u64,
        coords_and_scores: &[(u64, u64)],
    ) -> (selected: Vec<usize>)
        ensures
            selected@.len() <= coords_and_scores@.len(),
            selected@.len() <= 65 * PREFIX_TRIE_LEAF_QUANTUM,
            coords_and_scores@.len() <= PREFIX_TRIE_LEAF_QUANTUM ==> selected@.len() == coords_and_scores@.len(),
            spec_all_lt(selected@, coords_and_scores@.len()),
            spec_all_distinct_indices(selected@),
    {
        let n = coords_and_scores.len();
        let mut self_leaf: Vec<usize> = Vec::with_capacity(n);
        let mut idx: usize = 0;
        while idx < n
            invariant
                0 <= idx <= n,
                self_leaf@.len() == idx,
                forall|k: int| 0 <= k < idx ==> self_leaf@[k] == k,
            decreases n - idx,
        {
            self_leaf.push(idx);
            idx += 1;
        }
        let mut selected: Vec<usize> = Vec::new();
        let mut depth: u8 = 0;
        while self_leaf.len() > PREFIX_TRIE_LEAF_QUANTUM && depth < 64
            invariant
                depth <= 64u8,
                selected@.len() <= (depth as int) * (PREFIX_TRIE_LEAF_QUANTUM as int),
                selected@.len() + self_leaf@.len() <= n,
                n == coords_and_scores@.len(),
                spec_all_lt(selected@, n as nat),
                spec_all_lt(self_leaf@, n as nat),
                spec_all_distinct_indices(selected@),
                spec_all_distinct_indices(self_leaf@),
                spec_disjoint_seqs(selected@, self_leaf@),
                n <= PREFIX_TRIE_LEAF_QUANTUM ==> (depth == 0u8 && selected@.len() == 0 && self_leaf@.len() == n),
            decreases 64u8 - depth,
        {
            let mut sibling_leaf: Vec<usize> = Vec::new();
            let mut next_self_leaf: Vec<usize> = Vec::new();
            let mut k: usize = 0;
            while k < self_leaf.len()
                invariant
                    0 <= k <= self_leaf@.len(),
                    depth < 64u8,
                    n == coords_and_scores@.len(),
                    sibling_leaf@.len() + next_self_leaf@.len() == k,
                    spec_all_lt(self_leaf@, n as nat),
                    spec_all_distinct_indices(self_leaf@),
                    spec_all_lt(sibling_leaf@, n as nat),
                    spec_all_lt(next_self_leaf@, n as nat),
                    spec_all_distinct_indices(sibling_leaf@),
                    spec_all_distinct_indices(next_self_leaf@),
                    spec_disjoint_seqs(sibling_leaf@, next_self_leaf@),
                    forall|p: int| 0 <= p < sibling_leaf@.len() ==> exists|q: int| 0 <= q < k && #[trigger] sibling_leaf@[p] == self_leaf@[q],
                    forall|p: int| 0 <= p < next_self_leaf@.len() ==> exists|q: int| 0 <= q < k && #[trigger] next_self_leaf@[p] == self_leaf@[q],
                decreases self_leaf@.len() - k,
            {
                let cand_idx = self_leaf[k];
                let peer_coord = coords_and_scores[cand_idx].0;
                proof {
                    assert forall|p: int| 0 <= p < sibling_leaf@.len() implies sibling_leaf@[p] != cand_idx by {
                        let q = choose|q: int| 0 <= q < k && sibling_leaf@[p] == self_leaf@[q];
                        assert(self_leaf@[q] != self_leaf@[k as int]);
                    };
                    assert forall|p: int| 0 <= p < next_self_leaf@.len() implies next_self_leaf@[p] != cand_idx by {
                        let q = choose|q: int| 0 <= q < k && next_self_leaf@[p] == self_leaf@[q];
                        assert(self_leaf@[q] != self_leaf@[k as int]);
                    };
                }
                if prefix_trie_in_sibling_leaf(self_coord, peer_coord, depth) {
                    sibling_leaf.push(cand_idx);
                } else {
                    next_self_leaf.push(cand_idx);
                }
                k += 1;
            }
            proof {
                assert forall|p: int| 0 <= p < sibling_leaf@.len() implies self_leaf@.contains(#[trigger] sibling_leaf@[p]) by {
                    let q = choose|q: int| 0 <= q < k && sibling_leaf@[p] == self_leaf@[q];
                    assert(self_leaf@[q] == sibling_leaf@[p]);
                };
                assert forall|p: int| 0 <= p < next_self_leaf@.len() implies self_leaf@.contains(#[trigger] next_self_leaf@[p]) by {
                    let q = choose|q: int| 0 <= q < k && next_self_leaf@[p] == self_leaf@[q];
                    assert(self_leaf@[q] == next_self_leaf@[p]);
                };
            }
            let picked = select_top_quantum_indices(&sibling_leaf, coords_and_scores);
            let mut m: usize = 0;
            let ghost sel_before = selected@;
            while m < picked.len()
                invariant
                    0 <= m <= picked@.len(),
                    picked@.len() <= PREFIX_TRIE_LEAF_QUANTUM,
                    picked@.len() <= sibling_leaf@.len(),
                    selected@.len() == sel_before.len() + m,
                    spec_all_lt(picked@, n as nat),
                    spec_all_distinct_indices(picked@),
                    spec_all_lt(selected@, n as nat),
                    spec_all_distinct_indices(selected@),
                    spec_disjoint_seqs(selected@, next_self_leaf@),
                    forall|p: int| 0 <= p < m ==> selected@[sel_before.len() + p] == #[trigger] picked@[p],
                    forall|p: int| 0 <= p < sel_before.len() ==> selected@[p] == #[trigger] sel_before[p],
                    spec_disjoint_seqs(sel_before, sibling_leaf@),
                    spec_disjoint_seqs(sibling_leaf@, next_self_leaf@),
                    spec_subset(picked@, sibling_leaf@),
                decreases picked@.len() - m,
            {
                proof {
                    let x = picked@[m as int];
                    let j = choose|j: int| 0 <= j < sibling_leaf@.len() && x == sibling_leaf@[j];
                    assert forall|a: int| 0 <= a < selected@.len() implies selected@[a] != x by {
                        if a < sel_before.len() {
                            assert(selected@[a] == sel_before[a]);
                            assert(sel_before[a] != sibling_leaf@[j]);
                        } else {
                            let p = a - sel_before.len();
                            assert(selected@[a] == picked@[p]);
                        }
                    };
                }
                selected.push(picked[m]);
                m += 1;
            }
            self_leaf = next_self_leaf;
            depth += 1;
        }
        let term = select_top_quantum_indices(&self_leaf, coords_and_scores);
        let mut m: usize = 0;
        let ghost sel_before = selected@;
        while m < term.len()
            invariant
                0 <= m <= term@.len(),
                term@.len() <= PREFIX_TRIE_LEAF_QUANTUM,
                term@.len() <= self_leaf@.len(),
                selected@.len() == sel_before.len() + m,
                sel_before.len() <= (depth as int) * (PREFIX_TRIE_LEAF_QUANTUM as int),
                depth <= 64u8,
                sel_before.len() + self_leaf@.len() <= n,
                spec_all_lt(term@, n as nat),
                spec_all_distinct_indices(term@),
                spec_all_lt(selected@, n as nat),
                spec_all_distinct_indices(selected@),
                spec_disjoint_seqs(sel_before, self_leaf@),
                forall|p: int| 0 <= p < m ==> selected@[sel_before.len() + p] == #[trigger] term@[p],
                forall|p: int| 0 <= p < sel_before.len() ==> selected@[p] == #[trigger] sel_before[p],
                spec_subset(term@, self_leaf@),
            decreases term@.len() - m,
        {
            proof {
                let x = term@[m as int];
                let j = choose|j: int| 0 <= j < self_leaf@.len() && x == self_leaf@[j];
                assert forall|a: int| 0 <= a < selected@.len() implies selected@[a] != x by {
                    if a < sel_before.len() {
                        assert(selected@[a] == sel_before[a]);
                        assert(sel_before[a] != self_leaf@[j]);
                    } else {
                        let p = a - sel_before.len();
                        assert(selected@[a] == term@[p]);
                    }
                };
            }
            selected.push(term[m]);
            m += 1;
        }
        selected
    }

    /// Theorem 19 (Self-Centered Prefix-Trie BGP Small-Clique Retention & Logarithmic Global Bound):
    pub proof fn theorem_prefix_trie_bgp_small_clique_and_log_bound(
        n_candidates: nat, sib0_count: nat, self1_count: nat,
    )
        requires sib0_count + self1_count == n_candidates,
        ensures
            (n_candidates <= (PREFIX_TRIE_LEAF_QUANTUM as nat)) ==> n_candidates <= 4nat,
            (sib0_count <= (PREFIX_TRIE_LEAF_QUANTUM as nat) && self1_count <= (PREFIX_TRIE_LEAF_QUANTUM as nat))
                ==> (sib0_count + self1_count <= 2nat * (PREFIX_TRIE_LEAF_QUANTUM as nat)),
            65nat * (PREFIX_TRIE_LEAF_QUANTUM as nat) == 260nat,
    {}

    /// Theorem 20 (Jacobson-Karels RFC 6298 Adaptive PTO Bounds & Overflow Freedom):
    pub proof fn theorem_jacobson_karels_rtt_bounds_and_no_overflow(
        srtt_ms: u64, rttvar_ms: u64, sample_rtt_ms: u64,
    )
        ensures ({
            let sample: nat = if sample_rtt_ms < 5u64 { 5nat } else if sample_rtt_ms > 10_000u64 { 10_000nat } else { sample_rtt_ms as nat };
            let (new_srtt, new_rttvar): (nat, nat) = if srtt_ms == 0u64 {
                (sample, sample / 2nat)
            } else {
                let err: nat = if sample >= (srtt_ms as nat) { (sample - (srtt_ms as nat)) as nat } else { ((srtt_ms as nat) - sample) as nat };
                ((7nat * (srtt_ms as nat) + sample) / 8nat, (3nat * (rttvar_ms as nat) + err) / 4nat)
            };
            let var_floor: nat = if new_rttvar > 10nat { new_rttvar } else { 10nat };
            let raw_pto: nat = new_srtt + 4nat * var_floor;
            let pto: nat = if raw_pto < 60nat { 60nat } else if raw_pto > 3_000nat { 3_000nat } else { raw_pto };
            60nat <= pto && pto <= 3_000nat && new_srtt <= 0xFFFF_FFFF_FFFF_FFFFnat && new_rttvar <= 0xFFFF_FFFF_FFFF_FFFFnat
        }),
    {}

    /// Scaling Theorem 3 (Logarithmic Prefix-Trie Active Routing Degree Bound up to N = u64::MAX):
    pub proof fn theorem_prefix_trie_active_neighbor_log_bound(
        n_peers: u64, depth: u8, k_per_prefix: u8,
    )
        ensures ({
            let eff_depth: u64 = if depth > 64u8 { 64u64 } else { depth as u64 };
            let eff_k: u64 = if k_per_prefix > 2u8 { 2u64 } else { k_per_prefix as u64 };
            let cap: nat = (eff_depth as nat) * (eff_k as nat);
            let active: nat = if (n_peers as nat) < cap { n_peers as nat } else { cap };
            &&& active <= 128nat
            &&& active <= (n_peers as nat)
            &&& ((depth <= 64u8 && k_per_prefix <= 2u8) ==> active <= (depth as nat) * (k_per_prefix as nat))
        }),
    {
        let eff_depth: u64 = if depth > 64u8 { 64u64 } else { depth as u64 };
        let eff_k: u64 = if k_per_prefix > 2u8 { 2u64 } else { k_per_prefix as u64 };
        lemma_prefix_trie_cap_le_128(eff_depth, eff_k);
    }

    pub open spec fn spec_decide_bilateral_cross_dial_session_install(
        local_pid_lt_remote: bool,
        has_existing_session: bool,
        existing_is_outbound: bool,
        incoming_is_outbound: bool,
        same_addr: bool,
        within_cross_dial_window: bool,
        is_simultaneous_cross_dial: bool,
    ) -> bool {
        if !has_existing_session || !same_addr || !within_cross_dial_window || !is_simultaneous_cross_dial {
            true
        } else {
            let existing_initiated_by_lo = local_pid_lt_remote == existing_is_outbound;
            let incoming_initiated_by_lo = local_pid_lt_remote == incoming_is_outbound;
            !(existing_initiated_by_lo && !incoming_initiated_by_lo)
        }
    }

    pub open spec fn spec_cross_dial_winning_initiated_by_lo(
        local_pid_lt_remote: bool,
        first_is_outbound: bool,
        second_is_outbound: bool,
    ) -> bool {
        let install_second = spec_decide_bilateral_cross_dial_session_install(
            local_pid_lt_remote, true, first_is_outbound, second_is_outbound, true, true, true,
        );
        let winning_outbound = if install_second { second_is_outbound } else { first_is_outbound };
        local_pid_lt_remote == winning_outbound
    }

    /// Seam 1 Theorem (Bilateral Cross-Dial Symmetry, Arrival-Order Confluence & Unilateral/Restart Freedom):
    pub proof fn theorem_bilateral_cross_dial_symmetry(
        first_outbound_at_lo: bool,
        same_addr: bool,
        within_window: bool,
    )
        ensures
            spec_cross_dial_winning_initiated_by_lo(true, true, false),
            spec_cross_dial_winning_initiated_by_lo(true, false, true),
            spec_cross_dial_winning_initiated_by_lo(false, false, true),
            spec_cross_dial_winning_initiated_by_lo(false, true, false),
            spec_cross_dial_winning_initiated_by_lo(true, first_outbound_at_lo, !first_outbound_at_lo)
                == spec_cross_dial_winning_initiated_by_lo(false, !first_outbound_at_lo, first_outbound_at_lo),
            spec_decide_bilateral_cross_dial_session_install(false, true, false, true, same_addr, within_window, false),
            spec_decide_bilateral_cross_dial_session_install(true, true, true, false, same_addr, within_window, false),
            spec_decide_bilateral_cross_dial_session_install(true, true, true, false, false, true, true),
            spec_decide_bilateral_cross_dial_session_install(false, true, false, true, false, true, true),
    {}

    /// S2 Theorem (Prefix Fair-Share Aggregate Boundedness & AIMD Multiplicative Contraction):
    pub proof fn theorem_s2_prefix_fair_share_and_aimd_contraction(
        active_shards: u32,
        cwnd: usize,
        ssthresh: usize,
        max_cwnd: usize,
    )
        requires
            1u32 <= active_shards && active_shards <= 64u32,
            2usize <= cwnd && cwnd <= max_cwnd && max_cwnd <= 64usize,
        ensures
            ((MAX_RELAY_SERVER_AGGREGATE_PKTS_PER_SEC / active_shards) as nat) * (active_shards as nat)
                <= (MAX_RELAY_SERVER_AGGREGATE_PKTS_PER_SEC as nat),
            (cwnd / 2usize) < cwnd,
            (cwnd / 2usize) >= 1usize,
    {
        let q: nat = (MAX_RELAY_SERVER_AGGREGATE_PKTS_PER_SEC / active_shards) as nat;
        let s: nat = active_shards as nat;
        assert(q * s <= (MAX_RELAY_SERVER_AGGREGATE_PKTS_PER_SEC as nat)) by (nonlinear_arith)
            requires 1nat <= s, q == (MAX_RELAY_SERVER_AGGREGATE_PKTS_PER_SEC as nat) / s,;
    }
}

#[cfg(not(verus_keep_ghost))]
fn select_top_quantum_indices(leaf: &[usize], coords_and_scores: &[(u64, u64)]) -> Vec<usize> {
    if leaf.len() <= PREFIX_TRIE_LEAF_QUANTUM {
        return leaf.to_vec();
    }
    let mut indices = leaf.to_vec();
    indices.sort_by(|&a, &b| {
        coords_and_scores[b]
            .1
            .cmp(&coords_and_scores[a].1)
            .then_with(|| a.cmp(&b))
    });
    indices.truncate(PREFIX_TRIE_LEAF_QUANTUM);
    indices
}

/// Self-centered binary-trie prefix-splitting BGP peering selector.
#[cfg(not(verus_keep_ghost))]
#[must_use]
pub fn select_prefix_trie_bgp_indices(
    self_coord: u64,
    coords_and_scores: &[(u64, u64)],
) -> Vec<usize> {
    let mut self_leaf: Vec<usize> = (0..coords_and_scores.len()).collect();
    let mut selected: Vec<usize> = Vec::new();
    let mut depth: u8 = 0;
    while self_leaf.len() > PREFIX_TRIE_LEAF_QUANTUM && depth < 64 {
        let mut sibling_leaf = Vec::new();
        let mut next_self_leaf = Vec::with_capacity(self_leaf.len());
        for cand_idx in self_leaf {
            if prefix_trie_in_sibling_leaf(self_coord, coords_and_scores[cand_idx].0, depth) {
                sibling_leaf.push(cand_idx);
            } else {
                next_self_leaf.push(cand_idx);
            }
        }
        selected.extend(select_top_quantum_indices(&sibling_leaf, coords_and_scores));
        self_leaf = next_self_leaf;
        depth += 1;
    }
    selected.extend(select_top_quantum_indices(&self_leaf, coords_and_scores));
    selected
}

#[cfg(all(test, not(verus_keep_ghost)))]
mod tests {
    use super::*;

    #[test]
    fn s2_transport_kernels_runtime_contracts() {
        assert_eq!(MAX_ROUTED_RELAY_TTL, 8);
        assert_eq!(
            compute_social_relay_plan(true, 4, 8, 10, false, false),
            (1, 7)
        );
        // Self-obviation when >=2 in-mesh witnesses meet OUT_OF_MESH_RELAY_FLOOR_CONDUCTANCE_Q16 (512)
        assert_eq!(
            select_kirchhoff_boundary_and_interior_slots(true, 54_000, 51_000),
            (false, 2)
        );
        assert_eq!(
            select_kirchhoff_boundary_and_interior_slots(true, 512, 512),
            (false, 2)
        );
        assert_eq!(
            select_kirchhoff_boundary_and_interior_slots(true, 54_000, 100),
            (true, 1)
        );

        let ble_prof = bearer_profile_for_medium_kernel(BEARER_MEDIUM_BLE, false);
        let lan_prof = bearer_profile_for_medium_kernel(BEARER_MEDIUM_LAN_DIRECT, false);
        let relay_prof = bearer_profile_for_medium_kernel(BEARER_MEDIUM_WAN_UDP, true);
        assert!(ble_prof.max_cwnd_chunks < lan_prof.max_cwnd_chunks);
        assert_eq!(relay_prof.initial_cwnd_chunks, 2);

        assert_eq!(compute_prefix_fair_share_rate_kernel(16_384, 64, 4_096), 256);
        assert_eq!(compute_prefix_fair_share_rate_kernel(16_384, 1, 4_096), 4_096);

        assert_eq!(aimd_cwnd_step_kernel(4, 16, 24, 2, false), (6, 16));
        assert_eq!(aimd_cwnd_step_kernel(16, 16, 24, 4, false), (17, 16));
        assert_eq!(aimd_cwnd_step_kernel(16, 16, 24, 0, true), (8, 8));
    }
}
