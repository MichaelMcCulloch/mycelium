// SPDX-License-Identifier: AGPL-3.0-or-later
#![cfg_attr(not(verus_keep_ghost), forbid(unsafe_code))]
#![allow(unexpected_cfgs)]
//! Single-AST Verus-Verified Production Mealy Machines & Kernels (`mycelium-nat::verified_nat`).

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
            #[allow(clippy::manual_range_contains, clippy::manual_clamp, clippy::implicit_saturating_sub)]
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
                #[allow(clippy::manual_range_contains, clippy::manual_clamp, clippy::implicit_saturating_sub)]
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
                #[allow(clippy::manual_range_contains, clippy::manual_clamp, clippy::implicit_saturating_sub)]
                $(#[$meta])*
                $vis fn $name ( $($args)* ) -> $ret_ty
                $body
            )*
        }
    };
}

dual_consts! {
    /// Maximum allowed age of STUN reflexive timestamps in `RendezvousCommit` (`< 30` s).
    pub const MAX_STUN_AGE_SECS: u64 = 30;
    /// Minimum inter-probe spacing enforcing the enterprise IDS `<= 40 pkt/s` ceiling (`25` ms).
    pub const MIN_PROBE_SPACING_MS: u64 = 25;
    /// Rate-pacing window duration in milliseconds (`1,000` ms).
    pub const RATE_WINDOW_MS: u64 = 1_000;
    /// Maximum probes permitted within any `1,000` ms window (`40`).
    pub const MAX_PROBES_PER_WINDOW: u64 = 40;
    /// Enterprise-safe Birthday probing socket count (`K = 128`).
    pub const ENTERPRISE_K_SOCKETS: u16 = 128;
    /// Enterprise-safe Birthday probing packet count (`M = 128`).
    pub const ENTERPRISE_M_PROBES: u16 = 128;
    /// Home network Birthday probing socket count (`K = 256`).
    pub const HOME_K_SOCKETS: u16 = 256;
    /// Home network Birthday probing packet count (`M = 256`).
    pub const HOME_M_PROBES: u16 = 256;
    /// Maximum session RTT bound permitted for direct path verification (`10,000` ms).
    pub const MAX_ACCEPTABLE_PROBE_RTT_MS: u64 = 10_000;
    /// Payload threshold (`4 KiB`) below which RRC prefers 0.5-RTT witness simplex over DCUtR.
    pub const DIRECT_UPGRADE_CROSSOVER_BYTES: u64 = 4_096;
    /// Idle duration (`20` s) with zero active ARQ transfers after which a direct session parks to cold.
    pub const DIRECT_SESSION_IDLE_PARK_SECS: u64 = 20;
    /// Minimum learned NAT UDP binding horizon (`45` s).
    pub const NAT_HORIZON_MIN_SECS: u64 = 45;
    /// Initial learned NAT UDP binding horizon (`60` s).
    pub const NAT_HORIZON_INITIAL_SECS: u64 = 60;
    /// Maximum learned NAT UDP binding horizon (`600` s).
    pub const NAT_HORIZON_MAX_SECS: u64 = 600;
    /// Maximum tracked network fingerprints in `AdaptiveNatHorizonTable` (`64`).
    pub const MAX_TRACKED_NETWORK_HORIZONS: usize = 64;
    /// `HorizonState::Exploring` code (`0`).
    pub const HORIZON_STATE_EXPLORING: u8 = 0;
    /// `HorizonState::Locked` code (`1`).
    pub const HORIZON_STATE_LOCKED: u8 = 1;
    /// Consecutive clean renewals required before stepping an exploring NAT horizon up by `3/2` (`2`).
    pub const HORIZON_CLEAN_RENEWALS_TO_STEP: u32 = 2;
    /// Fixed RFC 5389 STUN header length (`20` bytes).
    pub const STUN_HEADER_LEN: usize = 20;
    /// RFC 5389 fixed 32-bit STUN magic cookie (`0x2112A442`).
    pub const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;
    /// PathKind code: LanDirect.
    pub const PATH_KIND_LAN_DIRECT: u8 = 0;
    /// PathKind code: UpnpPcpPinhole.
    pub const PATH_KIND_UPNP_PCP: u8 = 1;
    /// PathKind code: ReflexiveIpv6.
    pub const PATH_KIND_REFLEXIVE_IPV6: u8 = 2;
    /// PathKind code: ReflexiveIpv4Easy.
    pub const PATH_KIND_REFLEXIVE_IPV4: u8 = 3;
    /// PathKind code: BirthdayPunched.
    pub const PATH_KIND_BIRTHDAY_PUNCHED: u8 = 4;
    /// PathKind code: PeerDerpRelay.
    pub const PATH_KIND_PEER_DERP_RELAY: u8 = 5;
    /// TransportRouteDecision code: UseWarmDirect.
    pub const ROUTE_USE_WARM_DIRECT: u8 = 0;
    /// TransportRouteDecision code: WitnessSimplex05Rtt.
    pub const ROUTE_WITNESS_SIMPLEX_05RTT: u8 = 1;
    /// TransportRouteDecision code: WitnessPlusDcutrUpgrade.
    pub const ROUTE_WITNESS_PLUS_DCUTR_UPGRADE: u8 = 2;
    /// TransportRouteDecision code: ColdDirectDial.
    pub const ROUTE_COLD_DIRECT_DIAL: u8 = 3;
    /// STUN NAT mapping classification code: insufficient distinct `/24` or `/48` subnets.
    pub const STUN_MAP_INSUFFICIENT_SUBNETS: u8 = 0;
    /// STUN NAT mapping classification code: EndpointIndependentEasy.
    pub const STUN_MAP_ENDPOINT_INDEPENDENT: u8 = 1;
    /// STUN NAT mapping classification code: EndpointDependentHardSymmetric.
    pub const STUN_MAP_ENDPOINT_DEPENDENT: u8 = 2;
    /// Hard capacity bound on tracked candidate slots per `SansIoPathValidator` (`64`).
    pub const MAX_VALIDATOR_SLOTS: usize = 64;
    /// Maximum probes emitted per sans-IO multi-slot path validation round (`16`).
    pub const MAX_PATH_PROBES: u16 = 16;
    /// Default minimum interval between consecutive sans-IO path probes (`100` ms).
    pub const DEFAULT_PATH_PROBE_INTERVAL_MS: u64 = 100;
    /// Default idle freshness TTL for validated sans-IO socket slots (`60,000` ms).
    pub const DEFAULT_SLOT_VALIDATION_TTL_MS: u64 = 60_000;
    /// Sans-IO send slot selection mode: transmit solely on the fresh validated winning slot.
    pub const SEND_MODE_VALIDATED_SLOT: u8 = 0;
    /// Sans-IO send slot selection mode: fan out across all available candidate slots.
    pub const SEND_MODE_FANOUT_CANDIDATES: u8 = 1;
    /// Slot promotion verdict: candidate promoted as new winning direct path.
    pub const PROMOTE_VERDICT_NEW_WINNER: u8 = 0;
    /// Slot promotion verdict: existing winning direct path refreshed in place.
    pub const PROMOTE_VERDICT_REFRESH_WINNER: u8 = 1;
    /// Slot promotion verdict: alternate direct slot verified without displacing superior winner.
    pub const PROMOTE_VERDICT_ALTERNATE_VERIFIED: u8 = 2;
}

dual_linear_structs! {
    /// Linear promotion witness proving an inbound authenticated pong arrived on a non-relay
    /// direct endpoint matching the current socket-pool `binding_gen` within `<= MAX_ACCEPTABLE_PROBE_RTT_MS`.
    #[derive(Debug, PartialEq, Eq)]
    pub struct VerifiedDirectPongWitness {
        cand_kind: u8,
        binding_gen: u64,
        rtt_ms: u64,
        rx_ms: u64,
    }

    /// Single-AST Mealy machine driving `SansIoPathValidator` bounded slot capacity (`<= 64`),
    /// passivity potential `Φ = MAX_PATH_PROBES - probes_emitted` (`<= 16`), and direct path promotion.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct VerifiedSansIoPathMachine {
        binding_gen: u64,
        relay_baseline_rtt_ms: u64,
        active_kind: u8,
        active_direct_healthy: bool,
        active_rtt_ms: u64,
        session_bound_max_rtt_ms: u64,
        probe_interval_ms: u64,
        probes_emitted: u16,
        has_emitted: bool,
        last_probe_ms: u64,
        slots_len: usize,
    }

    /// Single-AST Mealy machine driving `AdaptiveNatHorizonTable` bounded network capacity (`<= 64`)
    /// and `Exploring <-> Locked` horizon transitions in `[45, 600]` seconds.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct VerifiedNatHorizonMachine {
        tracked_len: usize,
    }

    /// Linear mutual commit witness minted exclusively when both local and remote `RendezvousCommit`
    /// tickets are primary-signed, counter-signed, peer-bound, and fresh (`< 30` s STUN window).
    #[derive(Debug, PartialEq, Eq)]
    pub struct MutualRendezvousCommitWitness {
        authorized_budget: u16,
        min_spacing_ms: u64,
    }

    /// Single-AST Mealy machine driving `BirthdayProber` passivity potential
    /// `Φ = remaining_probe_budget <= 256`, `<= 40 pkt/s` rate pacing, and monotonic AEAD packet counters.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct VerifiedBirthdayProberMachine {
        remaining_probe_budget: u16,
        has_sent: bool,
        last_sent_ms: u64,
        window_start_ms: u64,
        probes_in_window: u64,
        has_pkt_counter: bool,
        next_pkt_counter: u64,
    }
}

#[cfg(verus_keep_ghost)]
verus! {
    pub open spec fn spec_ticket_valid_and_fresh(
        signature_valid: bool,
        counter_signed: bool,
        binds_expected_peers: bool,
        stun_timestamp_secs: u64,
        now_secs: u64,
    ) -> bool {
        signature_valid
            && counter_signed
            && binds_expected_peers
            && stun_timestamp_secs <= now_secs
            && (now_secs - stun_timestamp_secs) < MAX_STUN_AGE_SECS
    }

    pub open spec fn spec_valid_birthday_config(
        k_sockets: u16,
        m_probes: u16,
        min_spacing_ms: u64,
    ) -> bool {
        ENTERPRISE_K_SOCKETS <= k_sockets
            && k_sockets <= HOME_K_SOCKETS
            && ENTERPRISE_M_PROBES <= m_probes
            && m_probes <= HOME_M_PROBES
            && min_spacing_ms >= MIN_PROBE_SPACING_MS
    }

    pub open spec fn schedule_properly_spaced(times_ms: Seq<nat>) -> bool {
        forall|i: int, j: int|
            0 <= i && i < j && j < times_ms.len()
                ==> times_ms[j] >= times_ms[i] + ((j - i) as nat) * (MIN_PROBE_SPACING_MS as nat)
    }

    pub open spec fn count_in_window(times_ms: Seq<nat>, w: nat) -> nat
        decreases times_ms.len(),
    {
        if times_ms.len() == 0 {
            0
        } else {
            let last = times_ms.last();
            let rest = times_ms.drop_last();
            let rest_count = count_in_window(rest, w);
            if w <= last && last < w + (RATE_WINDOW_MS as nat) {
                rest_count + 1
            } else {
                rest_count
            }
        }
    }

    proof fn lemma_count_implies_span(s: Seq<nat>, w: nat)
        ensures
            count_in_window(s, w) > 0 ==> exists|i: int|
                0 <= i && i < s.len() && w <= s[i] && s[i] < w + (RATE_WINDOW_MS as nat)
                && (s.len() - i) >= count_in_window(s, w),
        decreases s.len(),
    {
        if s.len() == 0 {
            return;
        }
        let rest = s.drop_last();
        let last = s.last();
        lemma_count_implies_span(rest, w);
        if count_in_window(rest, w) > 0 {
            let i = choose|i: int|
                0 <= i && i < rest.len() && w <= rest[i] && rest[i] < w + (RATE_WINDOW_MS as nat)
                    && (rest.len() - i) >= count_in_window(rest, w);
            assert(s[i] == rest[i]);
            assert(s.len() - i == rest.len() - i + 1);
            if w <= last && last < w + (RATE_WINDOW_MS as nat) {
                assert(count_in_window(s, w) == count_in_window(rest, w) + 1);
            } else {
                assert(count_in_window(s, w) == count_in_window(rest, w));
            }
        } else if w <= last && last < w + (RATE_WINDOW_MS as nat) {
            let i: int = s.len() as int - 1;
            assert(s[i] == last);
            assert(count_in_window(s, w) == 1);
            assert(s.len() - i == 1);
        }
    }

    proof fn lemma_spaced_count_bounded_aux(times_ms: Seq<nat>, w: nat)
        requires schedule_properly_spaced(times_ms),
        ensures count_in_window(times_ms, w) <= MAX_PROBES_PER_WINDOW as nat,
        decreases times_ms.len(),
    {
        if times_ms.len() == 0 {
            return;
        }
        let last = times_ms.last();
        let rest = times_ms.drop_last();
        assert(schedule_properly_spaced(rest)) by {
            assert forall|i: int, j: int| 0 <= i && i < j && j < rest.len() implies
                rest[j] >= rest[i] + ((j - i) as nat) * (MIN_PROBE_SPACING_MS as nat) by {
                assert(rest[i] == times_ms[i]);
                assert(rest[j] == times_ms[j]);
            }
        };
        lemma_spaced_count_bounded_aux(rest, w);
        if w <= last && last < w + (RATE_WINDOW_MS as nat) {
            lemma_count_implies_span(rest, w);
            if count_in_window(rest, w) > 0 {
                let first_idx = choose|i: int|
                    0 <= i && i < rest.len() && w <= rest[i] && rest[i] < w + (RATE_WINDOW_MS as nat)
                        && (rest.len() - i) >= count_in_window(rest, w);
                let last_idx: int = times_ms.len() as int - 1;
                assert(first_idx < last_idx);
                assert(times_ms[last_idx] >= times_ms[first_idx] + ((last_idx - first_idx) as nat) * 25);
            }
        }
    }

    pub proof fn theorem_rate_pacing_bound(times_ms: Seq<nat>, w: nat)
        requires schedule_properly_spaced(times_ms),
        ensures count_in_window(times_ms, w) <= MAX_PROBES_PER_WINDOW as nat,
    {
        lemma_spaced_count_bounded_aux(times_ms, w);
    }

    pub open spec fn spec_is_direct_path(k: u8) -> bool {
        k < PATH_KIND_PEER_DERP_RELAY
    }

    pub open spec fn spec_path_rank(k: u8) -> u8 {
        if k == PATH_KIND_LAN_DIRECT { 6 }
        else if k == PATH_KIND_UPNP_PCP { 5 }
        else if k == PATH_KIND_REFLEXIVE_IPV6 { 4 }
        else if k == PATH_KIND_REFLEXIVE_IPV4 { 3 }
        else if k == PATH_KIND_BIRTHDAY_PUNCHED { 2 }
        else { 1 }
    }

    pub open spec fn spec_path_impedance_ms(k: u8) -> u64 {
        if k == PATH_KIND_LAN_DIRECT { 0 }
        else if k == PATH_KIND_UPNP_PCP { 5 }
        else if k == PATH_KIND_REFLEXIVE_IPV6 { 10 }
        else if k == PATH_KIND_REFLEXIVE_IPV4 { 15 }
        else if k == PATH_KIND_BIRTHDAY_PUNCHED { 25 }
        else { 2_500 }
    }

    pub open spec fn spec_path_physical_action_ms(k: u8, rtt_ms: u64) -> u64 {
        let imp = spec_path_impedance_ms(k);
        if rtt_ms <= u64::MAX - imp { (rtt_ms + imp) as u64 } else { u64::MAX }
    }

    pub open spec fn spec_probe_verifies_within_bounds(
        authenticated: bool,
        rtt_ms: u64,
        session_bound_max_rtt_ms: u64,
    ) -> bool {
        authenticated
            && session_bound_max_rtt_ms <= MAX_ACCEPTABLE_PROBE_RTT_MS
            && rtt_ms <= session_bound_max_rtt_ms
    }

    pub open spec fn spec_next_path_state(
        cur_kind: u8,
        cur_direct_healthy: bool,
        cur_rtt_ms: u64,
        cand_kind: u8,
        authenticated: bool,
        rtt_ms: u64,
        session_bound_max_rtt_ms: u64,
    ) -> (bool, u8, bool, u64) {
        let probe_ok = spec_probe_verifies_within_bounds(authenticated, rtt_ms, session_bound_max_rtt_ms);
        if !probe_ok {
            (false, cur_kind, cur_direct_healthy, cur_rtt_ms)
        } else if spec_is_direct_path(cur_kind) && cur_direct_healthy {
            if spec_is_direct_path(cand_kind)
                && spec_path_rank(cand_kind) > spec_path_rank(cur_kind)
                && spec_path_physical_action_ms(cand_kind, rtt_ms)
                    <= spec_path_physical_action_ms(cur_kind, cur_rtt_ms)
            {
                (true, cand_kind, true, rtt_ms)
            } else {
                (false, cur_kind, cur_direct_healthy, cur_rtt_ms)
            }
        } else if !spec_is_direct_path(cur_kind) {
            if spec_is_direct_path(cand_kind) {
                (true, cand_kind, true, rtt_ms)
            } else {
                (false, cur_kind, cur_direct_healthy, cur_rtt_ms)
            }
        } else {
            (true, cand_kind, spec_is_direct_path(cand_kind), rtt_ms)
        }
    }

    pub open spec fn spec_rrc_crossover_route(
        queued_bytes: nat,
        has_warm_direct: bool,
        has_witness_route: bool,
        dcutr_cooldown_active: bool,
    ) -> u8 {
        if has_warm_direct {
            ROUTE_USE_WARM_DIRECT
        } else if has_witness_route {
            if queued_bytes < DIRECT_UPGRADE_CROSSOVER_BYTES as nat || dcutr_cooldown_active {
                ROUTE_WITNESS_SIMPLEX_05RTT
            } else {
                ROUTE_WITNESS_PLUS_DCUTR_UPGRADE
            }
        } else {
            ROUTE_COLD_DIRECT_DIAL
        }
    }

    pub open spec fn spec_dcutr_hole_punch_packets(decision: u8) -> nat {
        if decision == ROUTE_WITNESS_PLUS_DCUTR_UPGRADE { 6 } else { 0 }
    }

    pub proof fn theorem_rrc_energy_crossover_law(
        queued_bytes: nat,
        has_warm_direct: bool,
        has_witness_route: bool,
        dcutr_cooldown_active: bool,
    )
        ensures
            (queued_bytes < DIRECT_UPGRADE_CROSSOVER_BYTES as nat && !has_warm_direct && has_witness_route)
                ==> (spec_rrc_crossover_route(queued_bytes, has_warm_direct, has_witness_route, dcutr_cooldown_active)
                        == ROUTE_WITNESS_SIMPLEX_05RTT
                    && spec_dcutr_hole_punch_packets(
                        spec_rrc_crossover_route(queued_bytes, has_warm_direct, has_witness_route, dcutr_cooldown_active)
                    ) == 0),
    { }

    pub open spec fn spec_should_park_idle_direct_session(
        idle_secs: nat,
        active_inflight_transfers: nat,
    ) -> bool {
        active_inflight_transfers == 0 && idle_secs >= DIRECT_SESSION_IDLE_PARK_SECS as nat
    }

    pub proof fn theorem_idle_direct_session_parking(idle_secs: nat, active_inflight_transfers: nat)
        ensures
            (active_inflight_transfers == 0 && idle_secs >= DIRECT_SESSION_IDLE_PARK_SECS as nat)
                <==> spec_should_park_idle_direct_session(idle_secs, active_inflight_transfers),
    { }

    pub open spec fn horizon_in_bounds(h: u64) -> bool {
        NAT_HORIZON_MIN_SECS <= h && h <= NAT_HORIZON_MAX_SECS
    }

    pub open spec fn spec_clamp_horizon(h: u64) -> u64 {
        if h < NAT_HORIZON_MIN_SECS {
            NAT_HORIZON_MIN_SECS
        } else if h > NAT_HORIZON_MAX_SECS {
            NAT_HORIZON_MAX_SECS
        } else {
            h
        }
    }

    pub open spec fn spec_step_up_horizon(cur: u64, ceiling_locked: bool) -> u64 {
        if !horizon_in_bounds(cur) {
            NAT_HORIZON_INITIAL_SECS
        } else if ceiling_locked {
            cur
        } else {
            let stepped = (cur as nat * 3) / 2;
            if stepped > NAT_HORIZON_MAX_SECS as nat {
                NAT_HORIZON_MAX_SECS
            } else {
                stepped as u64
            }
        }
    }

    pub open spec fn spec_step_down_horizon(cur: u64) -> u64 {
        if !horizon_in_bounds(cur) {
            NAT_HORIZON_MIN_SECS
        } else {
            let stepped = (cur as nat * 3) / 4;
            if stepped < NAT_HORIZON_MIN_SECS as nat {
                NAT_HORIZON_MIN_SECS
            } else {
                stepped as u64
            }
        }
    }

    pub proof fn theorem_adaptive_horizon_boundedness(cur: u64, ceiling_locked: bool)
        requires horizon_in_bounds(cur),
        ensures
            horizon_in_bounds(spec_step_up_horizon(cur, ceiling_locked)),
            horizon_in_bounds(spec_step_down_horizon(cur)),
    { }

    pub open spec fn spec_sovereign_allocated(sovereign_verified_count: nat, target_k: nat) -> nat {
        if sovereign_verified_count >= target_k { target_k } else { sovereign_verified_count }
    }

    pub open spec fn spec_bootstrap_allocated(
        sovereign_verified_count: nat,
        bootstrap_available_count: nat,
        target_k: nat,
    ) -> nat {
        let sov = spec_sovereign_allocated(sovereign_verified_count, target_k);
        let shortfall = if target_k > sov { (target_k - sov) as nat } else { 0 };
        if bootstrap_available_count >= shortfall { shortfall } else { bootstrap_available_count }
    }

    pub proof fn theorem_sovereign_obviates_bootstrap_relay(
        sovereign_verified_count: nat,
        bootstrap_available_count: nat,
        target_k: nat,
    )
        ensures
            (sovereign_verified_count >= target_k)
                ==> spec_bootstrap_allocated(sovereign_verified_count, bootstrap_available_count, target_k) == 0,
            spec_sovereign_allocated(sovereign_verified_count, target_k)
                + spec_bootstrap_allocated(sovereign_verified_count, bootstrap_available_count, target_k) <= target_k,
    { }

    pub open spec fn spec_slot_validation_fresh(
        has_validated_slot: bool,
        slot_in_available: bool,
        validated_gen: u64,
        current_gen: u64,
        last_rx_ms: u64,
        now_ms: u64,
        slot_ttl_ms: u64,
    ) -> bool {
        has_validated_slot
            && slot_in_available
            && validated_gen == current_gen
            && now_ms >= last_rx_ms
            && (now_ms - last_rx_ms) <= slot_ttl_ms
    }

    pub open spec fn spec_select_send_mode(
        has_validated_slot: bool,
        slot_in_available: bool,
        validated_gen: u64,
        current_gen: u64,
        last_rx_ms: u64,
        now_ms: u64,
        slot_ttl_ms: u64,
    ) -> u8 {
        if spec_slot_validation_fresh(
            has_validated_slot,
            slot_in_available,
            validated_gen,
            current_gen,
            last_rx_ms,
            now_ms,
            slot_ttl_ms,
        ) {
            SEND_MODE_VALIDATED_SLOT
        } else {
            SEND_MODE_FANOUT_CANDIDATES
        }
    }

    pub proof fn theorem_send_mode_fanout_safety(
        has_validated_slot: bool,
        slot_in_available: bool,
        validated_gen: u64,
        current_gen: u64,
        last_rx_ms: u64,
        now_ms: u64,
        slot_ttl_ms: u64,
    )
        ensures
            !has_validated_slot ==> spec_select_send_mode(
                has_validated_slot, slot_in_available, validated_gen, current_gen, last_rx_ms, now_ms, slot_ttl_ms,
            ) == SEND_MODE_FANOUT_CANDIDATES,
            !slot_in_available ==> spec_select_send_mode(
                has_validated_slot, slot_in_available, validated_gen, current_gen, last_rx_ms, now_ms, slot_ttl_ms,
            ) == SEND_MODE_FANOUT_CANDIDATES,
            (validated_gen != current_gen) ==> spec_select_send_mode(
                has_validated_slot, slot_in_available, validated_gen, current_gen, last_rx_ms, now_ms, slot_ttl_ms,
            ) == SEND_MODE_FANOUT_CANDIDATES,
            (now_ms >= last_rx_ms && (now_ms - last_rx_ms) > slot_ttl_ms) ==> spec_select_send_mode(
                has_validated_slot, slot_in_available, validated_gen, current_gen, last_rx_ms, now_ms, slot_ttl_ms,
            ) == SEND_MODE_FANOUT_CANDIDATES,
    { }

    impl VerifiedDirectPongWitness {
        pub closed spec fn spec_cand_kind(&self) -> u8 { self.cand_kind }
        pub closed spec fn spec_binding_gen(&self) -> u64 { self.binding_gen }
        pub closed spec fn spec_rtt_ms(&self) -> u64 { self.rtt_ms }
        pub closed spec fn spec_rx_ms(&self) -> u64 { self.rx_ms }

        pub open spec fn wf(&self) -> bool {
            spec_is_direct_path(self.spec_cand_kind())
                && self.spec_rtt_ms() <= MAX_ACCEPTABLE_PROBE_RTT_MS
        }
    }

    impl VerifiedSansIoPathMachine {
        pub closed spec fn spec_binding_gen(&self) -> u64 { self.binding_gen }
        pub closed spec fn spec_active_kind(&self) -> u8 { self.active_kind }
        pub closed spec fn spec_active_direct_healthy(&self) -> bool { self.active_direct_healthy }
        pub closed spec fn spec_active_rtt_ms(&self) -> u64 { self.active_rtt_ms }
        pub closed spec fn spec_session_bound_max_rtt_ms(&self) -> u64 { self.session_bound_max_rtt_ms }
        pub closed spec fn spec_probes_emitted(&self) -> u16 { self.probes_emitted }
        pub closed spec fn spec_slots_len(&self) -> usize { self.slots_len }

        /// Law I: Structural Well-Formedness (`slots_len <= 64`, `probes_emitted <= 16`).
        pub open spec fn wf(&self) -> bool {
            self.spec_slots_len() <= MAX_VALIDATOR_SLOTS
                && self.spec_probes_emitted() <= MAX_PATH_PROBES
                && self.spec_active_kind() <= PATH_KIND_PEER_DERP_RELAY
                && self.spec_active_direct_healthy() == spec_is_direct_path(self.spec_active_kind())
        }

        /// Law II: Passivity Lyapunov Potential `Φ = MAX_PATH_PROBES - probes_emitted`.
        pub open spec fn phi(&self) -> nat {
            (MAX_PATH_PROBES - self.spec_probes_emitted()) as nat
        }
    }

    impl VerifiedNatHorizonMachine {
        pub closed spec fn spec_tracked_len(&self) -> usize { self.tracked_len }

        /// Law I: Bounded network fingerprint table (`tracked_len <= 64`).
        pub open spec fn wf(&self) -> bool {
            self.spec_tracked_len() <= MAX_TRACKED_NETWORK_HORIZONS
        }
    }

    impl MutualRendezvousCommitWitness {
        pub closed spec fn spec_authorized_budget(&self) -> u16 { self.authorized_budget }
        pub closed spec fn spec_min_spacing_ms(&self) -> u64 { self.min_spacing_ms }

        pub open spec fn wf(&self) -> bool {
            ENTERPRISE_M_PROBES <= self.spec_authorized_budget()
                && self.spec_authorized_budget() <= HOME_M_PROBES
                && self.spec_min_spacing_ms() >= MIN_PROBE_SPACING_MS
        }
    }

    impl VerifiedBirthdayProberMachine {
        pub closed spec fn spec_remaining_probe_budget(&self) -> u16 { self.remaining_probe_budget }
        pub closed spec fn spec_has_sent(&self) -> bool { self.has_sent }
        pub closed spec fn spec_last_sent_ms(&self) -> u64 { self.last_sent_ms }
        pub closed spec fn spec_window_start_ms(&self) -> u64 { self.window_start_ms }
        pub closed spec fn spec_probes_in_window(&self) -> u64 { self.probes_in_window }
        pub closed spec fn spec_has_pkt_counter(&self) -> bool { self.has_pkt_counter }
        pub closed spec fn spec_next_pkt_counter(&self) -> u64 { self.next_pkt_counter }

        /// Law I: Bounded probe budget (`<= 256`), rate window (`<= 40/s`), and non-zero AEAD counter.
        pub open spec fn wf(&self) -> bool {
            self.spec_remaining_probe_budget() <= HOME_M_PROBES
                && self.spec_probes_in_window() <= MAX_PROBES_PER_WINDOW
                && (!self.spec_has_sent() || self.spec_window_start_ms() <= self.spec_last_sent_ms())
                && (!self.spec_has_sent() || self.spec_probes_in_window() >= 1)
                && (!self.spec_has_pkt_counter() || self.spec_next_pkt_counter() >= 1)
        }

        /// Law II: Passivity Lyapunov Potential `Φ = remaining_probe_budget <= 256`.
        pub open spec fn phi(&self) -> nat {
            self.spec_remaining_probe_budget() as nat
        }
    }
} // verus!

dual_verified! {
    /// Executable check for `RendezvousCommit` ticket freshness (`< 30` s) and peer binding.
    #[inline]
    #[must_use]
    pub fn exec_ticket_valid_and_fresh(
        signature_valid: bool,
        counter_signed: bool,
        binds_expected_peers: bool,
        stun_timestamp_secs: u64,
        now_secs: u64,
    ) -> (res: bool)
        requires []
        ensures [
            res == spec_ticket_valid_and_fresh(
                signature_valid,
                counter_signed,
                binds_expected_peers,
                stun_timestamp_secs,
                now_secs,
            )
        ]
    {
        if !signature_valid || !counter_signed || !binds_expected_peers {
            return false;
        }
        if stun_timestamp_secs > now_secs {
            return false;
        }
        (now_secs - stun_timestamp_secs) < MAX_STUN_AGE_SECS
    }

    /// Attempt to schedule one Birthday probe at `now_ms`, returning `(allowed, has_sent, last_sent_ms, window_start_ms, probes_in_window)`.
    #[inline]
    #[must_use]
    pub fn pacer_try_emit_probe(
        has_sent: bool,
        last_sent_ms: u64,
        window_start_ms: u64,
        probes_in_window: u64,
        now_ms: u64,
    ) -> (res: (bool, bool, u64, u64, u64))
        requires [
            probes_in_window <= MAX_PROBES_PER_WINDOW,
            !has_sent || window_start_ms <= last_sent_ms,
            !has_sent || probes_in_window >= 1,
        ]
        ensures [
            res.4 <= MAX_PROBES_PER_WINDOW,
            !res.1 || res.3 <= res.2,
            !res.1 || res.4 >= 1,
            !res.0 || (!has_sent || (now_ms >= last_sent_ms && now_ms - last_sent_ms >= MIN_PROBE_SPACING_MS)),
        ]
    {
        if !has_sent {
            return (true, true, now_ms, now_ms, 1);
        }
        if now_ms < last_sent_ms || (now_ms - last_sent_ms) < MIN_PROBE_SPACING_MS {
            return (false, has_sent, last_sent_ms, window_start_ms, probes_in_window);
        }
        if (now_ms - window_start_ms) >= RATE_WINDOW_MS {
            return (true, true, now_ms, now_ms, 1);
        }
        if probes_in_window >= MAX_PROBES_PER_WINDOW {
            return (false, has_sent, last_sent_ms, window_start_ms, probes_in_window);
        }
        (true, true, now_ms, window_start_ms, probes_in_window + 1)
    }

    /// Returns `true` for all direct (non-relay) path kinds.
    #[inline]
    #[must_use]
    pub fn exec_is_direct_path(k: u8) -> (res: bool)
        requires []
        ensures [ res == spec_is_direct_path(k) ]
    {
        k < PATH_KIND_PEER_DERP_RELAY
    }

    /// Deterministic preference rank (`1..=6`, higher is strictly preferred).
    #[inline]
    #[must_use]
    pub fn exec_path_rank(k: u8) -> (r: u8)
        requires []
        ensures [ r == spec_path_rank(k) ]
    {
        if k == PATH_KIND_LAN_DIRECT { 6 }
        else if k == PATH_KIND_UPNP_PCP { 5 }
        else if k == PATH_KIND_REFLEXIVE_IPV6 { 4 }
        else if k == PATH_KIND_REFLEXIVE_IPV4 { 3 }
        else if k == PATH_KIND_BIRTHDAY_PUNCHED { 2 }
        else { 1 }
    }

    /// Compute the Principle of Least Action effective path cost `rtt_ms + impedance_ms`.
    #[inline]
    #[must_use]
    pub fn exec_path_physical_action_ms(k: u8, rtt_ms: u64) -> (action_ms: u64)
        requires []
        ensures [ action_ms == spec_path_physical_action_ms(k, rtt_ms) ]
    {
        let imp: u64 = if k == PATH_KIND_LAN_DIRECT { 0 }
            else if k == PATH_KIND_UPNP_PCP { 5 }
            else if k == PATH_KIND_REFLEXIVE_IPV6 { 10 }
            else if k == PATH_KIND_REFLEXIVE_IPV4 { 15 }
            else if k == PATH_KIND_BIRTHDAY_PUNCHED { 25 }
            else { 2_500 };
        if rtt_ms <= u64::MAX - imp {
            rtt_ms + imp
        } else {
            u64::MAX
        }
    }

    /// Executable path transition enforcing Path Upgrade Monotonicity & Least Action cost.
    #[allow(clippy::too_many_arguments)]
    #[inline]
    #[must_use]
    pub fn exec_transition_path(
        cur_kind: u8,
        cur_direct_healthy: bool,
        cur_rtt_ms: u64,
        cand_kind: u8,
        authenticated: bool,
        rtt_ms: u64,
        session_bound_max_rtt_ms: u64,
    ) -> (next: (bool, u8, bool, u64))
        requires []
        ensures [
            next == spec_next_path_state(
                cur_kind, cur_direct_healthy, cur_rtt_ms, cand_kind, authenticated, rtt_ms, session_bound_max_rtt_ms
            ),
            (spec_is_direct_path(cur_kind) && cur_direct_healthy)
                ==> (spec_is_direct_path(next.1) && spec_path_rank(next.1) >= spec_path_rank(cur_kind)),
            (cur_kind == PATH_KIND_PEER_DERP_RELAY && spec_is_direct_path(next.1))
                ==> (next.0 && spec_is_direct_path(cand_kind)
                    && spec_probe_verifies_within_bounds(authenticated, rtt_ms, session_bound_max_rtt_ms)),
        ]
    {
        let probe_ok = authenticated
            && session_bound_max_rtt_ms <= MAX_ACCEPTABLE_PROBE_RTT_MS
            && rtt_ms <= session_bound_max_rtt_ms;
        if !probe_ok {
            return (false, cur_kind, cur_direct_healthy, cur_rtt_ms);
        }
        if exec_is_direct_path(cur_kind) && cur_direct_healthy {
            if exec_is_direct_path(cand_kind)
                && exec_path_rank(cand_kind) > exec_path_rank(cur_kind)
                && exec_path_physical_action_ms(cand_kind, rtt_ms)
                    <= exec_path_physical_action_ms(cur_kind, cur_rtt_ms)
            {
                (true, cand_kind, true, rtt_ms)
            } else {
                (false, cur_kind, cur_direct_healthy, cur_rtt_ms)
            }
        } else if !exec_is_direct_path(cur_kind) {
            if exec_is_direct_path(cand_kind) {
                (true, cand_kind, true, rtt_ms)
            } else {
                (false, cur_kind, cur_direct_healthy, cur_rtt_ms)
            }
        } else {
            (true, cand_kind, exec_is_direct_path(cand_kind), rtt_ms)
        }
    }

    /// Decide the optimal 5G RRC crossover route balancing tail energy against direct-path upgrade payoff.
    #[inline]
    #[must_use]
    pub fn decide_rrc_crossover_route(
        queued_bytes: u64,
        has_warm_direct: bool,
        has_witness_route: bool,
        dcutr_cooldown_active: bool,
    ) -> (decision: u8)
        requires []
        ensures [
            decision == spec_rrc_crossover_route(
                queued_bytes as nat,
                has_warm_direct,
                has_witness_route,
                dcutr_cooldown_active,
            ),
            (queued_bytes < DIRECT_UPGRADE_CROSSOVER_BYTES && !has_warm_direct && has_witness_route)
                ==> (decision == ROUTE_WITNESS_SIMPLEX_05RTT
                    && spec_dcutr_hole_punch_packets(decision) == 0),
            (dcutr_cooldown_active && !has_warm_direct && has_witness_route)
                ==> (decision == ROUTE_WITNESS_SIMPLEX_05RTT
                    && spec_dcutr_hole_punch_packets(decision) == 0),
        ]
    {
        if has_warm_direct {
            ROUTE_USE_WARM_DIRECT
        } else if has_witness_route {
            if queued_bytes < DIRECT_UPGRADE_CROSSOVER_BYTES || dcutr_cooldown_active {
                ROUTE_WITNESS_SIMPLEX_05RTT
            } else {
                ROUTE_WITNESS_PLUS_DCUTR_UPGRADE
            }
        } else {
            ROUTE_COLD_DIRECT_DIAL
        }
    }

    /// Returns `true` when an idle direct UDP session with zero active ARQ transfers should park to cold (`>= 20` s).
    #[inline]
    #[must_use]
    pub fn should_park_idle_direct_session(
        idle_secs: u64,
        active_inflight_transfers: u64,
    ) -> (park: bool)
        requires []
        ensures [
            park <==> (active_inflight_transfers == 0 && idle_secs >= DIRECT_SESSION_IDLE_PARK_SECS),
            park == spec_should_park_idle_direct_session(idle_secs as nat, active_inflight_transfers as nat),
        ]
    {
        active_inflight_transfers == 0 && idle_secs >= DIRECT_SESSION_IDLE_PARK_SECS
    }

    /// Clamp a NAT binding horizon to `[NAT_HORIZON_MIN_SECS, NAT_HORIZON_MAX_SECS]` (`[45, 600]`).
    #[inline]
    #[must_use]
    pub fn clamp_nat_horizon(h: u64) -> (clamped: u64)
        requires []
        ensures [
            horizon_in_bounds(clamped),
            clamped == spec_clamp_horizon(h),
        ]
    {
        if h < NAT_HORIZON_MIN_SECS {
            NAT_HORIZON_MIN_SECS
        } else if h > NAT_HORIZON_MAX_SECS {
            NAT_HORIZON_MAX_SECS
        } else {
            h
        }
    }

    /// Step an adaptive NAT horizon up by `3/2`, clamped to `[45, 600]` and frozen when `ceiling_locked`.
    #[inline]
    #[must_use]
    pub fn exec_step_up_horizon(cur: u64, ceiling_locked: bool) -> (next: u64)
        requires [ horizon_in_bounds(cur), ]
        ensures [
            horizon_in_bounds(next),
            next == spec_step_up_horizon(cur, ceiling_locked),
            !ceiling_locked ==> next >= cur,
            ceiling_locked ==> next == cur,
        ]
    {
        if ceiling_locked {
            cur
        } else {
            let stepped = (cur * 3) / 2;
            if stepped > NAT_HORIZON_MAX_SECS {
                NAT_HORIZON_MAX_SECS
            } else {
                stepped
            }
        }
    }

    /// Step an adaptive NAT horizon down by `3/4`, clamped to `[45, 600]`.
    #[inline]
    #[must_use]
    pub fn exec_step_down_horizon(cur: u64) -> (next: u64)
        requires [ horizon_in_bounds(cur), ]
        ensures [
            horizon_in_bounds(next),
            next == spec_step_down_horizon(cur),
            next <= cur,
        ]
    {
        let stepped = (cur * 3) / 4;
        if stepped < NAT_HORIZON_MIN_SECS {
            NAT_HORIZON_MIN_SECS
        } else {
            stepped
        }
    }

    /// Allocate `(sovereign_slots, bootstrap_slots)` strictly prioritizing verified sovereign peers.
    #[inline]
    #[must_use]
    pub fn allocate_witness_slots(
        sovereign_verified_count: u64,
        bootstrap_available_count: u64,
        target_k: u64,
    ) -> (alloc: (u64, u64))
        requires []
        ensures [
            (alloc.0 as nat) == spec_sovereign_allocated(sovereign_verified_count as nat, target_k as nat),
            (alloc.1 as nat) == spec_bootstrap_allocated(
                sovereign_verified_count as nat,
                bootstrap_available_count as nat,
                target_k as nat,
            ),
            (sovereign_verified_count >= target_k) ==> (alloc.1 == 0),
            (alloc.0 as nat + alloc.1 as nat) <= target_k as nat,
        ]
    {
        let sov = if sovereign_verified_count >= target_k {
            target_k
        } else {
            sovereign_verified_count
        };
        let shortfall = target_k - sov;
        let boot = if bootstrap_available_count >= shortfall {
            shortfall
        } else {
            bootstrap_available_count
        };
        (sov, boot)
    }

    /// Validate RFC 5389 STUN header framing (`>= 20` B, top 2 bits `0b00`, magic cookie, 4-byte aligned length).
    #[inline]
    #[must_use]
    pub fn stun_packet_bounds_ok(
        buf_len: usize,
        first_byte: u8,
        magic_cookie: u32,
        attr_len: usize,
    ) -> (ok: bool)
        requires [ attr_len <= 65_535, ]
        ensures [
            ok <==> (buf_len >= STUN_HEADER_LEN
                && (first_byte & 0b1100_0000u8) == 0u8
                && magic_cookie == STUN_MAGIC_COOKIE
                && (attr_len & 0b11usize) == 0usize
                && STUN_HEADER_LEN + attr_len == buf_len)
        ]
    {
        buf_len >= STUN_HEADER_LEN
            && (first_byte & 0b1100_0000) == 0
            && magic_cookie == STUN_MAGIC_COOKIE
            && (attr_len & 0b11) == 0
            && STUN_HEADER_LEN + attr_len == buf_len
    }

    /// Check whether two big-endian IPv4 addresses share the same `/24` classifier subnet.
    #[inline]
    #[must_use]
    pub fn stun_same_v4_slash24(a_be: u32, b_be: u32) -> (same: bool)
        requires []
        ensures [ same <==> ((a_be & 0xFFFF_FF00u32) == (b_be & 0xFFFF_FF00u32)) ]
    {
        (a_be & 0xFFFF_FF00u32) == (b_be & 0xFFFF_FF00u32)
    }

    /// Check whether two big-endian IPv6 top-64-bit prefixes share the same `/48` classifier subnet.
    #[inline]
    #[must_use]
    pub fn stun_same_v6_slash48(a_top64_be: u64, b_top64_be: u64) -> (same: bool)
        requires []
        ensures [ same <==> ((a_top64_be & 0xFFFF_FFFF_FFFF_0000u64) == (b_top64_be & 0xFFFF_FFFF_FFFF_0000u64)) ]
    {
        (a_top64_be & 0xFFFF_FFFF_FFFF_0000u64) == (b_top64_be & 0xFFFF_FFFF_FFFF_0000u64)
    }

    /// Classify NAT mapping behavior across two STUN observations enforcing Dual-`/24` or Dual-`/48` diversity.
    #[inline]
    #[must_use]
    pub fn stun_classify_mapping(
        same_family: bool,
        same_subnet: bool,
        same_reflexive: bool,
    ) -> (verdict: u8)
        requires []
        ensures [
            (!same_family || same_subnet) ==> verdict == STUN_MAP_INSUFFICIENT_SUBNETS,
            (same_family && !same_subnet && same_reflexive) ==> verdict == STUN_MAP_ENDPOINT_INDEPENDENT,
            (same_family && !same_subnet && !same_reflexive) ==> verdict == STUN_MAP_ENDPOINT_DEPENDENT,
        ]
    {
        if !same_family || same_subnet {
            STUN_MAP_INSUFFICIENT_SUBNETS
        } else if same_reflexive {
            STUN_MAP_ENDPOINT_INDEPENDENT
        } else {
            STUN_MAP_ENDPOINT_DEPENDENT
        }
    }

    /// Decide whether to transmit solely on a validated slot (within idle freshness `slot_ttl_ms`)
    /// or fan out across all available candidate slots.
    #[allow(clippy::too_many_arguments)]
    #[inline]
    #[must_use]
    pub fn exec_select_send_mode(
        has_validated_slot: bool,
        slot_in_available: bool,
        validated_gen: u64,
        current_gen: u64,
        last_rx_ms: u64,
        now_ms: u64,
        slot_ttl_ms: u64,
    ) -> (mode: u8)
        requires []
        ensures [
            mode == spec_select_send_mode(
                has_validated_slot,
                slot_in_available,
                validated_gen,
                current_gen,
                last_rx_ms,
                now_ms,
                slot_ttl_ms,
            ),
            (!has_validated_slot || !slot_in_available || validated_gen != current_gen)
                ==> mode == SEND_MODE_FANOUT_CANDIDATES,
            (now_ms >= last_rx_ms && (now_ms - last_rx_ms) > slot_ttl_ms)
                ==> mode == SEND_MODE_FANOUT_CANDIDATES,
        ]
    {
        if has_validated_slot
            && slot_in_available
            && validated_gen == current_gen
            && now_ms >= last_rx_ms
            && (now_ms - last_rx_ms) <= slot_ttl_ms
        {
            SEND_MODE_VALIDATED_SLOT
        } else {
            SEND_MODE_FANOUT_CANDIDATES
        }
    }
}

dual_impl_verified! {
    impl VerifiedDirectPongWitness {
        /// Law III Promotion Gate: mints a linear [`VerifiedDirectPongWitness`] iff
        /// `!is_relay_endpoint && binding_gen_matches && rtt_ms <= session_bound_max_rtt_ms <= MAX_ACCEPTABLE_PROBE_RTT_MS`.
        #[inline]
        #[must_use]
        pub fn try_mint(
            cand_kind: u8,
            is_relay_endpoint: bool,
            observed_binding_gen: u64,
            expected_binding_gen: u64,
            rtt_ms: u64,
            session_bound_max_rtt_ms: u64,
            rx_ms: u64,
        ) -> (res: Option<VerifiedDirectPongWitness>)
            requires []
            ensures [
                res.is_some() <==> (
                    !is_relay_endpoint
                    && spec_is_direct_path(cand_kind)
                    && observed_binding_gen == expected_binding_gen
                    && session_bound_max_rtt_ms <= MAX_ACCEPTABLE_PROBE_RTT_MS
                    && rtt_ms <= session_bound_max_rtt_ms
                ),
                match res {
                    Some(w) => w.wf()
                        && w.spec_cand_kind() == cand_kind
                        && w.spec_binding_gen() == expected_binding_gen
                        && w.spec_rtt_ms() == rtt_ms
                        && w.spec_rx_ms() == rx_ms,
                    None => true,
                },
            ]
        {
            let binding_gen_matches = observed_binding_gen == expected_binding_gen;
            if !is_relay_endpoint
                && exec_is_direct_path(cand_kind)
                && binding_gen_matches
                && session_bound_max_rtt_ms <= MAX_ACCEPTABLE_PROBE_RTT_MS
                && rtt_ms <= session_bound_max_rtt_ms
            {
                Some(VerifiedDirectPongWitness {
                    cand_kind,
                    binding_gen: expected_binding_gen,
                    rtt_ms,
                    rx_ms,
                })
            } else {
                None
            }
        }
    }
}

dual_impl_verified! {
    impl const VerifiedSansIoPathMachine {
        /// Construct a fresh [`VerifiedSansIoPathMachine`] establishing `wf()` and `Φ == MAX_PATH_PROBES`.
        #[inline]
        #[must_use]
        pub const fn new(
            binding_gen: u64,
            initial_kind: u8,
            initial_rtt_ms: u64,
            session_bound_max_rtt_ms: u64,
        ) -> (res: VerifiedSansIoPathMachine)
            requires []
            ensures [
                res.wf(),
                res.phi() == MAX_PATH_PROBES as nat,
                res.spec_slots_len() == 0,
                res.spec_probes_emitted() == 0,
                res.spec_binding_gen() == binding_gen,
            ]
        {
            let norm_kind = if initial_kind < PATH_KIND_PEER_DERP_RELAY {
                initial_kind
            } else {
                PATH_KIND_PEER_DERP_RELAY
            };
            let is_direct = norm_kind < PATH_KIND_PEER_DERP_RELAY;
            VerifiedSansIoPathMachine {
                binding_gen,
                relay_baseline_rtt_ms: initial_rtt_ms,
                active_kind: norm_kind,
                active_direct_healthy: is_direct,
                active_rtt_ms: initial_rtt_ms,
                session_bound_max_rtt_ms,
                probe_interval_ms: DEFAULT_PATH_PROBE_INTERVAL_MS,
                probes_emitted: 0,
                has_emitted: false,
                last_probe_ms: 0,
                slots_len: 0,
            }
        }

        /// Return an updated machine with custom `probe_interval_ms`, preserving `wf()`.
        #[inline]
        #[must_use]
        pub const fn with_probe_interval_ms(
            mut self,
            probe_interval_ms: u64,
        ) -> (res: VerifiedSansIoPathMachine)
            requires [ self.wf(), ]
            ensures [
                res.wf(),
                res.phi() == self.phi(),
                res.spec_slots_len() == self.spec_slots_len(),
                res.spec_binding_gen() == self.spec_binding_gen(),
            ]
        {
            self.probe_interval_ms = probe_interval_ms;
            self
        }

        /// Current socket-pool binding generation.
        #[inline]
        #[must_use]
        pub const fn binding_gen(&self) -> (g: u64)
            requires [ self.wf(), ]
            ensures [ g == self.spec_binding_gen() ]
        {
            self.binding_gen
        }

        /// Current active path kind code (`0..=5`).
        #[inline]
        #[must_use]
        pub const fn active_kind(&self) -> (k: u8)
            requires [ self.wf(), ]
            ensures [ k == self.spec_active_kind(), k <= PATH_KIND_PEER_DERP_RELAY ]
        {
            self.active_kind
        }

        /// Current active path RTT in milliseconds.
        #[inline]
        #[must_use]
        pub const fn active_rtt_ms(&self) -> (rtt: u64)
            requires [ self.wf(), ]
            ensures [ rtt == self.spec_active_rtt_ms() ]
        {
            self.active_rtt_ms
        }

        /// Configured session-bound maximum acceptable RTT in milliseconds.
        #[inline]
        #[must_use]
        pub const fn session_bound_max_rtt_ms(&self) -> (bound: u64)
            requires [ self.wf(), ]
            ensures [ bound == self.spec_session_bound_max_rtt_ms() ]
        {
            self.session_bound_max_rtt_ms
        }

        /// Number of probes emitted in the current validation round (`<= 16`).
        #[inline]
        #[must_use]
        pub const fn probes_emitted(&self) -> (n: u16)
            requires [ self.wf(), ]
            ensures [ n == self.spec_probes_emitted(), n <= MAX_PATH_PROBES ]
        {
            self.probes_emitted
        }

        /// Number of tracked candidate slots (`<= 64`).
        #[inline]
        #[must_use]
        pub const fn slots_len(&self) -> (n: usize)
            requires [ self.wf(), ]
            ensures [ n == self.spec_slots_len(), n <= MAX_VALIDATOR_SLOTS ]
        {
            self.slots_len
        }
    }
}

dual_impl_verified! {
    impl VerifiedSansIoPathMachine {
        /// Admit or touch a candidate slot while enforcing `slots_len <= MAX_VALIDATOR_SLOTS` (`64`).
        /// Returns `(admitted, must_evict_one_before_insert)`.
        #[inline]
        #[must_use]
        pub fn admit_slot_step(
            &mut self,
            already_present: bool,
            has_evictable_victim: bool,
        ) -> (res: (bool, bool))
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                final(self).spec_slots_len() <= MAX_VALIDATOR_SLOTS,
                already_present ==> (res.0 && (res.1 == false) && final(self).spec_slots_len() == old(self).spec_slots_len()),
                (!already_present && old(self).spec_slots_len() < MAX_VALIDATOR_SLOTS)
                    ==> (res.0 && (res.1 == false) && final(self).spec_slots_len() == old(self).spec_slots_len() + 1),
                (!already_present && old(self).spec_slots_len() == MAX_VALIDATOR_SLOTS && has_evictable_victim)
                    ==> (res.0 && res.1 && final(self).spec_slots_len() == MAX_VALIDATOR_SLOTS),
                (!already_present && old(self).spec_slots_len() == MAX_VALIDATOR_SLOTS && !has_evictable_victim)
                    ==> ((res.0 == false) && (res.1 == false) && final(self).spec_slots_len() == MAX_VALIDATOR_SLOTS),
            ]
        {
            if already_present {
                (true, false)
            } else if self.slots_len < MAX_VALIDATOR_SLOTS {
                self.slots_len += 1;
                (true, false)
            } else if has_evictable_victim {
                (true, true)
            } else {
                (false, false)
            }
        }

        /// Reset per-round probe budget back to `Φ = MAX_PATH_PROBES` (`16`).
        #[inline]
        pub fn reset_probe_budget(&mut self) -> (done: ())
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                final(self).phi() == MAX_PATH_PROBES as nat,
                final(self).spec_probes_emitted() == 0,
                final(self).spec_slots_len() == old(self).spec_slots_len(),
            ]
        {
            self.probes_emitted = 0;
            self.has_emitted = false;
            self.last_probe_ms = 0;
        }

        /// Law II Passivity Probe Scheduler:
        /// - `Φ == 0` (`probes_emitted == MAX_PATH_PROBES`) `==> None` (`0` probes).
        /// - Every `Some(seq)` strictly decrements `Φ` (`self.phi() + 1 == old(self).phi()`).
        #[inline]
        #[must_use]
        pub fn next_probe_action(
            &mut self,
            has_candidate_pool: bool,
            now_ms: u64,
            hard_deadline_ms: u64,
        ) -> (seq: Option<u16>)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                old(self).phi() == 0 ==> (seq.is_none() && final(self).phi() == 0),
                (!has_candidate_pool || now_ms >= hard_deadline_ms)
                    ==> (seq.is_none() && final(self).phi() == old(self).phi()),
                match seq {
                    Some(s) => final(self).phi() < old(self).phi()
                        && final(self).phi() + 1 == old(self).phi()
                        && s == final(self).spec_probes_emitted()
                        && 1 <= s
                        && s <= MAX_PATH_PROBES
                        && now_ms < hard_deadline_ms,
                    None => final(self).phi() == old(self).phi(),
                },
            ]
        {
            if !has_candidate_pool || self.probes_emitted >= MAX_PATH_PROBES || now_ms >= hard_deadline_ms {
                return None;
            }
            if self.has_emitted
                && (now_ms < self.last_probe_ms || (now_ms - self.last_probe_ms) < self.probe_interval_ms)
            {
                return None;
            }
            let next_seq = self.probes_emitted + 1;
            self.probes_emitted = next_seq;
            self.has_emitted = true;
            self.last_probe_ms = now_ms;
            Some(next_seq)
        }

        /// Law III Direct Slot Promotion: requires and consumes a linear [`VerifiedDirectPongWitness`],
        /// returning `(verdict_code, validated_binding_gen, validated_rx_ms, validated_rtt_ms)`.
        #[inline]
        #[must_use]
        pub fn promote_slot_with_witness(
            &mut self,
            witness: VerifiedDirectPongWitness,
            same_winner: bool,
            winner_stale: bool,
        ) -> (out: (u8, u64, u64, u64))
            requires [
                old(self).wf(),
                witness.wf(),
                witness.spec_binding_gen() == old(self).spec_binding_gen(),
            ]
            ensures [
                final(self).wf(),
                spec_is_direct_path(final(self).spec_active_kind()),
                final(self).spec_active_direct_healthy(),
                (old(self).spec_active_direct_healthy() && !winner_stale)
                    ==> spec_path_rank(final(self).spec_active_kind()) >= spec_path_rank(old(self).spec_active_kind()),
                out.1 == final(self).spec_binding_gen(),
                out.2 == witness.spec_rx_ms(),
                out.3 == witness.spec_rtt_ms(),
                out.3 <= MAX_ACCEPTABLE_PROBE_RTT_MS,
            ]
        {
            let cand_kind = witness.cand_kind;
            let rtt_ms = witness.rtt_ms;
            let rx_ms = witness.rx_ms;
            let bgen = witness.binding_gen;

            let (changed, next_kind, _next_healthy, next_rtt) = exec_transition_path(
                self.active_kind,
                self.active_direct_healthy,
                self.active_rtt_ms,
                cand_kind,
                true,
                rtt_ms,
                self.session_bound_max_rtt_ms,
            );

            if changed && exec_is_direct_path(next_kind) {
                self.active_kind = next_kind;
                self.active_direct_healthy = true;
                self.active_rtt_ms = next_rtt;
                return (PROMOTE_VERDICT_NEW_WINNER, bgen, rx_ms, rtt_ms);
            }

            if same_winner && self.active_direct_healthy {
                self.active_rtt_ms = rtt_ms;
                return (PROMOTE_VERDICT_REFRESH_WINNER, bgen, rx_ms, rtt_ms);
            }

            if winner_stale
                || !self.active_direct_healthy
                || (cand_kind == self.active_kind && rtt_ms < self.active_rtt_ms)
            {
                self.active_kind = cand_kind;
                self.active_direct_healthy = true;
                self.active_rtt_ms = rtt_ms;
                return (PROMOTE_VERDICT_NEW_WINNER, bgen, rx_ms, rtt_ms);
            }

            (PROMOTE_VERDICT_ALTERNATE_VERIFIED, bgen, rx_ms, rtt_ms)
        }

        /// Invalidate stale slot validations on a `binding_gen` change, demoting to relay and resetting `Φ`.
        #[inline]
        #[must_use]
        pub fn invalidate_on_binding_gen_change(&mut self, new_binding_gen: u64) -> (changed: bool)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                changed <==> (new_binding_gen != old(self).spec_binding_gen()),
                changed ==> (
                    final(self).spec_binding_gen() == new_binding_gen
                    && final(self).spec_active_kind() == PATH_KIND_PEER_DERP_RELAY
                    && !final(self).spec_active_direct_healthy()
                    && final(self).phi() == MAX_PATH_PROBES as nat
                ),
                !changed ==> (
                    final(self).spec_binding_gen() == old(self).spec_binding_gen()
                    && final(self).spec_active_kind() == old(self).spec_active_kind()
                    && final(self).phi() == old(self).phi()
                ),
            ]
        {
            if new_binding_gen == self.binding_gen {
                return false;
            }
            self.binding_gen = new_binding_gen;
            self.active_kind = PATH_KIND_PEER_DERP_RELAY;
            self.active_direct_healthy = false;
            self.active_rtt_ms = self.relay_baseline_rtt_ms;
            self.probes_emitted = 0;
            self.has_emitted = false;
            self.last_probe_ms = 0;
            true
        }

        /// Synchronize active state to the best surviving validated direct slot (or relay fallback)
        /// after a send failure or remote invalidation, resetting `Φ = MAX_PATH_PROBES`.
        #[inline]
        pub fn sync_surviving_direct_or_relay(
            &mut self,
            surviving_direct: Option<(u8, u64)>,
        ) -> (done: ())
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                final(self).phi() == MAX_PATH_PROBES as nat,
            ]
        {
            match surviving_direct {
                Some((kind_code, rtt_ms)) if kind_code < PATH_KIND_PEER_DERP_RELAY => {
                    self.active_kind = kind_code;
                    self.active_direct_healthy = true;
                    self.active_rtt_ms = rtt_ms;
                }
                _ => {
                    self.active_kind = PATH_KIND_PEER_DERP_RELAY;
                    self.active_direct_healthy = false;
                    self.active_rtt_ms = self.relay_baseline_rtt_ms;
                }
            }
            self.probes_emitted = 0;
            self.has_emitted = false;
            self.last_probe_ms = 0;
        }
    }
}

dual_impl_verified! {
    impl const VerifiedNatHorizonMachine {
        /// Construct an empty [`VerifiedNatHorizonMachine`] (`tracked_len == 0 <= 64`).
        #[inline]
        #[must_use]
        pub const fn new() -> (res: VerifiedNatHorizonMachine)
            requires []
            ensures [
                res.wf(),
                res.spec_tracked_len() == 0,
            ]
        {
            VerifiedNatHorizonMachine { tracked_len: 0 }
        }

        /// Return current number of tracked network fingerprints (`<= 64`).
        #[inline]
        #[must_use]
        pub const fn tracked_len(&self) -> (n: usize)
            requires [ self.wf(), ]
            ensures [ n == self.spec_tracked_len(), n <= MAX_TRACKED_NETWORK_HORIZONS ]
        {
            self.tracked_len
        }
    }
}

#[cfg(not(verus_keep_ghost))]
impl Default for VerifiedNatHorizonMachine {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

dual_impl_verified! {
    impl VerifiedNatHorizonMachine {
        /// Initialize from a deserialized record count, clamping `tracked_len <= 64`
        /// and returning `(machine, excess_to_evict)`.
        #[inline]
        #[must_use]
        pub fn from_clamped_len(raw_len: usize) -> (res: (VerifiedNatHorizonMachine, usize))
            requires []
            ensures [
                res.0.wf(),
                res.0.spec_tracked_len() <= MAX_TRACKED_NETWORK_HORIZONS,
                raw_len <= MAX_TRACKED_NETWORK_HORIZONS
                    ==> (res.0.spec_tracked_len() == raw_len && res.1 == 0),
                raw_len > MAX_TRACKED_NETWORK_HORIZONS
                    ==> (res.0.spec_tracked_len() == MAX_TRACKED_NETWORK_HORIZONS
                        && res.1 == raw_len - MAX_TRACKED_NETWORK_HORIZONS),
            ]
        {
            if raw_len <= MAX_TRACKED_NETWORK_HORIZONS {
                (VerifiedNatHorizonMachine { tracked_len: raw_len }, 0)
            } else {
                (
                    VerifiedNatHorizonMachine { tracked_len: MAX_TRACKED_NETWORK_HORIZONS },
                    raw_len - MAX_TRACKED_NETWORK_HORIZONS,
                )
            }
        }

        /// Prepare an update or insertion for a network fingerprint, enforcing
        /// `MAX_TRACKED_NETWORK_HORIZONS = 64` and returning `true` iff the caller must evict
        /// the least-recently-updated fingerprint before inserting the new one.
        #[inline]
        #[must_use]
        pub fn prepare_touch_or_insert(&mut self, already_present: bool) -> (evict_lru: bool)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                final(self).spec_tracked_len() <= MAX_TRACKED_NETWORK_HORIZONS,
                already_present ==> (!evict_lru && final(self).spec_tracked_len() == old(self).spec_tracked_len()),
                (!already_present && old(self).spec_tracked_len() < MAX_TRACKED_NETWORK_HORIZONS)
                    ==> (!evict_lru && final(self).spec_tracked_len() == old(self).spec_tracked_len() + 1),
                (!already_present && old(self).spec_tracked_len() == MAX_TRACKED_NETWORK_HORIZONS)
                    ==> (evict_lru && final(self).spec_tracked_len() == MAX_TRACKED_NETWORK_HORIZONS),
            ]
        {
            if already_present {
                false
            } else if self.tracked_len < MAX_TRACKED_NETWORK_HORIZONS {
                self.tracked_len += 1;
                false
            } else {
                true
            }
        }

        /// Transition a network horizon record on a clean lease renewal (`Exploring` steps up `3/2`
        /// every 2 clean renewals in `[45, 600]`; `Locked` holds ceiling invariant).
        #[inline]
        #[must_use]
        pub fn step_clean_renewal(
            &self,
            raw_horizon_secs: u64,
            raw_clean_renewals: u32,
            raw_state_code: u8,
        ) -> (next: (u64, u32, u8))
            requires [ self.wf(), ]
            ensures [
                horizon_in_bounds(next.0),
                next.2 == HORIZON_STATE_EXPLORING || next.2 == HORIZON_STATE_LOCKED,
                (raw_state_code == HORIZON_STATE_LOCKED)
                    ==> (next.2 == HORIZON_STATE_LOCKED && next.0 == spec_clamp_horizon(raw_horizon_secs)),
                (raw_state_code != HORIZON_STATE_LOCKED)
                    ==> (next.2 == HORIZON_STATE_EXPLORING && next.0 >= spec_clamp_horizon(raw_horizon_secs)),
            ]
        {
            let cur = clamp_nat_horizon(raw_horizon_secs);
            let locked = raw_state_code == HORIZON_STATE_LOCKED;
            let renewals = if raw_clean_renewals < u32::MAX {
                raw_clean_renewals + 1
            } else {
                u32::MAX
            };
            if !locked && renewals >= HORIZON_CLEAN_RENEWALS_TO_STEP {
                let stepped = exec_step_up_horizon(cur, false);
                (stepped, 0, HORIZON_STATE_EXPLORING)
            } else if locked {
                (cur, renewals, HORIZON_STATE_LOCKED)
            } else {
                (cur, renewals, HORIZON_STATE_EXPLORING)
            }
        }

        /// Transition a network horizon record on an observed NAT binding drop (`Exploring | Locked -> Locked`,
        /// stepping down to `max(45, cur * 3 / 4)`).
        #[inline]
        #[must_use]
        pub fn step_binding_drop(&self, raw_horizon_secs: u64) -> (next: (u64, u32, u8))
            requires [ self.wf(), ]
            ensures [
                horizon_in_bounds(next.0),
                next.0 <= spec_clamp_horizon(raw_horizon_secs),
                next.1 == 0,
                next.2 == HORIZON_STATE_LOCKED,
            ]
        {
            let cur = clamp_nat_horizon(raw_horizon_secs);
            let stepped = exec_step_down_horizon(cur);
            (stepped, 0, HORIZON_STATE_LOCKED)
        }

        /// Transition `Locked -> Exploring` back to `[NAT_HORIZON_INITIAL_SECS]` (`60` s) when explicitly reset.
        #[inline]
        #[must_use]
        pub fn step_reset_to_exploring(&self) -> (next: (u64, u32, u8))
            requires [ self.wf(), ]
            ensures [
                horizon_in_bounds(next.0),
                next.0 == NAT_HORIZON_INITIAL_SECS,
                next.1 == 0,
                next.2 == HORIZON_STATE_EXPLORING,
            ]
        {
            (NAT_HORIZON_INITIAL_SECS, 0, HORIZON_STATE_EXPLORING)
        }
    }
}

dual_impl_verified! {
    impl MutualRendezvousCommitWitness {
        /// Mint a linear [`MutualRendezvousCommitWitness`] iff both local and remote `RendezvousCommit`
        /// tickets pass composite signature, counter-signature, peer-binding, and `< 30` s STUN freshness checks,
        /// and `(k_sockets, m_probes, min_spacing_ms)` lie within `[128..=256]` and `>= 25` ms.
        #[allow(clippy::too_many_arguments)]
        #[inline]
        #[must_use]
        pub fn try_mint(
            local_sig_ok: bool,
            local_counter_ok: bool,
            local_peers_ok: bool,
            local_stun_ts: u64,
            remote_sig_ok: bool,
            remote_counter_ok: bool,
            remote_peers_ok: bool,
            remote_stun_ts: u64,
            k_sockets: u16,
            m_probes: u16,
            min_spacing_ms: u64,
            now_secs: u64,
        ) -> (res: Option<MutualRendezvousCommitWitness>)
            requires []
            ensures [
                res.is_some() <==> (
                    spec_ticket_valid_and_fresh(
                        local_sig_ok, local_counter_ok, local_peers_ok, local_stun_ts, now_secs
                    )
                    && spec_ticket_valid_and_fresh(
                        remote_sig_ok, remote_counter_ok, remote_peers_ok, remote_stun_ts, now_secs
                    )
                    && spec_valid_birthday_config(k_sockets, m_probes, min_spacing_ms)
                ),
                match res {
                    Some(w) => w.wf()
                        && w.spec_authorized_budget() == m_probes
                        && w.spec_authorized_budget() <= HOME_M_PROBES,
                    None => true,
                },
            ]
        {
            let local_ok = exec_ticket_valid_and_fresh(
                local_sig_ok, local_counter_ok, local_peers_ok, local_stun_ts, now_secs,
            );
            let remote_ok = exec_ticket_valid_and_fresh(
                remote_sig_ok, remote_counter_ok, remote_peers_ok, remote_stun_ts, now_secs,
            );
            let cfg_ok = ENTERPRISE_K_SOCKETS <= k_sockets
                && k_sockets <= HOME_K_SOCKETS
                && ENTERPRISE_M_PROBES <= m_probes
                && m_probes <= HOME_M_PROBES
                && min_spacing_ms >= MIN_PROBE_SPACING_MS;
            if local_ok && remote_ok && cfg_ok {
                Some(MutualRendezvousCommitWitness {
                    authorized_budget: m_probes,
                    min_spacing_ms,
                })
            } else {
                None
            }
        }

        /// Inspect the authorized probe budget (`128..=256`).
        #[inline]
        #[must_use]
        pub fn authorized_budget(&self) -> (b: u16)
            requires [ self.wf(), ]
            ensures [ b == self.spec_authorized_budget(), b <= HOME_M_PROBES ]
        {
            self.authorized_budget
        }
    }
}

dual_impl_verified! {
    impl const VerifiedBirthdayProberMachine {
        /// Construct a fresh [`VerifiedBirthdayProberMachine`] with `Φ = 0` (`0` probes permitted
        /// until armed by a [`MutualRendezvousCommitWitness`]) and starting AEAD packet counter `1`.
        #[inline]
        #[must_use]
        pub const fn new() -> (res: VerifiedBirthdayProberMachine)
            requires []
            ensures [
                res.wf(),
                res.phi() == 0,
                res.spec_has_pkt_counter(),
                res.spec_next_pkt_counter() == 1,
            ]
        {
            VerifiedBirthdayProberMachine {
                remaining_probe_budget: 0,
                has_sent: false,
                last_sent_ms: 0,
                window_start_ms: 0,
                probes_in_window: 0,
                has_pkt_counter: true,
                next_pkt_counter: 1,
            }
        }

        /// Next monotonic AEAD packet counter (`None` once `u64::MAX` has been consumed).
        #[inline]
        #[must_use]
        pub const fn next_pkt_counter(&self) -> (ctr: Option<u64>)
            requires [ self.wf(), ]
            ensures [
                self.spec_has_pkt_counter() ==> ctr == Some(self.spec_next_pkt_counter()),
                !self.spec_has_pkt_counter() ==> ctr.is_none(),
            ]
        {
            if self.has_pkt_counter {
                Some(self.next_pkt_counter)
            } else {
                None
            }
        }

        /// Remaining authorized probe budget `Φ` (`0..=256`).
        #[inline]
        #[must_use]
        pub const fn remaining_probe_budget(&self) -> (b: u16)
            requires [ self.wf(), ]
            ensures [ b == self.spec_remaining_probe_budget(), b <= HOME_M_PROBES ]
        {
            self.remaining_probe_budget
        }

        /// Earliest millisecond timestamp at which the next rate-paced probe is permitted (`<= 40/s`).
        #[inline]
        #[must_use]
        pub const fn next_allowed_ms(&self) -> (t: u64)
            requires [ self.wf(), ]
            ensures [
                !self.spec_has_sent() ==> t == 0,
            ]
        {
            if !self.has_sent {
                0
            } else {
                let spacing_floor = if self.last_sent_ms <= u64::MAX - MIN_PROBE_SPACING_MS {
                    self.last_sent_ms + MIN_PROBE_SPACING_MS
                } else {
                    u64::MAX
                };
                if self.probes_in_window >= MAX_PROBES_PER_WINDOW {
                    let window_floor = if self.window_start_ms <= u64::MAX - RATE_WINDOW_MS {
                        self.window_start_ms + RATE_WINDOW_MS
                    } else {
                        u64::MAX
                    };
                    if window_floor > spacing_floor {
                        window_floor
                    } else {
                        spacing_floor
                    }
                } else {
                    spacing_floor
                }
            }
        }
    }
}

#[cfg(not(verus_keep_ghost))]
impl Default for VerifiedBirthdayProberMachine {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

dual_impl_verified! {
    impl VerifiedBirthdayProberMachine {
        /// Construct a [`VerifiedBirthdayProberMachine`] at an explicit starting AEAD packet counter (`>= 1`) with `Φ = 0`.
        #[inline]
        #[must_use]
        pub fn with_starting_counter(start_counter: u64) -> (res: Option<VerifiedBirthdayProberMachine>)
            requires []
            ensures [
                res.is_some() <==> (start_counter >= 1),
                match res {
                    Some(m) => m.wf()
                        && m.phi() == 0
                        && m.spec_has_pkt_counter()
                        && m.spec_next_pkt_counter() == start_counter,
                    None => true,
                },
            ]
        {
            if start_counter == 0 {
                None
            } else {
                Some(VerifiedBirthdayProberMachine {
                    remaining_probe_budget: 0,
                    has_sent: false,
                    last_sent_ms: 0,
                    window_start_ms: 0,
                    probes_in_window: 0,
                    has_pkt_counter: true,
                    next_pkt_counter: start_counter,
                })
            }
        }

        /// Arm a Birthday probing round exclusively by consuming a linear [`MutualRendezvousCommitWitness`].
        /// This is the sole constructor/transition capable of setting `Φ = remaining_probe_budget > 0`.
        #[inline]
        #[must_use]
        pub fn arm_with_commit_witness(
            &mut self,
            witness: MutualRendezvousCommitWitness,
        ) -> (armed_budget: u16)
            requires [
                old(self).wf(),
                witness.wf(),
            ]
            ensures [
                final(self).wf(),
                armed_budget == witness.spec_authorized_budget(),
                final(self).phi() == armed_budget as nat,
                final(self).phi() <= HOME_M_PROBES as nat,
                final(self).spec_has_pkt_counter() == old(self).spec_has_pkt_counter(),
            ]
        {
            let budget = witness.authorized_budget;
            self.remaining_probe_budget = budget;
            self.has_sent = false;
            self.last_sent_ms = 0;
            self.window_start_ms = 0;
            self.probes_in_window = 0;
            budget
        }

        /// Disarm any residual probe budget at the completion of a gated Birthday round (`Φ := 0`).
        #[inline]
        pub fn disarm_budget(&mut self) -> (done: ())
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                final(self).phi() == 0,
            ]
        {
            self.remaining_probe_budget = 0;
        }

        /// Law II Passivity & `<= 40/s` Paced Probe Emission:
        /// - `Φ == 0 ==> None` (`0` probes).
        /// - Every `Some(pkt_counter)` strictly decrements `Φ`, enforces `>= 25` ms spacing and
        ///   `<= 40` probes per `1,000` ms window, and allocates a strictly monotonic AEAD counter.
        #[inline]
        #[must_use]
        pub fn try_emit_probe(&mut self, now_ms: u64) -> (res: Option<u64>)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                old(self).phi() == 0 ==> (res.is_none() && final(self).phi() == 0),
                !old(self).spec_has_pkt_counter() ==> res.is_none(),
                match res {
                    Some(ctr) => final(self).phi() < old(self).phi()
                        && final(self).phi() + 1 == old(self).phi()
                        && ctr == old(self).spec_next_pkt_counter()
                        && ctr >= 1
                        && final(self).spec_probes_in_window() <= MAX_PROBES_PER_WINDOW
                        && (!old(self).spec_has_sent()
                            || (now_ms >= old(self).spec_last_sent_ms()
                                && now_ms - old(self).spec_last_sent_ms() >= MIN_PROBE_SPACING_MS)),
                    None => final(self).phi() == old(self).phi(),
                },
            ]
        {
            if self.remaining_probe_budget == 0 || !self.has_pkt_counter {
                return None;
            }
            let (allowed, next_has_sent, next_last_sent, next_win_start, next_in_win) =
                pacer_try_emit_probe(
                    self.has_sent,
                    self.last_sent_ms,
                    self.window_start_ms,
                    self.probes_in_window,
                    now_ms,
                );
            if !allowed {
                return None;
            }
            let ctr = self.next_pkt_counter;
            if ctr < u64::MAX {
                self.next_pkt_counter = ctr + 1;
            } else {
                self.has_pkt_counter = false;
            }
            self.remaining_probe_budget -= 1;
            self.has_sent = next_has_sent;
            self.last_sent_ms = next_last_sent;
            self.window_start_ms = next_win_start;
            self.probes_in_window = next_in_win;
            Some(ctr)
        }
    }
}

#[cfg(verus_keep_ghost)]
verus! {
    proof fn lemma_prefix_count_eq_len(times: Seq<nat>, k: nat)
        requires
            k <= times.len(),
            times.len() <= 40,
            forall|i: int| 0 <= i && i < times.len() ==> times[i] == (i as nat) * 25,
        ensures count_in_window(times.take(k as int), 0) == k,
        decreases k,
    {
        if k == 0 {
            assert(times.take(0).len() == 0);
            return;
        }
        let pref = times.take(k as int);
        let prev = times.take((k - 1) as int);
        vstd::seq_lib::assert_seqs_equal!(pref.drop_last() == prev);
        lemma_prefix_count_eq_len(times, (k - 1) as nat);
        let last = pref.last();
        assert(last == ((k - 1) as nat) * 25);
        assert(0 <= last && last < 1000);
    }

    pub proof fn witness_live_nat_machines_closure()
        ensures
            spec_select_send_mode(false, true, 0, 0, 0, 1_000, 500) == SEND_MODE_FANOUT_CANDIDATES,
            spec_select_send_mode(true, true, 1, 1, 1_040, 1_100, 500) == SEND_MODE_VALIDATED_SLOT,
            spec_select_send_mode(true, true, 1, 1, 1_040, 1_541, 500) == SEND_MODE_FANOUT_CANDIDATES,
            spec_select_send_mode(true, true, 1, 2, 1_040, 1_100, 500) == SEND_MODE_FANOUT_CANDIDATES,
            spec_ticket_valid_and_fresh(true, true, true, 1_700_000_000, 1_700_000_010),
            !spec_ticket_valid_and_fresh(true, true, true, 1_700_000_000, 1_700_000_030),
            spec_valid_birthday_config(128, 128, 25),
            horizon_in_bounds(spec_step_up_horizon(60, false)),
            horizon_in_bounds(spec_step_down_horizon(60)),
            exists|times: Seq<nat>|
                times.len() == 40
                && #[trigger] schedule_properly_spaced(times)
                && count_in_window(times, 0) == 40
                && count_in_window(times, 0) <= MAX_PROBES_PER_WINDOW as nat,
    {
        let times = Seq::new(40, |i: int| (i as nat) * 25);
        assert(schedule_properly_spaced(times));
        lemma_prefix_count_eq_len(times, 40);
        vstd::seq_lib::assert_seqs_equal!(times.take(40) == times);
        theorem_rate_pacing_bound(times, 0);
    }
} // verus!
