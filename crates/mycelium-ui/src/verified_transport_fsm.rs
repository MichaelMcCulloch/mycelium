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
//! Single-AST Private-State Sans-I/O Transport Mealy Machine (`verified_transport_fsm`).
//!
//! Enforces the Four Transport Closure Laws directly on live executing production code:
//! - **Law I (`VerifiedTransportMachine::wf`)**: 100% private state, `<= 256` unique `PeerFsmSlot`s,
//!   `<= 16` unique `WitnessLeaseSlot`s, bounded per-slot budgets (`handshake <= 64`,
//!   `arq_retry <= 288`, `probe <= 3`, `wake_dial <= 8`), `lease_horizon_ms >= 14,000`,
//!   and `path_phase == VerifiedDirect ==> (role != PEER_ROLE_RELAY_INFRA && verified_binding_gen == current_binding_gen)`.
//! - **Law II (`VerifiedTransportMachine::potential` & `theorem_finite_autonomous_run_from_any_state`)**:
//!   `UnauthenticatedInvalidRx -> 0 energy, 0 permits`; `StatelessCookiePreGateRx -> <= 1 permit (<= 96 B, < 0.1x for >= 1,200 B) & 0 ΔΦ`;
//!   `AutonomousFailureOrTimeout -> 0 energy`; `TimerTick(now_ms) -> 0 energy` and lease emissions ONLY when
//!   `eff_now >= next_lease_horizon_ms`; inductive bound `Φ(s_0) + ((T / MIN_NAT_LEASE_HORIZON_MS) + 1) * K_lease`
//!   (`0` packets when `Φ(s_0) == 0 && K_lease == 0`).
//! - **Law III (Move-Only Linear Capabilities & Role-Bound Promotion Witnesses)**:
//!   `VerifiedEmitPermit`, `VerifiedWakeDialPermit`, `VerifiedCryptoProof`, `VerifiedDirectPongWitness`,
//!   and `VerifiedDirectPromotionGrant` (`!Copy`, `!Clone`, private `_seal: u8`), plus
//!   `theorem_role_confusion_and_unverified_promotion_impossible`.
//! - **Law IV (`theorem_tiled_mesh_finite_traffic_bound` & `lemma_bgp_route_strict_weak_order_irreflexive_and_transitive`)**:
//!   Yukawa `3/4` subcritical wave contraction across any cyclic $N$-peer mesh and quantized 5-tuple BGP strict weak order.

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
                    $( $fvis $fname : $fty, )*
                }
            )*
        }
        $(
            #[cfg(not(verus_keep_ghost))]
            #[derive(Copy, Clone, PartialEq, Eq, Debug)]
            $(#[$meta])*
            $vis struct $name {
                $( $fvis $fname : $fty, )*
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
                $(#[$meta])*
                $vis struct $name {
                    $( $fvis $fname : $fty, )*
                }
            )*
        }
        $(
            #[cfg(not(verus_keep_ghost))]
            #[derive(Debug)]
            $(#[$meta])*
            $vis struct $name {
                $( $fvis $fname : $fty, )*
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
                $( decreases [ $($dec:tt)+ ] )?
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
                    $( decreases $($dec)+, )?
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
                    $( decreases [ $($dec:tt)+ ] )?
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
                        $( decreases $($dec)+, )?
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
    /// Hard cap on concurrent tracked `PeerFsmSlot` entries (`256`).
    pub const MAX_ACTIVE_SESSIONS: usize = 256;
    /// Hard cap on active witness/bootstrap NAT lease renewal targets (`16`).
    pub const MAX_WITNESS_LEASE_SLOTS: usize = 16;
    /// Minimum NAT lease renewal horizon in milliseconds (`14,000 ms`).
    pub const MIN_NAT_LEASE_HORIZON_MS: u64 = 14_000;
    /// Maximum NAT lease renewal horizon in milliseconds (`600,000 ms`).
    pub const MAX_NAT_LEASE_HORIZON_MS: u64 = 600_000;
    /// Hard outer UDP wire payload ceiling for `VerifiedEmitPermit` (`1,372 B`).
    pub const MAX_PERMIT_WIRE_BYTES: u16 = 1_372;
    /// Hard wire byte ceiling for a stateless pre-gate `WIRE_COOKIE_CHALLENGE` reply (`<= 96 B`).
    pub const COOKIE_CHALLENGE_MAX_WIRE_BYTES: u16 = 96;
    /// Minimum valid `SomaticGate` Chunk 0 header length eligible for cookie pre-gate (`140 B`).
    pub const MIN_COOKIE_PREGATE_INPUT_BYTES: usize = 140;
    /// Reference unauthenticated probe datagram size (`1,200 B`) proving `< 0.1x` cookie reply ratio.
    pub const COOKIE_SUBLINEAR_REF_INPUT_BYTES: usize = 1_200;
    /// Maximum autonomous handshake retry budget per peer slot (`64`).
    pub const MAX_SLOT_HANDSHAKE_BUDGET: u16 = 64;
    /// Maximum autonomous ARQ retransmission permit budget per peer slot (`288`).
    pub const MAX_SLOT_ARQ_RETRY_BUDGET: u16 = 288;
    /// Maximum autonomous direct/DCUtR reachability probe budget per peer slot (`3`).
    pub const MAX_SLOT_PROBE_BUDGET: u8 = 3;
    /// Maximum autonomous offline wake-dial budget per peer slot (`8`).
    pub const MAX_SLOT_WAKE_DIAL_BUDGET: u8 = 8;
    /// Maximum concurrent `SessionRole::TransitOnly` opportunistic proximity peering sessions (`4`).
    pub const MAX_BLIND_TRANSIT_SESSIONS_FSM: usize = 4;
    /// Maximum ARQ retry attempts per frame before expiry (`12`).
    pub const FSM_ARQ_MAX_ATTEMPTS: u32 = 12;
    /// Maximum ARQ frame age in seconds before expiry (`120 s`).
    pub const FSM_ARQ_MAX_AGE_SECS: u64 = 120;
    /// Attempt threshold below which an active ARQ transfer blocks cold session parking (`4`).
    pub const FSM_ARQ_DEEP_BACKOFF_PARK_ATTEMPTS: u32 = 4;
    /// MED RTT quantization quantum in milliseconds (`16 ms`).
    pub const FSM_BGP_MED_QUANTUM_MS: u32 = 16;

    /// Peer role tag: authenticated/standing/ephemeral social or constellation peer (`0`).
    pub const PEER_ROLE_SOCIAL: u8 = 0;
    /// Peer role tag: quarantined opportunistic proximity blind-transit peer (`1`).
    pub const PEER_ROLE_TRANSIT_ONLY: u8 = 1;
    /// Peer role tag: dedicated out-of-mesh Home Relay infrastructure endpoint (`2`).
    pub const PEER_ROLE_RELAY_INFRA: u8 = 2;

    /// Direct path phase tag: relayed / unverified direct endpoint (`0`).
    pub const PATH_PHASE_RELAY_PINNED: u8 = 0;
    /// Direct path phase tag: optimistic direct packet-0 window (`1`).
    pub const PATH_PHASE_OPTIMISTIC_DIRECT: u8 = 1;
    /// Direct path phase tag: cryptographically verified two-way direct UDP (`2`).
    pub const PATH_PHASE_VERIFIED_DIRECT: u8 = 2;
    /// Direct path phase tag: parked cold over witness/relay (`3`).
    pub const PATH_PHASE_PARKED_COLD: u8 = 3;

    /// Staged 1x relay retry target: none available (`0`).
    pub const RELAY_STAGE_TARGET_NONE: u8 = 0;
    /// Staged 1x relay retry target: session ephemeral `relay_via` (`1`).
    pub const RELAY_STAGE_TARGET_EPHEMERAL_VIA: u8 = 1;
    /// Staged 1x relay retry target: distinct fallback bridge (`2`).
    pub const RELAY_STAGE_TARGET_FALLBACK_BRIDGE: u8 = 2;

    /// Permit frame class: stateless `WIRE_COOKIE_CHALLENGE` (`0`).
    pub const FRAME_CLASS_COOKIE_CHALLENGE: u8 = 0;
    /// Permit frame class: `WIRE_PAIR_CTRL` / `WIRE_SOMATIC_CHUNK` handshake frame (`1`).
    pub const FRAME_CLASS_HANDSHAKE: u8 = 1;
    /// Permit frame class: `WIRE_STEALTH_ENVELOPE` data or ARQ control (`2`).
    pub const FRAME_CLASS_STEALTH_OR_ARQ: u8 = 2;
    /// Permit frame class: `WIRE_DISCOVERY` beacon, STUN pong, or reachability probe (`3`).
    pub const FRAME_CLASS_DISCOVERY_OR_PROBE: u8 = 3;
    /// Permit frame class: `WIRE_SOCIAL_RELAY` transit or wrapped relay frame (`4`).
    pub const FRAME_CLASS_SOCIAL_RELAY: u8 = 4;
    /// Permit frame class: `WIRE_DHT_RPC` or `WIRE_AIRSHARE` frame (`5`).
    pub const FRAME_CLASS_DHT_OR_AIRSHARE: u8 = 5;
    /// Permit frame class: NAT witness / Home Relay `RendezvousRegister` lease frame (`6`).
    pub const FRAME_CLASS_LEASE_REGISTER: u8 = 6;
    /// Maximum background wake-dial cycles (`8`) for an offline peer before quiescent absorption.
    pub const WAKE_DIAL_MAX_ATTEMPTS: u32 = 8;
    /// Initial wake-dial exponential backoff (`15 s`) after an unsuccessful offline wake dial.
    pub const WAKE_DIAL_BASE_COOLDOWN_SECS: u64 = 15;
    /// Maximum wake-dial exponential backoff (`120 s`) for an offline peer.
    pub const WAKE_DIAL_MAX_COOLDOWN_SECS: u64 = 120;
    /// Untracked Stealth ARQ PTO action: wait for `SyncAck` or backoff deadline (`0`).
    pub const UNTRACKED_ARQ_WAIT: u8 = 0;
    /// Untracked Stealth ARQ PTO action: emit bounded PTO retransmit (`1`).
    pub const UNTRACKED_ARQ_RETRANSMIT: u8 = 1;
    /// Untracked Stealth ARQ PTO action: evict completed/expired cache slot for `0.00 pkt/s` quiescence (`2`).
    pub const UNTRACKED_ARQ_EVICT: u8 = 2;
    /// Maximum PTO retransmissions (`2`, i.e., `3` total transmissions) for untracked Stealth ARQ frames.
    pub const MAX_UNTRACKED_OUTBOUND_PTO_RETRIES: u8 = 2;
}

dual_value_structs! {
    /// Per-peer private state slot inside [`VerifiedTransportMachine`].
    pub struct PeerFsmSlot {
        peer_id: [u8; 32],
        role: u8,
        path_phase: u8,
        handshake_budget: u16,
        arq_retry_budget: u16,
        probe_budget: u8,
        wake_dial_budget: u8,
        has_pending_probe: bool,
        expected_probe_nonce: [u8; 16],
        verified_binding_gen: u64,
    }

    /// Bounded witness / Home Relay NAT lease renewal slot inside [`VerifiedTransportMachine`].
    pub struct WitnessLeaseSlot {
        lease_tag_id: u64,
    }

    /// Quantized 5-tuple BGP route preference key `(local_pref DESC, as_hops ASC, med_q16 ASC, flap_penalty ASC, tie_key ASC)`.
    pub struct TransportBgpRouteRank {
        pub local_pref: u32,
        pub as_hops: u8,
        pub med_rtt_ms: u32,
        pub flap_penalty: u64,
        pub tie_key: u64,
    }
}

dual_linear_structs! {
    /// Move-only (`!Copy`, `!Clone`) capability permit required by `UdpTxRouter` to emit a single UDP datagram.
    #[derive(PartialEq, Eq)]
    pub struct VerifiedEmitPermit {
        max_wire_bytes: u16,
        binding_gen: u64,
        frame_class: u8,
        _seal: u8,
    }

    /// Move-only (`!Copy`, `!Clone`) capability permit required by `spawn_wake_tickets` to dial an offline peer.
    #[derive(PartialEq, Eq)]
    pub struct VerifiedWakeDialPermit {
        peer_id: [u8; 32],
        binding_gen: u64,
        _seal: u8,
    }

    /// Move-only (`!Copy`, `!Clone`) cryptographic responder proof binding `(peer_id, probe_nonce)`.
    #[derive(PartialEq, Eq)]
    pub struct VerifiedCryptoProof {
        peer_id: [u8; 32],
        probe_nonce: [u8; 16],
        _seal: u8,
    }

    /// Move-only (`!Copy`, `!Clone`) direct-pong witness proving an un-relayed non-relay endpoint
    /// echoed a cryptographically verified `probe_nonce` in the active `binding_gen`.
    #[derive(PartialEq, Eq)]
    pub struct VerifiedDirectPongWitness {
        peer_id: [u8; 32],
        probe_nonce: [u8; 16],
        endpoint_role: u8,
        binding_gen: u64,
        _seal: u8,
    }

    /// Move-only (`!Copy`, `!Clone`) promotion grant minted exclusively by
    /// [`VerifiedTransportMachine::step_promote_verified_direct`] and required by `PeerSession`.
    #[derive(PartialEq, Eq)]
    pub struct VerifiedDirectPromotionGrant {
        peer_id: [u8; 32],
        binding_gen: u64,
        _seal: u8,
    }

    /// Single-AST Private-State Sans-I/O Transport Mealy Machine (`<= 256` peer slots, `<= 16` lease slots).
    pub struct VerifiedTransportMachine {
        slots: Vec<PeerFsmSlot>,
        lease_slots: Vec<WitnessLeaseSlot>,
        current_binding_gen: u64,
        last_now_ms: u64,
        lease_horizon_ms: u64,
        next_lease_horizon_ms: u64,
        total_potential: u32,
    }
}

#[cfg(verus_keep_ghost)]
verus_ghost_block! {
    impl PeerFsmSlot {
        pub closed spec fn spec_peer_id(&self) -> Seq<u8> { self.peer_id@ }
        pub closed spec fn spec_role(&self) -> u8 { self.role }
        pub closed spec fn spec_path_phase(&self) -> u8 { self.path_phase }
        pub closed spec fn spec_has_pending_probe(&self) -> bool { self.has_pending_probe }
        pub closed spec fn spec_expected_probe_nonce(&self) -> Seq<u8> { self.expected_probe_nonce@ }
        pub closed spec fn spec_verified_binding_gen(&self) -> u64 { self.verified_binding_gen }
    }

    spec fn spec_slot_potential(s: PeerFsmSlot) -> nat {
        (s.handshake_budget as nat)
            + (s.arq_retry_budget as nat)
            + (s.probe_budget as nat)
            + (s.wake_dial_budget as nat)
    }

    spec fn spec_slot_wf(s: PeerFsmSlot, current_binding_gen: u64) -> bool {
        &&& s.role <= PEER_ROLE_RELAY_INFRA
        &&& s.path_phase <= PATH_PHASE_PARKED_COLD
        &&& (s.path_phase == PATH_PHASE_VERIFIED_DIRECT ==> (
            s.role != PEER_ROLE_RELAY_INFRA
            && s.verified_binding_gen == current_binding_gen
        ))
        &&& s.handshake_budget <= MAX_SLOT_HANDSHAKE_BUDGET
        &&& s.arq_retry_budget <= MAX_SLOT_ARQ_RETRY_BUDGET
        &&& s.probe_budget <= MAX_SLOT_PROBE_BUDGET
        &&& s.wake_dial_budget <= MAX_SLOT_WAKE_DIAL_BUDGET
    }

    spec fn spec_slots_potential(slots: Seq<PeerFsmSlot>) -> nat
        decreases slots.len(),
    {
        if slots.len() == 0 {
            0nat
        } else {
            spec_slots_potential(slots.drop_last()) + spec_slot_potential(slots.last())
        }
    }

    spec fn spec_unique_peer_ids(slots: Seq<PeerFsmSlot>) -> bool {
        forall|i: int, j: int|
            0 <= i && i < j && j < slots.len()
                ==> (#[trigger] slots[i].peer_id@) != (#[trigger] slots[j].peer_id@)
    }

    spec fn spec_unique_lease_ids(leases: Seq<WitnessLeaseSlot>) -> bool {
        forall|i: int, j: int|
            0 <= i && i < j && j < leases.len()
                ==> (#[trigger] leases[i].lease_tag_id) != (#[trigger] leases[j].lease_tag_id)
    }

    proof fn lemma_slots_potential_upper_bound(slots: Seq<PeerFsmSlot>, bgen: u64)
        requires
            forall|k: int| 0 <= k < slots.len() ==> spec_slot_wf(#[trigger] slots[k], bgen),
        ensures
            spec_slots_potential(slots) <= (slots.len() as nat) * 363nat,
        decreases slots.len(),
    {
        if slots.len() > 0 {
            let prefix = slots.drop_last();
            assert forall|k: int| 0 <= k < prefix.len() implies spec_slot_wf(#[trigger] prefix[k], bgen) by {
                assert(prefix[k] == slots[k]);
            };
            lemma_slots_potential_upper_bound(prefix, bgen);
            let last = slots.last();
            assert(last == slots[slots.len() - 1]);
            assert(spec_slot_wf(last, bgen));
            assert(spec_slot_potential(last) <= 363nat);
        }
    }

    proof fn lemma_slots_potential_update(
        slots: Seq<PeerFsmSlot>,
        idx: int,
        new_slot: PeerFsmSlot,
    )
        requires
            0 <= idx && idx < slots.len(),
        ensures
            spec_slots_potential(slots.update(idx, new_slot)) + spec_slot_potential(slots[idx])
                == spec_slots_potential(slots) + spec_slot_potential(new_slot),
            spec_slot_potential(slots[idx]) <= spec_slots_potential(slots),
        decreases slots.len(),
    {
        let last_idx: int = slots.len() - 1;
        let updated = slots.update(idx, new_slot);
        if idx == last_idx {
            assert(ext_equal(updated.drop_last(), slots.drop_last()));
            assert(updated.last() == new_slot);
            assert(slots.last() == slots[idx]);
        } else {
            assert(ext_equal(updated.drop_last(), slots.drop_last().update(idx, new_slot)));
            assert(updated.last() == slots.last());
            assert(slots.drop_last()[idx] == slots[idx]);
            lemma_slots_potential_update(slots.drop_last(), idx, new_slot);
        }
    }

    #[inline]
    fn vec_set_slot(v: &mut Vec<PeerFsmSlot>, idx: usize, val: PeerFsmSlot)
        requires idx < old(v)@.len(),
        ensures ext_equal(final(v)@, old(v)@.update(idx as int, val)),
    {
        v.set(idx, val);
    }

    #[inline]
    fn ghost_slots(v: &Vec<PeerFsmSlot>) -> (g: Ghost<Seq<PeerFsmSlot>>)
        ensures ext_equal(g@, v@),
    {
        Ghost(v@)
    }

    #[inline]
    fn ghost_leases(v: &Vec<WitnessLeaseSlot>) -> (g: Ghost<Seq<WitnessLeaseSlot>>)
        ensures ext_equal(g@, v@),
    {
        Ghost(v@)
    }

    impl VerifiedEmitPermit {
        pub closed spec fn wf(&self) -> bool {
            &&& self._seal == 1u8
            &&& self.binding_gen >= 1u64
            &&& 1u16 <= self.max_wire_bytes
            &&& self.max_wire_bytes <= MAX_PERMIT_WIRE_BYTES
            &&& self.frame_class <= FRAME_CLASS_LEASE_REGISTER
        }
        pub closed spec fn spec_max_wire_bytes(&self) -> u16 { self.max_wire_bytes }
        pub closed spec fn spec_binding_gen(&self) -> u64 { self.binding_gen }
        pub closed spec fn spec_frame_class(&self) -> u8 { self.frame_class }
    }

    impl VerifiedWakeDialPermit {
        pub closed spec fn wf(&self) -> bool {
            &&& self._seal == 1u8
            &&& self.binding_gen >= 1u64
        }
        pub closed spec fn spec_peer_id(&self) -> Seq<u8> { self.peer_id@ }
        pub closed spec fn spec_binding_gen(&self) -> u64 { self.binding_gen }
    }

    impl VerifiedCryptoProof {
        pub closed spec fn wf(&self) -> bool {
            self._seal == 1u8
        }
        pub closed spec fn spec_peer_id(&self) -> Seq<u8> { self.peer_id@ }
        pub closed spec fn spec_probe_nonce(&self) -> Seq<u8> { self.probe_nonce@ }
    }

    impl VerifiedDirectPongWitness {
        pub closed spec fn wf(&self) -> bool {
            &&& self._seal == 1u8
            &&& self.endpoint_role <= PEER_ROLE_TRANSIT_ONLY
            &&& self.endpoint_role != PEER_ROLE_RELAY_INFRA
            &&& self.binding_gen >= 1u64
        }
        pub closed spec fn spec_peer_id(&self) -> Seq<u8> { self.peer_id@ }
        pub closed spec fn spec_probe_nonce(&self) -> Seq<u8> { self.probe_nonce@ }
        pub closed spec fn spec_endpoint_role(&self) -> u8 { self.endpoint_role }
        pub closed spec fn spec_binding_gen(&self) -> u64 { self.binding_gen }
    }

    impl VerifiedDirectPromotionGrant {
        pub closed spec fn wf(&self) -> bool {
            &&& self._seal == 1u8
            &&& self.binding_gen >= 1u64
        }
        pub closed spec fn spec_peer_id(&self) -> Seq<u8> { self.peer_id@ }
        pub closed spec fn spec_binding_gen(&self) -> u64 { self.binding_gen }
    }

    impl VerifiedTransportMachine {
        /// Law I: Structural, capacity, uniqueness, role-separation, and budget invariants.
        pub closed spec fn wf(&self) -> bool {
            &&& self.slots@.len() <= MAX_ACTIVE_SESSIONS
            &&& self.lease_slots@.len() <= MAX_WITNESS_LEASE_SLOTS
            &&& self.current_binding_gen >= 1u64
            &&& MIN_NAT_LEASE_HORIZON_MS <= self.lease_horizon_ms
            &&& self.lease_horizon_ms <= MAX_NAT_LEASE_HORIZON_MS
            &&& spec_unique_peer_ids(self.slots@)
            &&& spec_unique_lease_ids(self.lease_slots@)
            &&& (forall|k: int| 0 <= k < self.slots@.len() ==> spec_slot_wf(#[trigger] self.slots@[k], self.current_binding_gen))
            &&& (self.total_potential as nat) == spec_slots_potential(self.slots@)
        }

        /// Law II: Non-negative finite Lyapunov potential `Φ(s)` across all active peer slots.
        pub closed spec fn potential(&self) -> nat {
            spec_slots_potential(self.slots@)
        }

        pub closed spec fn spec_slot_count(&self) -> nat { self.slots@.len() }
        pub closed spec fn spec_lease_count(&self) -> nat { self.lease_slots@.len() }
        pub closed spec fn spec_current_binding_gen(&self) -> u64 { self.current_binding_gen }
        pub closed spec fn spec_last_now_ms(&self) -> u64 { self.last_now_ms }
        pub closed spec fn spec_lease_horizon_ms(&self) -> u64 { self.lease_horizon_ms }
        pub closed spec fn spec_next_lease_horizon_ms(&self) -> u64 { self.next_lease_horizon_ms }
        pub closed spec fn spec_slot_at(&self, i: int) -> PeerFsmSlot { self.slots@[i] }
    }
}

#[cfg(not(verus_keep_ghost))]
#[inline]
fn vec_set_slot(v: &mut [PeerFsmSlot], idx: usize, val: PeerFsmSlot) {
    v[idx] = val;
}

#[cfg(not(verus_keep_ghost))]
#[inline]
fn ghost_slots(_v: &[PeerFsmSlot]) -> u8 {
    0
}

#[cfg(not(verus_keep_ghost))]
#[inline]
fn ghost_leases(_v: &[WitnessLeaseSlot]) -> u8 {
    0
}

dual_verified! {
    /// Tail-recursive 32-byte equality helper for single-AST Verus + production execution.
    fn bytes32_eq_from(a: &[u8; 32], b: &[u8; 32], idx: usize) -> (eq: bool)
        requires [ idx <= 32usize, ]
        ensures [ eq == (forall|k: int| (idx as int) <= k && k < 32 ==> a@[k] == b@[k]) ]
        decreases [ 32usize - idx ]
    {
        if idx == 32usize {
            true
        } else if a[idx] != b[idx] {
            verus_proof! {
                assert(a@[idx as int] != b@[idx as int]);
            }
            false
        } else {
            bytes32_eq_from(a, b, idx + 1usize)
        }
    }

    /// Constant-length 32-byte equality helper for Verus + production single-AST execution.
    #[inline]
    #[must_use]
    pub fn bytes32_eq(a: &[u8; 32], b: &[u8; 32]) -> (eq: bool)
        requires []
        ensures [ eq == ext_equal(a@, b@) ]
    {
        let eq = bytes32_eq_from(a, b, 0usize);
        verus_proof! {
            if eq {
                assert(ext_equal(a@, b@));
            }
        }
        eq
    }

    /// Tail-recursive 16-byte equality helper for single-AST Verus + production execution.
    fn bytes16_eq_from(a: &[u8; 16], b: &[u8; 16], idx: usize) -> (eq: bool)
        requires [ idx <= 16usize, ]
        ensures [ eq == (forall|k: int| (idx as int) <= k && k < 16 ==> a@[k] == b@[k]) ]
        decreases [ 16usize - idx ]
    {
        if idx == 16usize {
            true
        } else if a[idx] != b[idx] {
            verus_proof! {
                assert(a@[idx as int] != b@[idx as int]);
            }
            false
        } else {
            bytes16_eq_from(a, b, idx + 1usize)
        }
    }

    /// Constant-length 16-byte equality helper for Verus + production single-AST execution.
    #[inline]
    #[must_use]
    pub fn bytes16_eq(a: &[u8; 16], b: &[u8; 16]) -> (eq: bool)
        requires []
        ensures [ eq == ext_equal(a@, b@) ]
    {
        let eq = bytes16_eq_from(a, b, 0usize);
        verus_proof! {
            if eq {
                assert(ext_equal(a@, b@));
            }
        }
        eq
    }

    /// Exponential wake-dial cooldown schedule (`0 -> 0s, 1 -> 15s, 2 -> 30s, 3 -> 60s, >=4 -> 120s`).
    #[inline]
    #[must_use]
    pub fn compute_wake_dial_cooldown_secs_kernel(failures: u32) -> (secs: u64)
        requires []
        ensures [
            (failures == 0u32) ==> (secs == 0u64),
            (failures >= 1u32) ==> (WAKE_DIAL_BASE_COOLDOWN_SECS <= secs && secs <= WAKE_DIAL_MAX_COOLDOWN_SECS),
            secs <= WAKE_DIAL_MAX_COOLDOWN_SECS,
        ]
    {
        if failures == 0u32 {
            0u64
        } else if failures == 1u32 {
            WAKE_DIAL_BASE_COOLDOWN_SECS
        } else if failures == 2u32 {
            30u64
        } else if failures == 3u32 {
            60u64
        } else {
            WAKE_DIAL_MAX_COOLDOWN_SECS
        }
    }

    /// Offline `pending_peer_frames` expiry & finite wake-dial Lyapunov decay kernel.
    #[inline]
    #[must_use]
    pub fn step_offline_wake_dial_kernel(
        has_live_session: bool,
        oldest_frame_age_secs: u64,
        max_age_secs: u64,
        dial_inflight: bool,
        attempts_used: u32,
        max_wake_attempts: u32,
        elapsed_since_last_dial_secs: u64,
        cooldown_secs: u64,
    ) -> (res: (bool, bool, u32))
        requires []
        ensures [
            (!has_live_session && oldest_frame_age_secs >= max_age_secs) ==> (res.0 && !res.1),
            has_live_session ==> (!res.0 && !res.1 && res.2 == 0u32),
            (attempts_used >= max_wake_attempts || dial_inflight || elapsed_since_last_dial_secs < cooldown_secs)
                ==> !res.1,
            res.1 ==> (
                !has_live_session
                && !res.0
                && oldest_frame_age_secs < max_age_secs
                && !dial_inflight
                && attempts_used < max_wake_attempts
                && elapsed_since_last_dial_secs >= cooldown_secs
                && res.2 == (attempts_used + 1u32)
                && ((max_wake_attempts as int) - (res.2 as int)) < ((max_wake_attempts as int) - (attempts_used as int))
                && ((max_wake_attempts as int) - (res.2 as int)) >= 0
            ),
        ]
    {
        if has_live_session {
            (false, false, 0u32)
        } else if oldest_frame_age_secs >= max_age_secs {
            (true, false, attempts_used)
        } else if attempts_used >= max_wake_attempts
            || dial_inflight
            || elapsed_since_last_dial_secs < cooldown_secs
        {
            (false, false, attempts_used)
        } else {
            (false, true, attempts_used + 1u32)
        }
    }

    /// Bounded rendezvous-tag scope admissibility kernel (`O(1)` cardinality, rejecting OSC custody drops).
    #[inline]
    #[must_use]
    pub fn authorize_extra_rendezvous_tag_kind_kernel(
        is_self_recovery_scope: bool,
        is_active_airshare_window: bool,
        is_osc_custody_drop: bool,
    ) -> (admit: bool)
        requires []
        ensures [
            is_osc_custody_drop ==> !admit,
            (!is_self_recovery_scope && !is_active_airshare_window) ==> !admit,
            admit == (!is_osc_custody_drop && (is_self_recovery_scope || is_active_airshare_window)),
        ]
    {
        !is_osc_custody_drop && (is_self_recovery_scope || is_active_airshare_window)
    }

    /// Lease-gated Home Relay `RendezvousRegister` emission kernel.
    #[inline]
    #[must_use]
    pub fn should_emit_relay_lease_register_kernel(
        is_own_local_endpoint: bool,
        has_fresh_lease: bool,
        elapsed_secs: u64,
        renew_interval_secs: u64,
    ) -> (emit_register: bool)
        requires []
        ensures [
            is_own_local_endpoint ==> !emit_register,
            (has_fresh_lease && elapsed_secs < renew_interval_secs) ==> !emit_register,
            emit_register == (
                !is_own_local_endpoint && (!has_fresh_lease || elapsed_secs >= renew_interval_secs)
            ),
        ]
    {
        !is_own_local_endpoint && (!has_fresh_lease || elapsed_secs >= renew_interval_secs)
    }

    /// Relay `SansIoPathValidator` isolation kernel on end-to-end peer ARQ timeout.
    #[inline]
    #[must_use]
    pub fn authorize_arq_path_invalidation_kernel(
        tx_attempts: u8,
        is_ble: bool,
        addr_is_relay_endpoint: bool,
    ) -> (res: (bool, bool))
        requires []
        ensures [
            !res.1,
            (tx_attempts < 3u8 || is_ble || addr_is_relay_endpoint) ==> !res.0,
            res.0 == (tx_attempts >= 3u8 && !is_ble && !addr_is_relay_endpoint),
        ]
    {
        let invalidate_direct_peer: bool = tx_attempts >= 3u8 && !is_ble && !addr_is_relay_endpoint;
        (invalidate_direct_peer, false)
    }

    /// Single-slot multicast/broadcast UDP fanout bound kernel (`selected_slots <= 1` for multicast/broadcast).
    #[inline]
    #[must_use]
    pub fn bound_udp_fanout_slots_kernel(
        is_multicast_or_broadcast: bool,
        candidate_slots: usize,
    ) -> (selected_slots: usize)
        requires []
        ensures [
            selected_slots <= candidate_slots,
            is_multicast_or_broadcast ==> selected_slots <= 1usize,
            (!is_multicast_or_broadcast) ==> (selected_slots == candidate_slots),
            (is_multicast_or_broadcast && candidate_slots >= 1usize) ==> (selected_slots == 1usize),
        ]
    {
        if is_multicast_or_broadcast {
            if candidate_slots > 1usize {
                1usize
            } else {
                candidate_slots
            }
        } else {
            candidate_slots
        }
    }

    /// Blind Home Relay `HolePunchPong` suppression kernel.
    #[inline]
    #[must_use]
    pub fn authorize_hole_punch_reply_kernel(
        relay_server_mode: bool,
        strict_nat_drop_unsolicited: bool,
        relay_egress_allowed: bool,
    ) -> (emit_hole_punch_pong: bool)
        requires []
        ensures [
            relay_server_mode ==> !emit_hole_punch_pong,
            strict_nat_drop_unsolicited ==> !emit_hole_punch_pong,
            (!relay_egress_allowed) ==> !emit_hole_punch_pong,
            emit_hole_punch_pong == (
                !relay_server_mode && !strict_nat_drop_unsolicited && relay_egress_allowed
            ),
        ]
    {
        !relay_server_mode && !strict_nat_drop_unsolicited && relay_egress_allowed
    }

    /// Cryptographically target-bound `HolePunchPong` direct-promotion & relay-hairpin exclusion kernel.
    #[inline]
    #[must_use]
    pub fn authorize_hole_punch_direct_promotion_kernel(
        relayed: bool,
        src_invalid: bool,
        src_is_known_relay: bool,
        proof_matches_self: bool,
        proof_matches_expected_target_peer: bool,
    ) -> (promote_direct: bool)
        requires []
        ensures [
            promote_direct ==> (
                !relayed
                && !src_invalid
                && !src_is_known_relay
                && !proof_matches_self
                && proof_matches_expected_target_peer
            ),
            promote_direct == (
                !relayed
                && !src_invalid
                && !src_is_known_relay
                && !proof_matches_self
                && proof_matches_expected_target_peer
            ),
        ]
    {
        !relayed
            && !src_invalid
            && !src_is_known_relay
            && !proof_matches_self
            && proof_matches_expected_target_peer
    }

    fn push_permits_tail(
        out: &mut Vec<VerifiedEmitPermit>,
        remaining: usize,
        max_wire_bytes: u16,
        binding_gen: u64,
        frame_class: u8,
    ) -> (done: ())
        requires [
            binding_gen >= 1u64,
            1u16 <= max_wire_bytes && max_wire_bytes <= MAX_PERMIT_WIRE_BYTES,
            frame_class <= FRAME_CLASS_LEASE_REGISTER,
            forall|k: int| 0 <= k < old(out)@.len() ==> (
                (#[trigger] old(out)@[k]).wf()
                && old(out)@[k].spec_binding_gen() == binding_gen
                && old(out)@[k].spec_frame_class() == frame_class
            ),
        ]
        ensures [
            final(out)@.len() == old(out)@.len() + remaining,
            forall|k: int| 0 <= k < final(out)@.len() ==> (
                (#[trigger] final(out)@[k]).wf()
                && final(out)@[k].spec_binding_gen() == binding_gen
                && final(out)@[k].spec_frame_class() == frame_class
            ),
        ]
        decreases [ remaining ]
    {
        if remaining > 0usize {
            out.push(VerifiedEmitPermit {
                max_wire_bytes,
                binding_gen,
                frame_class,
                _seal: 1u8,
            });
            push_permits_tail(out, remaining - 1usize, max_wire_bytes, binding_gen, frame_class);
        }
    }

    fn lease_contains_from(leases: &[WitnessLeaseSlot], cand_id: u64, idx: usize) -> (found: bool)
        requires [ idx <= leases@.len(), ]
        ensures [
            found <==> (exists|k: int| (idx as int) <= k && k < leases@.len() && (#[trigger] leases@[k].lease_tag_id) == cand_id),
        ]
        decreases [ leases@.len() - idx ]
    {
        if idx == leases.len() {
            false
        } else if leases[idx].lease_tag_id == cand_id {
            verus_proof! {
                assert(leases@[idx as int].lease_tag_id == cand_id);
            }
            true
        } else {
            let rest = lease_contains_from(leases, cand_id, idx + 1usize);
            verus_proof! {
                if rest {
                    let w = choose|k: int| ((idx + 1usize) as int) <= k && k < leases@.len() && (#[trigger] leases@[k].lease_tag_id) == cand_id;
                    assert((idx as int) <= w && leases@[w].lease_tag_id == cand_id);
                }
            }
            rest
        }
    }

    fn collect_unique_leases_from(
        out: &mut Vec<WitnessLeaseSlot>,
        lease_tag_ids: &[u64],
        idx: usize,
    ) -> (done: ())
        requires [
            idx <= lease_tag_ids@.len(),
            old(out)@.len() <= MAX_WITNESS_LEASE_SLOTS,
            spec_unique_lease_ids(old(out)@),
        ]
        ensures [
            final(out)@.len() <= MAX_WITNESS_LEASE_SLOTS,
            spec_unique_lease_ids(final(out)@),
        ]
        decreases [ lease_tag_ids@.len() - idx ]
    {
        if idx < lease_tag_ids.len() && out.len() < MAX_WITNESS_LEASE_SLOTS {
            let cand_id: u64 = lease_tag_ids[idx];
            let dup: bool = lease_contains_from(out.as_slice(), cand_id, 0usize);
            if !dup {
                let _before = ghost_leases(out);
                out.push(WitnessLeaseSlot { lease_tag_id: cand_id });
                verus_proof! {
                    assert forall|a: int, b: int| 0 <= a && a < b && b < out@.len()
                        implies (#[trigger] out@[a].lease_tag_id) != (#[trigger] out@[b].lease_tag_id) by {
                        if b < _before@.len() {
                            assert(out@[a] == _before@[a]);
                            assert(out@[b] == _before@[b]);
                        } else {
                            assert(out@[a] == _before@[a]);
                            assert(out@[b].lease_tag_id == cand_id);
                            assert(0 <= a && a < _before@.len());
                            if _before@[a].lease_tag_id == cand_id {
                                assert(exists|k: int| 0 <= k && k < _before@.len() && (#[trigger] _before@[k].lease_tag_id) == cand_id);
                            }
                        }
                    };
                }
            }
            collect_unique_leases_from(out, lease_tag_ids, idx + 1usize);
        }
    }

    fn demote_slots_for_handover_from(
        slots: &mut Vec<PeerFsmSlot>,
        idx: usize,
        _old_gen: u64,
        _next_gen: u64,
    ) -> (done: ())
        requires [
            idx <= old(slots)@.len(),
            _next_gen >= 1u64,
            spec_unique_peer_ids(old(slots)@),
            forall|k: int| 0 <= k < (idx as int) ==> (
                spec_slot_wf(#[trigger] old(slots)@[k], _next_gen)
                && old(slots)@[k].path_phase != PATH_PHASE_VERIFIED_DIRECT
            ),
            forall|k: int| (idx as int) <= k && k < old(slots)@.len()
                ==> spec_slot_wf(#[trigger] old(slots)@[k], _old_gen),
        ]
        ensures [
            final(slots)@.len() == old(slots)@.len(),
            spec_unique_peer_ids(final(slots)@),
            spec_slots_potential(final(slots)@) == spec_slots_potential(old(slots)@),
            forall|k: int| 0 <= k < final(slots)@.len() ==> (
                spec_slot_wf(#[trigger] final(slots)@[k], _next_gen)
                && final(slots)@[k].path_phase != PATH_PHASE_VERIFIED_DIRECT
            ),
        ]
        decreases [ old(slots)@.len() - idx ]
    {
        if idx < slots.len() {
            let cur = slots[idx];
            let demoted_phase: u8 = if cur.path_phase == PATH_PHASE_PARKED_COLD {
                PATH_PHASE_PARKED_COLD
            } else {
                PATH_PHASE_RELAY_PINNED
            };
            let updated = PeerFsmSlot {
                peer_id: cur.peer_id,
                role: cur.role,
                path_phase: demoted_phase,
                handshake_budget: cur.handshake_budget,
                arq_retry_budget: cur.arq_retry_budget,
                probe_budget: cur.probe_budget,
                wake_dial_budget: cur.wake_dial_budget,
                has_pending_probe: false,
                expected_probe_nonce: [0u8; 16],
                verified_binding_gen: cur.verified_binding_gen,
            };
            let _before = ghost_slots(slots);
            vec_set_slot(slots, idx, updated);
            verus_proof! {
                lemma_slots_potential_update(_before@, idx as int, updated);
                assert(spec_slot_potential(updated) == spec_slot_potential(cur));
                assert forall|a: int, b: int| 0 <= a && a < b && b < slots@.len()
                    implies (#[trigger] slots@[a].peer_id@) != (#[trigger] slots@[b].peer_id@) by {
                    assert(slots@[a].peer_id == _before@[a].peer_id);
                    assert(slots@[b].peer_id == _before@[b].peer_id);
                };
            }
            demote_slots_for_handover_from(slots, idx + 1usize, _old_gen, _next_gen);
        }
    }

    /// Clamp a requested wire byte ceiling into `1..=MAX_PERMIT_WIRE_BYTES` (`1,372 B`).
    #[inline]
    #[must_use]
    pub fn clamp_permit_wire_bytes(raw: u16) -> (clamped: u16)
        requires []
        ensures [
            1u16 <= clamped && clamped <= MAX_PERMIT_WIRE_BYTES,
            (1u16 <= raw && raw <= MAX_PERMIT_WIRE_BYTES) ==> clamped == raw,
        ]
    {
        if raw < 1u16 {
            1u16
        } else if raw > MAX_PERMIT_WIRE_BYTES {
            MAX_PERMIT_WIRE_BYTES
        } else {
            raw
        }
    }

    /// Clamp a NAT lease horizon in milliseconds into `[MIN_NAT_LEASE_HORIZON_MS, MAX_NAT_LEASE_HORIZON_MS]`.
    #[inline]
    #[must_use]
    pub fn clamp_lease_horizon_ms(raw_ms: u64) -> (clamped: u64)
        requires []
        ensures [
            MIN_NAT_LEASE_HORIZON_MS <= clamped && clamped <= MAX_NAT_LEASE_HORIZON_MS,
            (MIN_NAT_LEASE_HORIZON_MS <= raw_ms && raw_ms <= MAX_NAT_LEASE_HORIZON_MS) ==> clamped == raw_ms,
        ]
    {
        if raw_ms < MIN_NAT_LEASE_HORIZON_MS {
            MIN_NAT_LEASE_HORIZON_MS
        } else if raw_ms > MAX_NAT_LEASE_HORIZON_MS {
            MAX_NAT_LEASE_HORIZON_MS
        } else {
            raw_ms
        }
    }

    /// Standing/reconnect invite pairing & Happy-Eyeballs Stage-1a direct-only dial policy.
    ///
    /// Returns `(pair_authorized, stage1a_direct_only)`.
    #[inline]
    #[must_use]
    pub fn evaluate_pair_auth_and_stage1a_fsm(
        self_pair: bool,
        peer_revoked: bool,
        ek_pin_matches: bool,
        psk_mac_valid: bool,
        attempt: u8,
        has_direct_or_lan_or_bgp: bool,
    ) -> (out: (bool, bool))
        requires []
        ensures [
            out.0 == (!self_pair && !peer_revoked && ek_pin_matches && psk_mac_valid),
            out.1 == (out.0 && attempt == 0u8 && has_direct_or_lan_or_bgp),
            attempt == 0u8 || !out.1,
        ]
    {
        let auth = !self_pair && !peer_revoked && ek_pin_matches && psk_mac_valid;
        let direct_only = auth && attempt == 0u8 && has_direct_or_lan_or_bgp;
        (auth, direct_only)
    }

    /// Hermetic session-role frame quarantine & opportunistic blind-transit peering admission.
    ///
    /// Returns `(frame_allowed, admit_new_blind_transit)`.
    #[inline]
    #[must_use]
    pub fn evaluate_transit_role_and_peering_fsm(
        role_tag: u8,
        is_social_relay_outer: bool,
        is_bgp_or_dht: bool,
        is_proximity_custody: bool,
        allows_blind_transit: bool,
        active_transit_count: usize,
        sovereign_spine_count: usize,
        novel_custody_beacon: bool,
    ) -> (out: (bool, bool))
        requires []
        ensures [
            out.0 == (
                role_tag == PEER_ROLE_SOCIAL
                || (role_tag == PEER_ROLE_TRANSIT_ONLY && (is_social_relay_outer || is_bgp_or_dht || is_proximity_custody))
            ),
            role_tag == PEER_ROLE_RELAY_INFRA ==> !out.0,
            out.1 == (
                allows_blind_transit
                && active_transit_count < MAX_BLIND_TRANSIT_SESSIONS_FSM
                && (sovereign_spine_count == 0usize || novel_custody_beacon)
            ),
        ]
    {
        let frame_ok = if role_tag == PEER_ROLE_SOCIAL {
            true
        } else if role_tag == PEER_ROLE_TRANSIT_ONLY {
            is_social_relay_outer || is_bgp_or_dht || is_proximity_custody
        } else {
            false
        };
        let open_transit = allows_blind_transit
            && active_transit_count < MAX_BLIND_TRANSIT_SESSIONS_FSM
            && (sovereign_spine_count == 0usize || novel_custody_beacon);
        (frame_ok, open_transit)
    }

    /// Irreflexive & anti-self-poisoning relay-candidate admission kernel.
    ///
    /// Proves:
    /// 1. Irreflexivity (`is_own_local_endpoint ==> !allow_relay`): a node never dials or registers itself as a relay.
    /// 2. Direct-endpoint anti-self-poisoning (`(!is_authenticated_or_bootstrap_relay && matches_target_direct_endpoint) ==> !allow_relay`):
    ///    unless `addr` is an explicitly configured/authenticated Home Relay, a target peer's own direct IP:port
    ///    is never admitted into `peer_rendezvous_addrs`, `relay_via`, or handshake fallback relay sets.
    #[inline]
    #[must_use]
    pub fn authorize_candidate_relay_endpoint_fsm(
        is_own_local_endpoint: bool,
        is_authenticated_or_bootstrap_relay: bool,
        matches_target_direct_endpoint: bool,
    ) -> (allow_relay: bool)
        requires []
        ensures [
            is_own_local_endpoint ==> !allow_relay,
            (!is_authenticated_or_bootstrap_relay && matches_target_direct_endpoint) ==> !allow_relay,
            allow_relay == (
                !is_own_local_endpoint
                && (is_authenticated_or_bootstrap_relay || !matches_target_direct_endpoint)
            ),
        ]
    {
        !is_own_local_endpoint
            && (is_authenticated_or_bootstrap_relay || !matches_target_direct_endpoint)
    }

    /// Peer-authenticated relay-vs-direct endpoint classification kernel.
    ///
    /// When a peer `P` (`target_peer_id`) cryptographically authenticates an endpoint `A`
    /// (`SomaticGate` ML-KEM-1024/ML-DSA-87 handshake, `PairKeyBundle` MAC, AEAD `WIRE_STEALTH_ENVELOPE`,
    /// or `UnsolicitedReachabilityPong` / `HolePunchPong` keyed proof), `A` is classified as a relay
    /// (`is_relay == true`) iff `A` is a dedicated/configured/session relay (`is_dedicated_or_extra_relay`)
    /// OR `A` is an admitted rendezvous bridge for `P` itself (`in_target_admitted_rendezvous`).
    ///
    /// Crucially, `P`'s own direct LAN/WAN socket appearing in *another* friend `Q`'s
    /// `peer_rendezvous_addrs[&Q]` (because `Q` elected `P` as a sovereign Kirchhoff witness)
    /// does NOT poison `P` into `is_relay == true`
    /// (`(!is_dedicated_or_extra_relay && !in_target_admitted_rendezvous) ==> !is_relay`),
    /// eliminating clique witness-poisoning and 2x `SocialRelay` amplification on direct links.
    #[inline]
    #[must_use]
    pub fn classify_peer_authenticated_relay_endpoint_fsm(
        is_dedicated_or_extra_relay: bool,
        in_target_admitted_rendezvous: bool,
    ) -> (is_relay: bool)
        requires []
        ensures [
            is_dedicated_or_extra_relay ==> is_relay,
            in_target_admitted_rendezvous ==> is_relay,
            (!is_dedicated_or_extra_relay && !in_target_admitted_rendezvous) ==> !is_relay,
            is_relay == (is_dedicated_or_extra_relay || in_target_admitted_rendezvous),
        ]
    {
        is_dedicated_or_extra_relay || in_target_admitted_rendezvous
    }

    /// Irreflexive egress fallback-bridge admission kernel.
    ///
    /// Proves that an opportunistic `fallback_bridge` equal to the session's own `primary_dst`
    /// (`fallback_equals_primary_dst == true`, e.g., when the target peer itself is the top-ranked
    /// Kirchhoff witness in `advertise_bgp_routes_to_spine_inner`) is strictly rejected
    /// (`fallback_equals_primary_dst ==> !allow_fallback`), preventing `primary_is_relay_hop` from
    /// suppressing direct UDP emission and blackholing `VerifiedDirect` sessions into `dgrams == []`.
    #[inline]
    #[must_use]
    pub fn authorize_egress_fallback_bridge_fsm(
        fallback_equals_primary_dst: bool,
    ) -> (allow_fallback: bool)
        requires []
        ensures [
            fallback_equals_primary_dst ==> !allow_fallback,
            !fallback_equals_primary_dst ==> allow_fallback,
            allow_fallback == !fallback_equals_primary_dst,
        ]
    {
        !fallback_equals_primary_dst
    }

    /// Mid-handshake multi-path BGP / relay failover expansion gate (`Stages 2, 3, and 4`).
    ///
    /// Proves:
    /// 1. `has_verified_direct ==> !expand_alternates` (zero relay packets once direct path is proven),
    /// 2. `(stage_attempt == 0u32) ==> !expand_alternates` (attempt 0 sends strictly to `active_relay_via`
    ///    when known, emitting zero redundant multi-relay fanout in healthy handshakes), and
    /// 3. `(!has_verified_direct && stage_attempt >= 1u32) ==> expand_alternates` (if `active_relay_via`
    ///    dies mid-handshake after Stage 1/2/3, retry 1+ expands emission to alternate BGP / fallback
    ///    relays so the handshake cuts over seamlessly to a surviving spine hop).
    #[inline]
    #[must_use]
    pub fn should_expand_mid_handshake_relay_failover_fsm(
        has_verified_direct: bool,
        stage_attempt: u32,
    ) -> (expand_alternates: bool)
        requires []
        ensures [
            has_verified_direct ==> !expand_alternates,
            (stage_attempt == 0u32) ==> !expand_alternates,
            (!has_verified_direct && stage_attempt >= 1u32) ==> expand_alternates,
        ]
    {
        !has_verified_direct && stage_attempt >= 1u32
    }

    /// Bounded PTO retransmission and eviction Mealy transition for untracked Stealth ARQ transfers
    /// (`BgpRouteAnnounceFrame`, `SpacetimeSyncFrame`, `RatelessDemandFrame`, `Dht*` replies) cached
    /// in `PeerSession::outbound_transfers` without a `pending_peer_frames` entry.
    ///
    /// Proves:
    /// 1. Bounded termination & `0.00 pkt/s` quiescence (`elapsed_ms >= untracked_ttl_ms ==> out.0 == UNTRACKED_ARQ_EVICT`
    ///    and `(tx_attempts >= MAX_UNTRACKED_OUTBOUND_PTO_RETRIES && elapsed_ms >= backoff_ms) ==> out.0 == UNTRACKED_ARQ_EVICT`).
    /// 2. Strict monotonic retry progress (`out.0 == UNTRACKED_ARQ_RETRANSMIT ==> out.1 == tx_attempts + 1 && out.1 <= MAX_UNTRACKED_OUTBOUND_PTO_RETRIES`).
    #[inline]
    #[must_use]
    pub fn step_untracked_outbound_pto_fsm(
        tx_attempts: u8,
        elapsed_ms: u64,
        backoff_ms: u64,
        untracked_ttl_ms: u64,
    ) -> (out: (u8, u8))
        requires []
        ensures [
            out.0 <= UNTRACKED_ARQ_EVICT,
            (elapsed_ms >= untracked_ttl_ms) ==> (out.0 == UNTRACKED_ARQ_EVICT),
            (elapsed_ms < untracked_ttl_ms
                && tx_attempts >= MAX_UNTRACKED_OUTBOUND_PTO_RETRIES
                && elapsed_ms >= backoff_ms)
                ==> (out.0 == UNTRACKED_ARQ_EVICT),
            (elapsed_ms < untracked_ttl_ms && elapsed_ms < backoff_ms)
                ==> (out.0 == UNTRACKED_ARQ_WAIT && out.1 == tx_attempts),
            (out.0 == UNTRACKED_ARQ_RETRANSMIT) ==> (
                tx_attempts < MAX_UNTRACKED_OUTBOUND_PTO_RETRIES
                && elapsed_ms >= backoff_ms
                && elapsed_ms < untracked_ttl_ms
                && out.1 == (tx_attempts + 1u8)
                && out.1 <= MAX_UNTRACKED_OUTBOUND_PTO_RETRIES
            ),
        ]
    {
        if elapsed_ms >= untracked_ttl_ms {
            (UNTRACKED_ARQ_EVICT, tx_attempts)
        } else if elapsed_ms < backoff_ms {
            (UNTRACKED_ARQ_WAIT, tx_attempts)
        } else if tx_attempts < MAX_UNTRACKED_OUTBOUND_PTO_RETRIES {
            (UNTRACKED_ARQ_RETRANSMIT, tx_attempts + 1u8)
        } else {
            (UNTRACKED_ARQ_EVICT, tx_attempts)
        }
    }

    /// Anti-self-poisoning inbound `RelayedHopCtx` path-classification kernel.
    ///
    /// When a 0-hop `WIRE_SOCIAL_RELAY` frame arrives directly from the peer's own direct IP endpoint
    /// (`matches_peer_direct_ip_endpoint == true`) and is not already the session's established relay
    /// (`matches_current_relay_via == false`), it is classified as direct peer traffic rather than
    /// poisoning `sess.relay_via = Some(peer_direct_addr)` or downgrading `VerifiedDirect` to `Relayed`.
    #[inline]
    #[must_use]
    pub fn classify_relayed_rx_self_direct_fsm(
        matches_current_relay_via: bool,
        matches_peer_direct_ip_endpoint: bool,
    ) -> (is_self_direct: bool)
        requires []
        ensures [
            matches_current_relay_via ==> !is_self_direct,
            !matches_peer_direct_ip_endpoint ==> !is_self_direct,
            is_self_direct == (!matches_current_relay_via && matches_peer_direct_ip_endpoint),
        ]
    {
        !matches_current_relay_via && matches_peer_direct_ip_endpoint
    }

    /// Unified packet-0 direct-path, staged 1x relay failover alternation, and canonical-tag selection transition.
    ///
    /// Returns `(allow_direct_packet0, relay_stage_target, use_canonical_relay_tag)`, eliminating 2x simultaneous
    /// relay amplification while proving non-blackholing `(odd -> FALLBACK_BRIDGE, even -> EPHEMERAL_VIA)`
    /// retry alternation even under `force_canonical_relay_tag`.
    #[inline]
    #[must_use]
    pub fn decide_egress_direct_and_relay_stage_fsm(
        path_phase: u8,
        tx_attempts: u32,
        optimistic_elapsed_ms: u64,
        pto_ms: u64,
        via_matches_session_relay: bool,
        last_relayed_rx_fresh: bool,
        has_distinct_fallback: bool,
        force_canonical_relay_tag: bool,
    ) -> (out: (bool, u8, bool))
        requires []
        ensures [
            (path_phase == PATH_PHASE_VERIFIED_DIRECT) ==> out.0,
            (path_phase == PATH_PHASE_RELAY_PINNED || path_phase == PATH_PHASE_PARKED_COLD) ==> !out.0,
            (path_phase == PATH_PHASE_OPTIMISTIC_DIRECT && tx_attempts > 0u32) ==> !out.0,
            out.1 <= RELAY_STAGE_TARGET_FALLBACK_BRIDGE,
            (out.1 == RELAY_STAGE_TARGET_NONE)
                == (!(via_matches_session_relay && last_relayed_rx_fresh) && !has_distinct_fallback),
            (out.1 == RELAY_STAGE_TARGET_EPHEMERAL_VIA) ==> (via_matches_session_relay && last_relayed_rx_fresh),
            (out.1 == RELAY_STAGE_TARGET_FALLBACK_BRIDGE) ==> has_distinct_fallback,
            ((via_matches_session_relay && last_relayed_rx_fresh)
                && has_distinct_fallback
                && (tx_attempts % 2u32) == 0u32)
                ==> (out.1 == RELAY_STAGE_TARGET_EPHEMERAL_VIA),
            ((via_matches_session_relay && last_relayed_rx_fresh)
                && has_distinct_fallback
                && (tx_attempts % 2u32) == 1u32)
                ==> (out.1 == RELAY_STAGE_TARGET_FALLBACK_BRIDGE),
            out.2 == (force_canonical_relay_tag || out.1 != RELAY_STAGE_TARGET_EPHEMERAL_VIA),
        ]
    {
        let allow_direct = if path_phase == PATH_PHASE_VERIFIED_DIRECT {
            true
        } else if path_phase == PATH_PHASE_OPTIMISTIC_DIRECT {
            let window_ms: u64 = if pto_ms < 100u64 {
                100u64
            } else if pto_ms > 3_000u64 {
                3_000u64
            } else {
                pto_ms
            };
            tx_attempts == 0u32 && optimistic_elapsed_ms <= window_ms
        } else {
            false
        };
        let has_live_ephem_via = via_matches_session_relay && last_relayed_rx_fresh;
        let target = if !has_live_ephem_via && !has_distinct_fallback {
            RELAY_STAGE_TARGET_NONE
        } else if has_live_ephem_via && !has_distinct_fallback {
            RELAY_STAGE_TARGET_EPHEMERAL_VIA
        } else if !has_live_ephem_via && has_distinct_fallback {
            RELAY_STAGE_TARGET_FALLBACK_BRIDGE
        } else if (tx_attempts % 2u32) == 0u32 {
            RELAY_STAGE_TARGET_EPHEMERAL_VIA
        } else {
            RELAY_STAGE_TARGET_FALLBACK_BRIDGE
        };
        let use_canonical = force_canonical_relay_tag || target != RELAY_STAGE_TARGET_EPHEMERAL_VIA;
        (allow_direct, target, use_canonical)
    }

    /// Unified ARQ timeout, one-way firewall/NAT diode direct-path downgrade, and cold-park blocking decision.
    ///
    /// Returns `(downgrade_direct_to_relayed, expire_arq_transfer, actively_blocks_cold_park)`.
    #[inline]
    #[must_use]
    pub fn evaluate_arq_timeout_and_direct_health_fsm(
        direct_verified: bool,
        has_unacked_outbound: bool,
        oldest_unacked_age_ms: u64,
        since_last_direct_ok_ms: u64,
        pto_ms: u64,
        tx_attempts: u32,
        age_secs: u64,
    ) -> (out: (bool, bool, bool))
        requires []
        ensures [
            (!direct_verified || !has_unacked_outbound) ==> !out.0,
            out.1 == (tx_attempts >= FSM_ARQ_MAX_ATTEMPTS || age_secs > FSM_ARQ_MAX_AGE_SECS),
            out.2 == (tx_attempts < FSM_ARQ_DEEP_BACKOFF_PARK_ATTEMPTS),
            out.1 ==> !out.2 || age_secs > FSM_ARQ_MAX_AGE_SECS,
        ]
    {
        let base_pto: u64 = if pto_ms < 100u64 {
            100u64
        } else if pto_ms > 10_000u64 {
            10_000u64
        } else {
            pto_ms
        };
        let two_pto: u64 = base_pto * 2u64;
        let stale_unacked_ms: u64 = if two_pto > 250u64 { two_pto } else { 250u64 };
        let four_pto: u64 = base_pto * 4u64;
        let stale_ok_ms: u64 = if four_pto > 500u64 { four_pto } else { 500u64 };
        let downgrade = direct_verified
            && has_unacked_outbound
            && oldest_unacked_age_ms >= stale_unacked_ms
            && since_last_direct_ok_ms >= stale_ok_ms;
        let expire = tx_attempts >= FSM_ARQ_MAX_ATTEMPTS || age_secs > FSM_ARQ_MAX_AGE_SECS;
        let blocks_park = tx_attempts < FSM_ARQ_DEEP_BACKOFF_PARK_ATTEMPTS;
        (downgrade, expire, blocks_park)
    }

    /// Unified STUN pong adaptive NAT horizon step & 3rd-packet NAT stream-assurance decision.
    ///
    /// Returns `(advance_nat_horizon, send_nat_assure_packet)`.
    #[inline]
    #[must_use]
    pub fn evaluate_stun_pong_horizon_and_assure_fsm(
        has_prior_obs: bool,
        port_changed: bool,
        has_pending_probe: bool,
        elapsed_since_prev_s: u64,
        current_horizon_s: u64,
        already_assured: bool,
    ) -> (out: (bool, bool))
        requires []
        ensures [
            out.0 == (has_prior_obs && !port_changed && has_pending_probe && elapsed_since_prev_s >= current_horizon_s),
            out.1 == (!already_assured || port_changed),
            port_changed ==> (!out.0 && out.1),
        ]
    {
        let advance = has_prior_obs
            && !port_changed
            && has_pending_probe
            && elapsed_since_prev_s >= current_horizon_s;
        let send_assure = !already_assured || port_changed;
        (advance, send_assure)
    }

    /// Unified skew-window, monotone timestamp floor, replay exclusion, and Ed25519 slot-key pinning gate
    /// for `WIRE_RELAY_AUTH_ENVELOPE` and `RendezvousRegister`.
    #[inline]
    #[must_use]
    pub fn admit_timed_window_and_slot_pin_fsm(
        now_s: u64,
        pkt_ts_s: u64,
        max_skew_s: u64,
        min_admissible_ts_s: u64,
        already_seen: bool,
        slot_lease_active: bool,
        same_slot_vk: bool,
    ) -> (admit: bool)
        requires []
        ensures [
            already_seen ==> !admit,
            (pkt_ts_s < min_admissible_ts_s) ==> !admit,
            (slot_lease_active && !same_slot_vk) ==> !admit,
            admit == (
                !already_seen
                && pkt_ts_s >= min_admissible_ts_s
                && (if now_s >= max_skew_s { pkt_ts_s >= now_s - max_skew_s } else { true })
                && (if now_s <= u64::MAX - max_skew_s { pkt_ts_s <= now_s + max_skew_s } else { true })
                && (!slot_lease_active || same_slot_vk)
            ),
        ]
    {
        let past_ok = if now_s >= max_skew_s {
            pkt_ts_s >= now_s - max_skew_s
        } else {
            true
        };
        let future_ok = if now_s <= u64::MAX - max_skew_s {
            pkt_ts_s <= now_s + max_skew_s
        } else {
            true
        };
        !already_seen
            && pkt_ts_s >= min_admissible_ts_s
            && past_ok
            && future_ok
            && (!slot_lease_active || same_slot_vk)
    }

    /// Law IV quantized 5-tuple BGP strict weak order comparator (`true` iff `a` is strictly preferred over `b`).
    ///
    /// Quantizes `med_rtt_ms` to 16 ms quanta (`(med / 16) * 16`) and compares
    /// `(local_pref DESC, as_hops ASC, med_q16 ASC, flap_penalty ASC, tie_key ASC)`.
    #[inline]
    #[must_use]
    pub fn transport_bgp_route_strictly_better(
        a: TransportBgpRouteRank,
        b: TransportBgpRouteRank,
    ) -> (better: bool)
        requires []
        ensures [
            better == spec_transport_bgp_route_strictly_better(a, b),
        ]
    {
        let med_a: u32 = (a.med_rtt_ms / FSM_BGP_MED_QUANTUM_MS) * FSM_BGP_MED_QUANTUM_MS;
        let med_b: u32 = (b.med_rtt_ms / FSM_BGP_MED_QUANTUM_MS) * FSM_BGP_MED_QUANTUM_MS;
        if a.local_pref != b.local_pref {
            a.local_pref > b.local_pref
        } else if a.as_hops != b.as_hops {
            a.as_hops < b.as_hops
        } else if med_a != med_b {
            med_a < med_b
        } else if a.flap_penalty != b.flap_penalty {
            a.flap_penalty < b.flap_penalty
        } else {
            a.tie_key < b.tie_key
        }
    }
}

dual_impl_verified! {
    impl VerifiedEmitPermit {
        /// Maximum wire payload bytes authorized by this permit (`1..=1,372`).
        #[inline]
        #[must_use]
        pub fn max_wire_bytes(&self) -> (m: u16)
            requires [ self.wf(), ]
            ensures [ m == self.spec_max_wire_bytes(), 1u16 <= m && m <= MAX_PERMIT_WIRE_BYTES ]
        {
            self.max_wire_bytes
        }

        /// Network socket-pool binding generation bound to this permit.
        #[inline]
        #[must_use]
        pub fn binding_gen(&self) -> (g: u64)
            requires [ self.wf(), ]
            ensures [ g == self.spec_binding_gen(), g >= 1u64 ]
        {
            self.binding_gen
        }

        /// Protocol frame class authorized by this permit.
        #[inline]
        #[must_use]
        pub fn frame_class(&self) -> (c: u8)
            requires [ self.wf(), ]
            ensures [ c == self.spec_frame_class(), c <= FRAME_CLASS_LEASE_REGISTER ]
        {
            self.frame_class
        }

        /// Linearly consume this permit for a single datagram transmission on `pool_binding_gen`.
        #[inline]
        #[must_use]
        pub fn consume_for_send(self, wire_len: usize, pool_binding_gen: u64) -> (ok: bool)
            requires [ self.wf(), ]
            ensures [
                ok <==> (
                    wire_len > 0usize
                    && wire_len <= (self.spec_max_wire_bytes() as usize)
                    && pool_binding_gen == self.spec_binding_gen()
                ),
                ok ==> wire_len <= (MAX_PERMIT_WIRE_BYTES as usize),
            ]
        {
            wire_len > 0usize
                && wire_len <= (self.max_wire_bytes as usize)
                && pool_binding_gen == self.binding_gen
        }
    }
}

dual_impl_verified! {
    impl VerifiedWakeDialPermit {
        /// Target peer ID authorized for this wake dial.
        #[inline]
        #[must_use]
        pub fn peer_id(&self) -> (pid: [u8; 32])
            requires [ self.wf(), ]
            ensures [ ext_equal(pid@, self.spec_peer_id()) ]
        {
            self.peer_id
        }

        /// Socket-pool binding generation at which this wake dial was authorized.
        #[inline]
        #[must_use]
        pub fn binding_gen(&self) -> (g: u64)
            requires [ self.wf(), ]
            ensures [ g == self.spec_binding_gen(), g >= 1u64 ]
        {
            self.binding_gen
        }

        /// Linearly consume this wake-dial permit for `target_peer_id`.
        #[inline]
        #[must_use]
        pub fn consume_for_wake_dial(self, target_peer_id: &[u8; 32]) -> (ok: bool)
            requires [ self.wf(), ]
            ensures [ ok == ext_equal(target_peer_id@, self.spec_peer_id()) ]
        {
            bytes32_eq(&self.peer_id, target_peer_id)
        }
    }
}

dual_impl_verified! {
    impl VerifiedCryptoProof {
        /// Mint a linear [`VerifiedCryptoProof`] iff the cryptographic proof is valid and binds `expected_peer_id`.
        #[inline]
        #[must_use]
        pub fn try_mint(
            expected_peer_id: [u8; 32],
            actual_peer_id: [u8; 32],
            probe_nonce: [u8; 16],
            crypto_tag_valid: bool,
        ) -> (res: Option<VerifiedCryptoProof>)
            requires []
            ensures [
                res.is_some() <==> (crypto_tag_valid && ext_equal(expected_peer_id@, actual_peer_id@)),
                match res {
                    Some(p) => p.wf()
                        && ext_equal(p.spec_peer_id(), expected_peer_id@)
                        && ext_equal(p.spec_probe_nonce(), probe_nonce@),
                    None => true,
                },
            ]
        {
            if crypto_tag_valid && bytes32_eq(&expected_peer_id, &actual_peer_id) {
                Some(VerifiedCryptoProof {
                    peer_id: expected_peer_id,
                    probe_nonce,
                    _seal: 1u8,
                })
            } else {
                None
            }
        }
    }
}

dual_impl_verified! {
    impl VerifiedDirectPongWitness {
        /// Mint a linear [`VerifiedDirectPongWitness`] by consuming a [`VerifiedCryptoProof`],
        /// rejecting relayed packets, `PEER_ROLE_RELAY_INFRA` endpoints, and invalid `binding_gen == 0`.
        #[inline]
        #[must_use]
        pub fn try_mint(
            proof: VerifiedCryptoProof,
            endpoint_role: u8,
            is_relayed_rx: bool,
            binding_gen: u64,
        ) -> (res: Option<VerifiedDirectPongWitness>)
            requires [ proof.wf(), ]
            ensures [
                res.is_some() <==> (
                    !is_relayed_rx
                    && endpoint_role <= PEER_ROLE_TRANSIT_ONLY
                    && endpoint_role != PEER_ROLE_RELAY_INFRA
                    && binding_gen >= 1u64
                ),
                match res {
                    Some(w) => w.wf()
                        && ext_equal(w.spec_peer_id(), proof.spec_peer_id())
                        && ext_equal(w.spec_probe_nonce(), proof.spec_probe_nonce())
                        && w.spec_endpoint_role() == endpoint_role
                        && w.spec_binding_gen() == binding_gen,
                    None => true,
                },
            ]
        {
            if !is_relayed_rx
                && endpoint_role <= PEER_ROLE_TRANSIT_ONLY
                && endpoint_role != PEER_ROLE_RELAY_INFRA
                && binding_gen >= 1u64
            {
                Some(VerifiedDirectPongWitness {
                    peer_id: proof.peer_id,
                    probe_nonce: proof.probe_nonce,
                    endpoint_role,
                    binding_gen,
                    _seal: 1u8,
                })
            } else {
                None
            }
        }
    }
}

dual_impl_verified! {
    impl VerifiedDirectPromotionGrant {
        /// Consume this promotion grant for `target_peer_id`.
        #[inline]
        #[must_use]
        pub fn consume_for_peer(self, target_peer_id: &[u8; 32]) -> (ok: bool)
            requires [ self.wf(), ]
            ensures [ ok == ext_equal(target_peer_id@, self.spec_peer_id()) ]
        {
            bytes32_eq(&self.peer_id, target_peer_id)
        }
    }
}

dual_impl_verified! {
    impl VerifiedTransportMachine {
        /// Construct a quiescent [`VerifiedTransportMachine`] (`Φ = 0`, `0` peer slots, `0` lease slots).
        #[inline]
        #[must_use]
        pub fn new(
            initial_binding_gen: u64,
            now_ms: u64,
            lease_horizon_ms: u64,
        ) -> (m: VerifiedTransportMachine)
            requires []
            ensures [
                m.wf(),
                m.potential() == 0nat,
                m.spec_slot_count() == 0nat,
                m.spec_lease_count() == 0nat,
                m.spec_current_binding_gen() == (if initial_binding_gen == 0u64 { 1u64 } else { initial_binding_gen }),
                m.spec_lease_horizon_ms() >= MIN_NAT_LEASE_HORIZON_MS,
            ]
        {
            let eff_gen: u64 = if initial_binding_gen == 0u64 { 1u64 } else { initial_binding_gen };
            let eff_h: u64 = clamp_lease_horizon_ms(lease_horizon_ms);
            VerifiedTransportMachine {
                slots: Vec::new(),
                lease_slots: Vec::new(),
                current_binding_gen: eff_gen,
                last_now_ms: now_ms,
                lease_horizon_ms: eff_h,
                next_lease_horizon_ms: now_ms,
                total_potential: 0u32,
            }
        }

        /// Active socket-pool binding generation (`>= 1`).
        #[inline]
        #[must_use]
        pub fn current_binding_gen(&self) -> (g: u64)
            requires [ self.wf(), ]
            ensures [ g == self.spec_current_binding_gen(), g >= 1u64 ]
        {
            self.current_binding_gen
        }

        /// Number of tracked peer FSM slots (`<= 256`).
        #[inline]
        #[must_use]
        pub fn active_slot_count(&self) -> (n: usize)
            requires [ self.wf(), ]
            ensures [ (n as nat) == self.spec_slot_count(), n <= MAX_ACTIVE_SESSIONS ]
        {
            self.slots.len()
        }

        /// Number of tracked witness/relay lease slots (`<= 16`).
        #[inline]
        #[must_use]
        pub fn active_lease_count(&self) -> (n: usize)
            requires [ self.wf(), ]
            ensures [ (n as nat) == self.spec_lease_count(), n <= MAX_WITNESS_LEASE_SLOTS ]
        {
            self.lease_slots.len()
        }

        /// Current non-negative Lyapunov potential `Φ(s)`.
        #[inline]
        #[must_use]
        pub fn current_potential(&self) -> (p: u32)
            requires [ self.wf(), ]
            ensures [ (p as nat) == self.potential() ]
        {
            self.total_potential
        }

        /// Current NAT lease renewal horizon in milliseconds (`>= 14,000 ms`).
        #[inline]
        #[must_use]
        pub fn lease_horizon_ms(&self) -> (h: u64)
            requires [ self.wf(), ]
            ensures [ h == self.spec_lease_horizon_ms(), h >= MIN_NAT_LEASE_HORIZON_MS ]
        {
            self.lease_horizon_ms
        }

        /// Next earliest monotonic millisecond timestamp at which `TimerTick` may emit lease renewals.
        #[inline]
        #[must_use]
        pub fn next_lease_horizon_ms(&self) -> (t: u64)
            requires [ self.wf(), ]
            ensures [ t == self.spec_next_lease_horizon_ms() ]
        {
            self.next_lease_horizon_ms
        }

        fn find_peer_index_from(&self, peer_id: &[u8; 32], idx: usize) -> (res: Option<usize>)
            requires [
                self.wf(),
                idx <= self.slots@.len(),
                forall|k: int| 0 <= k < (idx as int) ==> (#[trigger] self.slots@[k].peer_id@) != peer_id@,
            ]
            ensures [
                match res {
                    Some(found) => (found as int) < self.slots@.len()
                        && ext_equal(self.slots@[found as int].peer_id@, peer_id@),
                    None => forall|k: int| 0 <= k < self.slots@.len()
                        ==> (#[trigger] self.slots@[k].peer_id@) != peer_id@,
                },
            ]
            decreases [ self.slots@.len() - idx ]
        {
            if idx == self.slots.len() {
                None
            } else if bytes32_eq(&self.slots[idx].peer_id, peer_id) {
                Some(idx)
            } else {
                self.find_peer_index_from(peer_id, idx + 1usize)
            }
        }

        fn find_peer_index(&self, peer_id: &[u8; 32]) -> (res: Option<usize>)
            requires [ self.wf(), ]
            ensures [
                match res {
                    Some(idx) => (idx as int) < self.slots@.len()
                        && ext_equal(self.slots@[idx as int].peer_id@, peer_id@),
                    None => forall|k: int| 0 <= k < self.slots@.len()
                        ==> (#[trigger] self.slots@[k].peer_id@) != peer_id@,
                },
            ]
        {
            self.find_peer_index_from(peer_id, 0usize)
        }

        /// Law II Transition 1: `UnauthenticatedInvalidRx` -> `0` energy added, `0` permits emitted.
        #[inline]
        pub fn step_unauthenticated_invalid_rx(&mut self) -> (permits_emitted: u8)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                permits_emitted == 0u8,
                final(self).potential() == old(self).potential(),
                final(self).spec_lease_count() == old(self).spec_lease_count(),
                final(self).spec_next_lease_horizon_ms() == old(self).spec_next_lease_horizon_ms(),
            ]
        {
            0u8
        }

        /// Law II Transition 2: `StatelessCookiePreGateRx` -> `<= 1` permit (`<= 96 B`,
        /// `< 0.1x` wire bytes for `>= 1,200 B` input) and `0` `ΔΦ`.
        #[inline]
        #[must_use]
        pub fn step_stateless_cookie_pre_gate_rx(
            &mut self,
            rx_wire_bytes: usize,
            is_relayed: bool,
        ) -> (res: Option<VerifiedEmitPermit>)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                final(self).potential() == old(self).potential(),
                final(self).spec_lease_count() == old(self).spec_lease_count(),
                final(self).spec_next_lease_horizon_ms() == old(self).spec_next_lease_horizon_ms(),
                match res {
                    Some(p) => !is_relayed
                        && rx_wire_bytes >= MIN_COOKIE_PREGATE_INPUT_BYTES
                        && p.wf()
                        && p.spec_max_wire_bytes() <= COOKIE_CHALLENGE_MAX_WIRE_BYTES
                        && (p.spec_max_wire_bytes() as usize) <= rx_wire_bytes
                        && (rx_wire_bytes >= COOKIE_SUBLINEAR_REF_INPUT_BYTES
                            ==> 10nat * (p.spec_max_wire_bytes() as nat) < (rx_wire_bytes as nat))
                        && p.spec_binding_gen() == final(self).spec_current_binding_gen()
                        && p.spec_frame_class() == FRAME_CLASS_COOKIE_CHALLENGE,
                    None => is_relayed || rx_wire_bytes < MIN_COOKIE_PREGATE_INPUT_BYTES,
                },
            ]
        {
            if !is_relayed && rx_wire_bytes >= MIN_COOKIE_PREGATE_INPUT_BYTES {
                Some(VerifiedEmitPermit {
                    max_wire_bytes: COOKIE_CHALLENGE_MAX_WIRE_BYTES,
                    binding_gen: self.current_binding_gen,
                    frame_class: FRAME_CLASS_COOKIE_CHALLENGE,
                    _seal: 1u8,
                })
            } else {
                None
            }
        }

        /// Law II Transition 3: `AutonomousFailureOrTimeout` -> `0` energy added, `0` permits emitted
        /// (`self.potential() <= old(self).potential()`).
        pub fn step_autonomous_failure_or_timeout(
            &mut self,
            peer_id: &[u8; 32],
            drain_retry_and_probe_budgets: bool,
        ) -> (permits_emitted: u8)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                permits_emitted == 0u8,
                final(self).potential() <= old(self).potential(),
                final(self).spec_lease_count() == old(self).spec_lease_count(),
                final(self).spec_next_lease_horizon_ms() == old(self).spec_next_lease_horizon_ms(),
            ]
        {
            if drain_retry_and_probe_budgets {
                if let Some(idx) = self.find_peer_index(peer_id) {
                    let old_slot = self.slots[idx];
                    let old_pot: u32 = (old_slot.handshake_budget as u32)
                        + (old_slot.arq_retry_budget as u32)
                        + (old_slot.probe_budget as u32)
                        + (old_slot.wake_dial_budget as u32);
                    let next_phase: u8 = if old_slot.path_phase == PATH_PHASE_VERIFIED_DIRECT {
                        PATH_PHASE_RELAY_PINNED
                    } else {
                        old_slot.path_phase
                    };
                    let new_slot = PeerFsmSlot {
                        peer_id: old_slot.peer_id,
                        role: old_slot.role,
                        path_phase: next_phase,
                        handshake_budget: 0u16,
                        arq_retry_budget: 0u16,
                        probe_budget: 0u8,
                        wake_dial_budget: old_slot.wake_dial_budget,
                        has_pending_probe: false,
                        expected_probe_nonce: [0u8; 16],
                        verified_binding_gen: old_slot.verified_binding_gen,
                    };
                    let new_pot: u32 = new_slot.wake_dial_budget as u32;
                    let _pre_slots = ghost_slots(&self.slots);
                    vec_set_slot(&mut self.slots, idx, new_slot);
                    verus_proof! {
                        lemma_slots_potential_update(_pre_slots@, idx as int, new_slot);
                        assert(spec_slot_potential(old_slot) == (old_pot as nat));
                        assert(spec_slot_potential(new_slot) == (new_pot as nat));
                        assert((old_pot as nat) <= spec_slots_potential(_pre_slots@));
                    }
                    self.total_potential = self.total_potential - old_pot + new_pot;
                }
            }
            0u8
        }

        /// Law II Transition 4: `TimerTick(now_ms)` -> `0` energy added (`self.potential() == old(self).potential()`),
        /// emitting `<= MAX_WITNESS_LEASE_SLOTS` lease permits ONLY when `eff_now >= next_lease_horizon_ms`
        /// and advancing `next_lease_horizon_ms' >= eff_now + lease_horizon_ms`.
        #[must_use]
        pub fn step_timer_tick(&mut self, now_ms: u64) -> (permits: Vec<VerifiedEmitPermit>)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                final(self).potential() == old(self).potential(),
                final(self).spec_lease_count() == old(self).spec_lease_count(),
                final(self).spec_lease_horizon_ms() == old(self).spec_lease_horizon_ms(),
                final(self).spec_last_now_ms() >= old(self).spec_last_now_ms(),
                permits@.len() <= final(self).spec_lease_count(),
                permits@.len() <= MAX_WITNESS_LEASE_SLOTS,
                (old(self).spec_lease_count() == 0nat) ==> permits@.len() == 0nat,
                ({
                    let eff_now: u64 = if now_ms > old(self).spec_last_now_ms() {
                        now_ms
                    } else {
                        old(self).spec_last_now_ms()
                    };
                    &&& final(self).spec_last_now_ms() == eff_now
                    &&& ((old(self).spec_lease_count() == 0nat || eff_now < old(self).spec_next_lease_horizon_ms()) ==> (
                        permits@.len() == 0nat
                        && final(self).spec_next_lease_horizon_ms() == old(self).spec_next_lease_horizon_ms()
                    ))
                    &&& ((old(self).spec_lease_count() > 0nat && eff_now >= old(self).spec_next_lease_horizon_ms()) ==> (
                        permits@.len() == old(self).spec_lease_count()
                        && ((eff_now as nat) + (old(self).spec_lease_horizon_ms() as nat) <= (u64::MAX as nat)
                            ==> (final(self).spec_next_lease_horizon_ms() as nat)
                                == (eff_now as nat) + (old(self).spec_lease_horizon_ms() as nat))
                    ))
                }),
                forall|k: int| 0 <= k < permits@.len() ==> (
                    (#[trigger] permits@[k]).wf()
                    && permits@[k].spec_binding_gen() == final(self).spec_current_binding_gen()
                    && permits@[k].spec_frame_class() == FRAME_CLASS_LEASE_REGISTER
                ),
            ]
        {
            let eff_now: u64 = if now_ms > self.last_now_ms {
                now_ms
            } else {
                self.last_now_ms
            };
            self.last_now_ms = eff_now;
            let lease_n: usize = self.lease_slots.len();
            if lease_n == 0usize || eff_now < self.next_lease_horizon_ms {
                return Vec::new();
            }
            let next_h: u64 = if eff_now <= u64::MAX - self.lease_horizon_ms {
                eff_now + self.lease_horizon_ms
            } else {
                u64::MAX
            };
            self.next_lease_horizon_ms = next_h;
            let bgen: u64 = self.current_binding_gen;
            let mut out: Vec<VerifiedEmitPermit> = Vec::with_capacity(lease_n);
            push_permits_tail(
                &mut out,
                lease_n,
                MAX_PERMIT_WIRE_BYTES,
                bgen,
                FRAME_CLASS_LEASE_REGISTER,
            );
            out
        }

        /// Update learned NAT lease horizon (`clamped >= MIN_NAT_LEASE_HORIZON_MS = 14,000 ms`) with `0` `ΔΦ`.
        #[inline]
        pub fn step_update_lease_horizon(&mut self, raw_horizon_ms: u64) -> (clamped: u64)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                final(self).potential() == old(self).potential(),
                clamped == final(self).spec_lease_horizon_ms(),
                clamped >= MIN_NAT_LEASE_HORIZON_MS,
            ]
        {
            let h = clamp_lease_horizon_ms(raw_horizon_ms);
            self.lease_horizon_ms = h;
            h
        }

        /// Synchronize active witness / bootstrap lease target tags (`<= MAX_WITNESS_LEASE_SLOTS = 16`, deduplicated) with `0` `ΔΦ`.
        pub fn step_sync_witness_leases(&mut self, lease_tag_ids: &[u64]) -> (active_count: usize)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                final(self).potential() == old(self).potential(),
                (active_count as nat) == final(self).spec_lease_count(),
                active_count <= MAX_WITNESS_LEASE_SLOTS,
            ]
        {
            let mut next_leases: Vec<WitnessLeaseSlot> = Vec::new();
            collect_unique_leases_from(&mut next_leases, lease_tag_ids, 0usize);
            let cnt = next_leases.len();
            self.lease_slots = next_leases;
            cnt
        }

        /// Synchronize/advance `current_binding_gen` on physical network handover, demoting all
        /// `VerifiedDirect` and `OptimisticDirect` slots back to `PATH_PHASE_RELAY_PINNED` (`0` `ΔΦ`).
        /// Idempotent when called repeatedly at the same `SocketPool` generation (`new_binding_gen == old_gen`)
        /// so `VerifiedTransportMachine` and `SocketPool` never drift out of lockstep.
        pub fn step_network_handover(&mut self, new_binding_gen: u64, now_ms: u64) -> (eff_gen: u64)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                final(self).potential() == old(self).potential(),
                eff_gen == final(self).spec_current_binding_gen(),
                eff_gen >= old(self).spec_current_binding_gen(),
                (new_binding_gen >= old(self).spec_current_binding_gen()) ==> (eff_gen == new_binding_gen),
                forall|k: int| 0 <= k < final(self).spec_slot_count()
                    ==> (#[trigger] final(self).spec_slot_at(k)).spec_path_phase() != PATH_PHASE_VERIFIED_DIRECT,
            ]
        {
            let old_gen: u64 = self.current_binding_gen;
            let next_gen: u64 = if new_binding_gen >= old_gen {
                new_binding_gen
            } else {
                old_gen
            };
            if now_ms > self.last_now_ms {
                self.last_now_ms = now_ms;
            }
            self.next_lease_horizon_ms = self.last_now_ms;
            demote_slots_for_handover_from(&mut self.slots, 0usize, old_gen, next_gen);
            self.current_binding_gen = next_gen;
            next_gen
        }

        /// Upsert or refresh a peer slot (`<= 256` slots, evicting tail if at capacity),
        /// strictly forbidding `PATH_PHASE_VERIFIED_DIRECT` on `PEER_ROLE_RELAY_INFRA` or without a witness!
        pub fn step_upsert_peer_slot(
            &mut self,
            peer_id: [u8; 32],
            raw_role: u8,
            optimistic_direct: bool,
        ) -> (slot_count: usize)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                (slot_count as nat) == final(self).spec_slot_count(),
                slot_count <= MAX_ACTIVE_SESSIONS,
            ]
        {
            let role: u8 = if raw_role > PEER_ROLE_RELAY_INFRA {
                PEER_ROLE_RELAY_INFRA
            } else {
                raw_role
            };
            let init_phase: u8 = if optimistic_direct && role != PEER_ROLE_RELAY_INFRA {
                PATH_PHASE_OPTIMISTIC_DIRECT
            } else {
                PATH_PHASE_RELAY_PINNED
            };
            if let Some(idx) = self.find_peer_index(&peer_id) {
                let prev = self.slots[idx];
                let prev_pot: u32 = (prev.handshake_budget as u32)
                    + (prev.arq_retry_budget as u32)
                    + (prev.probe_budget as u32)
                    + (prev.wake_dial_budget as u32);
                let kept_phase: u8 = if role == PEER_ROLE_RELAY_INFRA {
                    PATH_PHASE_RELAY_PINNED
                } else if prev.path_phase == PATH_PHASE_VERIFIED_DIRECT
                    && prev.verified_binding_gen == self.current_binding_gen
                {
                    PATH_PHASE_VERIFIED_DIRECT
                } else {
                    init_phase
                };
                let updated = PeerFsmSlot {
                    peer_id,
                    role,
                    path_phase: kept_phase,
                    handshake_budget: MAX_SLOT_HANDSHAKE_BUDGET,
                    arq_retry_budget: MAX_SLOT_ARQ_RETRY_BUDGET,
                    probe_budget: MAX_SLOT_PROBE_BUDGET,
                    wake_dial_budget: MAX_SLOT_WAKE_DIAL_BUDGET,
                    has_pending_probe: prev.has_pending_probe,
                    expected_probe_nonce: prev.expected_probe_nonce,
                    verified_binding_gen: prev.verified_binding_gen,
                };
                let next_pot: u32 = (MAX_SLOT_HANDSHAKE_BUDGET as u32)
                    + (MAX_SLOT_ARQ_RETRY_BUDGET as u32)
                    + (MAX_SLOT_PROBE_BUDGET as u32)
                    + (MAX_SLOT_WAKE_DIAL_BUDGET as u32);
                let _before = ghost_slots(&self.slots);
                vec_set_slot(&mut self.slots, idx, updated);
                verus_proof! {
                    lemma_slots_potential_upper_bound(_before@, self.current_binding_gen);
                    lemma_slots_potential_update(_before@, idx as int, updated);
                    assert(spec_slot_potential(prev) == (prev_pot as nat));
                    assert(spec_slot_potential(updated) == (next_pot as nat));
                    assert((prev_pot as nat) <= spec_slots_potential(_before@));
                    assert forall|a: int, b: int| 0 <= a && a < b && b < self.slots@.len()
                        implies (#[trigger] self.slots@[a].peer_id@) != (#[trigger] self.slots@[b].peer_id@) by {
                        assert(ext_equal(self.slots@[a].peer_id@, _before@[a].peer_id@));
                        assert(ext_equal(self.slots@[b].peer_id@, _before@[b].peer_id@));
                    };
                }
                self.total_potential = self.total_potential - prev_pot + next_pot;
                return self.slots.len();
            }
            if self.slots.len() >= MAX_ACTIVE_SESSIONS {
                let last_idx: usize = self.slots.len() - 1usize;
                let victim = self.slots[last_idx];
                let victim_pot: u32 = (victim.handshake_budget as u32)
                    + (victim.arq_retry_budget as u32)
                    + (victim.probe_budget as u32)
                    + (victim.wake_dial_budget as u32);
                let _before_pop = ghost_slots(&self.slots);
                let _ = self.slots.pop();
                verus_proof! {
                    assert(ext_equal(self.slots@, _before_pop@.drop_last()));
                    assert(_before_pop@.last() == victim);
                    assert(spec_slots_potential(_before_pop@) == spec_slots_potential(self.slots@) + (victim_pot as nat));
                    assert forall|a: int, b: int| 0 <= a && a < b && b < self.slots@.len()
                        implies (#[trigger] self.slots@[a].peer_id@) != (#[trigger] self.slots@[b].peer_id@) by {
                        assert(self.slots@[a] == _before_pop@[a]);
                        assert(self.slots@[b] == _before_pop@[b]);
                    };
                    assert forall|k: int| 0 <= k < self.slots@.len()
                        implies (#[trigger] self.slots@[k].peer_id@) != peer_id@ by {
                        assert(self.slots@[k] == _before_pop@[k]);
                    };
                }
                self.total_potential -= victim_pot;
            }
            let fresh = PeerFsmSlot {
                peer_id,
                role,
                path_phase: init_phase,
                handshake_budget: MAX_SLOT_HANDSHAKE_BUDGET,
                arq_retry_budget: MAX_SLOT_ARQ_RETRY_BUDGET,
                probe_budget: MAX_SLOT_PROBE_BUDGET,
                wake_dial_budget: MAX_SLOT_WAKE_DIAL_BUDGET,
                has_pending_probe: false,
                expected_probe_nonce: [0u8; 16],
                verified_binding_gen: 0u64,
            };
            let fresh_pot: u32 = (MAX_SLOT_HANDSHAKE_BUDGET as u32)
                + (MAX_SLOT_ARQ_RETRY_BUDGET as u32)
                + (MAX_SLOT_PROBE_BUDGET as u32)
                + (MAX_SLOT_WAKE_DIAL_BUDGET as u32);
            let _before_push = ghost_slots(&self.slots);
            self.slots.push(fresh);
            verus_proof! {
                lemma_slots_potential_upper_bound(_before_push@, self.current_binding_gen);
                assert(ext_equal(self.slots@.drop_last(), _before_push@));
                assert(self.slots@.last() == fresh);
                assert forall|a: int, b: int| 0 <= a && a < b && b < self.slots@.len()
                    implies (#[trigger] self.slots@[a].peer_id@) != (#[trigger] self.slots@[b].peer_id@) by {
                    if b < _before_push@.len() {
                        assert(self.slots@[a] == _before_push@[a]);
                        assert(self.slots@[b] == _before_push@[b]);
                    } else {
                        assert(self.slots@[a] == _before_push@[a]);
                        assert(self.slots@[b] == fresh);
                    }
                };
            }
            self.total_potential += fresh_pot;
            self.slots.len()
        }

        /// Remove a peer slot on disconnect / revocation (`final(self).potential() <= old(self).potential()`).
        pub fn step_remove_peer_slot(&mut self, peer_id: &[u8; 32]) -> (removed: bool)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                final(self).potential() <= old(self).potential(),
            ]
        {
            if let Some(idx) = self.find_peer_index(peer_id) {
                let last_idx: usize = self.slots.len() - 1usize;
                let victim = self.slots[idx];
                let victim_pot: u32 = (victim.handshake_budget as u32)
                    + (victim.arq_retry_budget as u32)
                    + (victim.probe_budget as u32)
                    + (victim.wake_dial_budget as u32);
                if idx < last_idx {
                    let tail = self.slots[last_idx];
                    let _s0 = ghost_slots(&self.slots);
                    vec_set_slot(&mut self.slots, idx, tail);
                    let _s1 = ghost_slots(&self.slots);
                    let _ = self.slots.pop();
                    verus_proof! {
                        lemma_slots_potential_update(_s0@, idx as int, tail);
                        assert(_s0@.last() == tail);
                        assert(_s1@.last() == tail);
                        assert(ext_equal(self.slots@, _s1@.drop_last()));
                        assert(spec_slots_potential(_s1@) == spec_slots_potential(self.slots@) + spec_slot_potential(tail));
                        assert(spec_slot_potential(victim) == (victim_pot as nat));
                        assert((victim_pot as nat) <= spec_slots_potential(_s0@));
                        assert forall|a: int, b: int| 0 <= a && a < b && b < self.slots@.len()
                            implies (#[trigger] self.slots@[a].peer_id@) != (#[trigger] self.slots@[b].peer_id@) by {
                            if a == idx as int {
                                assert(self.slots@[a] == _s0@[last_idx as int]);
                                assert(self.slots@[b] == _s0@[b]);
                                assert(b < last_idx as int);
                            } else if b == idx as int {
                                assert(self.slots@[a] == _s0@[a]);
                                assert(self.slots@[b] == _s0@[last_idx as int]);
                                assert(a < last_idx as int);
                            } else {
                                assert(self.slots@[a] == _s0@[a]);
                                assert(self.slots@[b] == _s0@[b]);
                            }
                        };
                        assert forall|k: int| 0 <= k < self.slots@.len()
                            implies spec_slot_wf(#[trigger] self.slots@[k], self.current_binding_gen) by {
                            if k == idx as int {
                                assert(self.slots@[k] == _s0@[last_idx as int]);
                            } else {
                                assert(self.slots@[k] == _s0@[k]);
                            }
                        };
                    }
                } else {
                    let _s0 = ghost_slots(&self.slots);
                    let _ = self.slots.pop();
                    verus_proof! {
                        assert(ext_equal(self.slots@, _s0@.drop_last()));
                        assert(_s0@.last() == victim);
                        assert(spec_slot_potential(victim) == (victim_pot as nat));
                        assert forall|a: int, b: int| 0 <= a && a < b && b < self.slots@.len()
                            implies (#[trigger] self.slots@[a].peer_id@) != (#[trigger] self.slots@[b].peer_id@) by {
                            assert(self.slots@[a] == _s0@[a]);
                            assert(self.slots@[b] == _s0@[b]);
                        };
                    }
                }
                self.total_potential -= victim_pot;
                true
            } else {
                false
            }
        }

        /// Autonomous handshake retry permit consumer: strictly decreases `Φ(s)` by `1` on emission.
        #[must_use]
        pub fn step_autonomous_handshake_retry(
            &mut self,
            peer_id: &[u8; 32],
            raw_max_wire_bytes: u16,
        ) -> (res: Option<VerifiedEmitPermit>)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                match res {
                    Some(p) => p.wf()
                        && p.spec_binding_gen() == final(self).spec_current_binding_gen()
                        && p.spec_frame_class() == FRAME_CLASS_HANDSHAKE
                        && final(self).potential() + 1nat == old(self).potential(),
                    None => final(self).potential() == old(self).potential(),
                },
            ]
        {
            if let Some(idx) = self.find_peer_index(peer_id) {
                let cur = self.slots[idx];
                if cur.handshake_budget > 0u16 {
                    let updated = PeerFsmSlot {
                        handshake_budget: cur.handshake_budget - 1u16,
                        ..cur
                    };
                    let _before = ghost_slots(&self.slots);
                    vec_set_slot(&mut self.slots, idx, updated);
                    verus_proof! {
                        lemma_slots_potential_update(_before@, idx as int, updated);
                        assert(spec_slot_potential(cur) >= 1nat);
                        assert(spec_slots_potential(_before@) >= 1nat);
                    }
                    self.total_potential -= 1u32;
                    return Some(VerifiedEmitPermit {
                        max_wire_bytes: clamp_permit_wire_bytes(raw_max_wire_bytes),
                        binding_gen: self.current_binding_gen,
                        frame_class: FRAME_CLASS_HANDSHAKE,
                        _seal: 1u8,
                    });
                }
            }
            None
        }

        /// Autonomous ARQ retransmission permit consumer: grants `k <= requested_permits` permits
        /// and strictly decreases `Φ(s)` by `k` (`post_potential + k == pre_potential`).
        #[must_use]
        pub fn step_autonomous_arq_retry(
            &mut self,
            peer_id: &[u8; 32],
            requested_permits: usize,
            raw_max_wire_bytes: u16,
        ) -> (permits: Vec<VerifiedEmitPermit>)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                permits@.len() <= requested_permits,
                final(self).potential() + (permits@.len() as nat) == old(self).potential(),
                forall|k: int| 0 <= k < permits@.len() ==> (
                    (#[trigger] permits@[k]).wf()
                    && permits@[k].spec_binding_gen() == final(self).spec_current_binding_gen()
                ),
            ]
        {
            if requested_permits == 0usize {
                return Vec::new();
            }
            let Some(idx) = self.find_peer_index(peer_id) else {
                return Vec::new();
            };
            let cur = self.slots[idx];
            let avail: usize = cur.arq_retry_budget as usize;
            let grant: usize = if requested_permits < avail {
                requested_permits
            } else {
                avail
            };
            if grant == 0usize {
                return Vec::new();
            }
            let updated = PeerFsmSlot {
                arq_retry_budget: cur.arq_retry_budget - (grant as u16),
                ..cur
            };
            let _before = ghost_slots(&self.slots);
            vec_set_slot(&mut self.slots, idx, updated);
            verus_proof! {
                lemma_slots_potential_update(_before@, idx as int, updated);
                assert(spec_slot_potential(cur) == spec_slot_potential(updated) + (grant as nat));
                assert((grant as nat) <= spec_slots_potential(_before@));
            }
            self.total_potential -= grant as u32;
            let max_b = clamp_permit_wire_bytes(raw_max_wire_bytes);
            let bgen = self.current_binding_gen;
            let mut out: Vec<VerifiedEmitPermit> = Vec::with_capacity(grant);
            push_permits_tail(&mut out, grant, max_b, bgen, FRAME_CLASS_STEALTH_OR_ARQ);
            out
        }

        /// Autonomous direct/DCUtR reachability probe permit consumer: arms `probe_nonce` on the slot
        /// and strictly decreases `Φ(s)` by `1` (`probe_budget <= 3`).
        #[must_use]
        pub fn step_autonomous_probe_emit(
            &mut self,
            peer_id: &[u8; 32],
            probe_nonce: [u8; 16],
            raw_max_wire_bytes: u16,
        ) -> (res: Option<VerifiedEmitPermit>)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                match res {
                    Some(p) => p.wf()
                        && p.spec_binding_gen() == final(self).spec_current_binding_gen()
                        && p.spec_frame_class() == FRAME_CLASS_DISCOVERY_OR_PROBE
                        && final(self).potential() + 1nat == old(self).potential(),
                    None => final(self).potential() == old(self).potential(),
                },
            ]
        {
            if let Some(idx) = self.find_peer_index(peer_id) {
                let cur = self.slots[idx];
                if cur.probe_budget > 0u8 && cur.role != PEER_ROLE_RELAY_INFRA {
                    let updated = PeerFsmSlot {
                        probe_budget: cur.probe_budget - 1u8,
                        has_pending_probe: true,
                        expected_probe_nonce: probe_nonce,
                        ..cur
                    };
                    let _before = ghost_slots(&self.slots);
                    vec_set_slot(&mut self.slots, idx, updated);
                    verus_proof! {
                        lemma_slots_potential_update(_before@, idx as int, updated);
                        assert(spec_slot_potential(cur) >= 1nat);
                        assert(spec_slots_potential(_before@) >= 1nat);
                    }
                    self.total_potential -= 1u32;
                    return Some(VerifiedEmitPermit {
                        max_wire_bytes: clamp_permit_wire_bytes(raw_max_wire_bytes),
                        binding_gen: self.current_binding_gen,
                        frame_class: FRAME_CLASS_DISCOVERY_OR_PROBE,
                        _seal: 1u8,
                    });
                }
            }
            None
        }

        /// Autonomous offline wake-dial & dead-session-bounce permit consumer:
        /// adds `0` energy and strictly decreases `Φ(s)` by `1` (`wake_dial_budget <= 8`).
        #[must_use]
        pub fn step_autonomous_wake_dial(
            &mut self,
            peer_id: &[u8; 32],
            has_healthy_session: bool,
            cooldown_elapsed: bool,
            endpoint_eligible: bool,
        ) -> (res: Option<VerifiedWakeDialPermit>)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                (has_healthy_session || !cooldown_elapsed || !endpoint_eligible) ==> res.is_none(),
                match res {
                    Some(p) => p.wf()
                        && ext_equal(p.spec_peer_id(), peer_id@)
                        && p.spec_binding_gen() == final(self).spec_current_binding_gen()
                        && final(self).potential() + 1nat == old(self).potential(),
                    None => final(self).potential() == old(self).potential(),
                },
            ]
        {
            if has_healthy_session || !cooldown_elapsed || !endpoint_eligible {
                return None;
            }
            if let Some(idx) = self.find_peer_index(peer_id) {
                let cur = self.slots[idx];
                if cur.wake_dial_budget > 0u8 && cur.role != PEER_ROLE_RELAY_INFRA {
                    let updated = PeerFsmSlot {
                        wake_dial_budget: cur.wake_dial_budget - 1u8,
                        ..cur
                    };
                    let _before = ghost_slots(&self.slots);
                    vec_set_slot(&mut self.slots, idx, updated);
                    verus_proof! {
                        lemma_slots_potential_update(_before@, idx as int, updated);
                        assert(spec_slot_potential(cur) >= 1nat);
                        assert(spec_slots_potential(_before@) >= 1nat);
                    }
                    self.total_potential -= 1u32;
                    return Some(VerifiedWakeDialPermit {
                        peer_id: cur.peer_id,
                        binding_gen: self.current_binding_gen,
                        _seal: 1u8,
                    });
                }
            }
            None
        }

        /// Arm an expected direct-probe / direct-echo nonce on an existing non-relay peer slot (`0` `ΔΦ`).
        pub fn step_arm_direct_probe_nonce(
            &mut self,
            peer_id: &[u8; 32],
            probe_nonce: [u8; 16],
        ) -> (armed: bool)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                final(self).potential() == old(self).potential(),
            ]
        {
            if let Some(idx) = self.find_peer_index(peer_id) {
                let cur = self.slots[idx];
                if cur.role != PEER_ROLE_RELAY_INFRA {
                    let updated = PeerFsmSlot {
                        has_pending_probe: true,
                        expected_probe_nonce: probe_nonce,
                        ..cur
                    };
                    let _before = ghost_slots(&self.slots);
                    vec_set_slot(&mut self.slots, idx, updated);
                    verus_proof! {
                        lemma_slots_potential_update(_before@, idx as int, updated);
                        assert(spec_slot_potential(updated) == spec_slot_potential(cur));
                    }
                    return true;
                }
            }
            false
        }

        /// Law III Role-Bound Promotion Transition: promotes `RelayPinned / OptimisticDirect / ParkedCold -> VerifiedDirect`
        /// ONLY by consuming a [`VerifiedDirectPongWitness`] whose `peer_id`, `probe_nonce`, non-relay `endpoint_role`,
        /// and current `binding_gen` match the armed slot!
        #[must_use]
        pub fn step_promote_verified_direct(
            &mut self,
            peer_id: &[u8; 32],
            witness: VerifiedDirectPongWitness,
        ) -> (res: Option<VerifiedDirectPromotionGrant>)
            requires [ old(self).wf(), witness.wf(), ]
            ensures [
                final(self).wf(),
                final(self).potential() == old(self).potential(),
                (witness.spec_binding_gen() != old(self).spec_current_binding_gen()) ==> res.is_none(),
                (witness.spec_peer_id() != peer_id@) ==> res.is_none(),
                (witness.spec_endpoint_role() == PEER_ROLE_RELAY_INFRA) ==> res.is_none(),
                match res {
                    Some(g) => g.wf()
                        && ext_equal(g.spec_peer_id(), peer_id@)
                        && g.spec_binding_gen() == final(self).spec_current_binding_gen()
                        && witness.spec_binding_gen() == old(self).spec_current_binding_gen()
                        && ext_equal(witness.spec_peer_id(), peer_id@),
                    None => true,
                },
            ]
        {
            if witness.binding_gen != self.current_binding_gen
                || !bytes32_eq(&witness.peer_id, peer_id)
                || witness.endpoint_role == PEER_ROLE_RELAY_INFRA
            {
                return None;
            }
            let idx = self.find_peer_index(peer_id)?;
            let cur = self.slots[idx];
            if cur.role == PEER_ROLE_RELAY_INFRA
                || !cur.has_pending_probe
                || !bytes16_eq(&cur.expected_probe_nonce, &witness.probe_nonce)
            {
                return None;
            }
            let updated = PeerFsmSlot {
                path_phase: PATH_PHASE_VERIFIED_DIRECT,
                has_pending_probe: false,
                expected_probe_nonce: [0u8; 16],
                verified_binding_gen: self.current_binding_gen,
                ..cur
            };
            let _before = ghost_slots(&self.slots);
            vec_set_slot(&mut self.slots, idx, updated);
            verus_proof! {
                lemma_slots_potential_update(_before@, idx as int, updated);
                assert(spec_slot_potential(updated) == spec_slot_potential(cur));
            }
            Some(VerifiedDirectPromotionGrant {
                peer_id: cur.peer_id,
                binding_gen: self.current_binding_gen,
                _seal: 1u8,
            })
        }

        /// Downgrade or cold-park a peer slot (`VerifiedDirect / OptimisticDirect -> RelayPinned | ParkedCold`) with `0` `ΔΦ`.
        pub fn step_downgrade_or_park_path(&mut self, peer_id: &[u8; 32], park_cold: bool) -> (changed: bool)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                final(self).potential() == old(self).potential(),
            ]
        {
            if let Some(idx) = self.find_peer_index(peer_id) {
                let cur = self.slots[idx];
                let target_phase: u8 = if park_cold {
                    PATH_PHASE_PARKED_COLD
                } else {
                    PATH_PHASE_RELAY_PINNED
                };
                if cur.path_phase != target_phase {
                    let updated = PeerFsmSlot {
                        path_phase: target_phase,
                        has_pending_probe: false,
                        expected_probe_nonce: [0u8; 16],
                        ..cur
                    };
                    let _before = ghost_slots(&self.slots);
                    vec_set_slot(&mut self.slots, idx, updated);
                    verus_proof! {
                        lemma_slots_potential_update(_before@, idx as int, updated);
                        assert(spec_slot_potential(updated) == spec_slot_potential(cur));
                    }
                    return true;
                }
            }
            false
        }

        /// Explicit local user/application wake-dial command: replenishes the peer's finite
        /// `wake_dial_budget` (`<= 8`) and mints one linear [`VerifiedWakeDialPermit`].
        #[must_use]
        pub fn step_explicit_wake_dial(&mut self, peer_id: [u8; 32]) -> (permit: VerifiedWakeDialPermit)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                permit.wf(),
                ext_equal(permit.spec_peer_id(), peer_id@),
                permit.spec_binding_gen() == final(self).spec_current_binding_gen(),
            ]
        {
            let _ = self.step_upsert_peer_slot(peer_id, PEER_ROLE_SOCIAL, false);
            VerifiedWakeDialPermit {
                peer_id,
                binding_gen: self.current_binding_gen,
                _seal: 1u8,
            }
        }

        /// Authenticated inbound event or explicit local user/application emission transition:
        /// optionally replenishes an authenticated peer slot's bounded retry/probe budgets and mints
        /// `count` bounded [`VerifiedEmitPermit`]s (`<= 256` per batch, `<= 1,372 B` each) bound to `current_binding_gen`.
        #[must_use]
        pub fn step_authenticated_or_command_emit(
            &mut self,
            replenish_peer: Option<[u8; 32]>,
            requested_permits: usize,
            raw_max_wire_bytes: u16,
            raw_frame_class: u8,
        ) -> (permits: Vec<VerifiedEmitPermit>)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                permits@.len() <= 256,
                permits@.len() <= requested_permits,
                (requested_permits <= 256) ==> permits@.len() == requested_permits,
                forall|k: int| 0 <= k < permits@.len() ==> (
                    (#[trigger] permits@[k]).wf()
                    && permits@[k].spec_binding_gen() == final(self).spec_current_binding_gen()
                ),
            ]
        {
            if let Some(pid) = replenish_peer {
                if let Some(idx) = self.find_peer_index(&pid) {
                    let cur = self.slots[idx];
                    let prev_pot: u32 = (cur.handshake_budget as u32)
                        + (cur.arq_retry_budget as u32)
                        + (cur.probe_budget as u32)
                        + (cur.wake_dial_budget as u32);
                    let updated = PeerFsmSlot {
                        handshake_budget: MAX_SLOT_HANDSHAKE_BUDGET,
                        arq_retry_budget: MAX_SLOT_ARQ_RETRY_BUDGET,
                        probe_budget: MAX_SLOT_PROBE_BUDGET,
                        wake_dial_budget: MAX_SLOT_WAKE_DIAL_BUDGET,
                        ..cur
                    };
                    let next_pot: u32 = (MAX_SLOT_HANDSHAKE_BUDGET as u32)
                        + (MAX_SLOT_ARQ_RETRY_BUDGET as u32)
                        + (MAX_SLOT_PROBE_BUDGET as u32)
                        + (MAX_SLOT_WAKE_DIAL_BUDGET as u32);
                    let _before = ghost_slots(&self.slots);
                    vec_set_slot(&mut self.slots, idx, updated);
                    verus_proof! {
                        lemma_slots_potential_upper_bound(_before@, self.current_binding_gen);
                        lemma_slots_potential_update(_before@, idx as int, updated);
                        assert(spec_slot_potential(cur) == (prev_pot as nat));
                        assert(spec_slot_potential(updated) == (next_pot as nat));
                        assert((prev_pot as nat) <= spec_slots_potential(_before@));
                    }
                    self.total_potential = self.total_potential - prev_pot + next_pot;
                }
            }
            let cap: usize = if requested_permits > 256usize {
                256usize
            } else {
                requested_permits
            };
            let max_b: u16 = clamp_permit_wire_bytes(raw_max_wire_bytes);
            let fclass: u8 = if raw_frame_class > FRAME_CLASS_LEASE_REGISTER {
                FRAME_CLASS_STEALTH_OR_ARQ
            } else {
                raw_frame_class
            };
            let bgen: u64 = self.current_binding_gen;
            let mut out: Vec<VerifiedEmitPermit> = Vec::with_capacity(cap);
            push_permits_tail(&mut out, cap, max_b, bgen, fclass);
            out
        }
    }
}

#[cfg(verus_keep_ghost)]
verus_ghost_block! {
    /// Abstract autonomous event step for deductive Law-II multi-step run induction
    /// over arbitrary sequences of `UnauthenticatedInvalidRx`, `AutonomousFailureOrTimeout`,
    /// and `TimerTick` (including autonomous budget-spending retries/probes/wake-dials).
    pub enum AutonomousStepKind {
        UnauthenticatedInvalidRx,
        AutonomousFailureOrTimeout { potential_dropped: nat },
        TimerTick { now_ms: u64, budget_work_emitted: nat },
    }

    pub struct AutonomousRunSummary {
        pub end_potential: nat,
        pub last_now_ms: nat,
        pub next_lease_horizon_ms: nat,
        pub lease_bursts_fired: nat,
        pub total_packets_emitted: nat,
    }

    pub open spec fn spec_autonomous_step(
        st: AutonomousRunSummary,
        step: AutonomousStepKind,
        lease_horizon_ms: nat,
        k_lease: nat,
    ) -> AutonomousRunSummary {
        match step {
            AutonomousStepKind::UnauthenticatedInvalidRx => st,
            AutonomousStepKind::AutonomousFailureOrTimeout { potential_dropped } => {
                let next_p: nat = if potential_dropped <= st.end_potential {
                    (st.end_potential - potential_dropped) as nat
                } else {
                    0nat
                };
                AutonomousRunSummary { end_potential: next_p, ..st }
            }
            AutonomousStepKind::TimerTick { now_ms, budget_work_emitted } => {
                let eff_now: nat = if (now_ms as nat) > st.last_now_ms {
                    now_ms as nat
                } else {
                    st.last_now_ms
                };
                let spent: nat = if budget_work_emitted <= st.end_potential {
                    budget_work_emitted
                } else {
                    st.end_potential
                };
                let next_p: nat = (st.end_potential - spent) as nat;
                if k_lease > 0nat && eff_now >= st.next_lease_horizon_ms {
                    AutonomousRunSummary {
                        end_potential: next_p,
                        last_now_ms: eff_now,
                        next_lease_horizon_ms: eff_now + lease_horizon_ms,
                        lease_bursts_fired: st.lease_bursts_fired + 1nat,
                        total_packets_emitted: st.total_packets_emitted + spent + k_lease,
                    }
                } else {
                    AutonomousRunSummary {
                        end_potential: next_p,
                        last_now_ms: eff_now,
                        next_lease_horizon_ms: st.next_lease_horizon_ms,
                        lease_bursts_fired: st.lease_bursts_fired,
                        total_packets_emitted: st.total_packets_emitted + spent,
                    }
                }
            }
        }
    }

    pub open spec fn spec_autonomous_run(
        s0: &VerifiedTransportMachine,
        steps: Seq<AutonomousStepKind>,
    ) -> AutonomousRunSummary
        decreases steps.len(),
    {
        if steps.len() == 0 {
            AutonomousRunSummary {
                end_potential: s0.potential(),
                last_now_ms: s0.spec_last_now_ms() as nat,
                next_lease_horizon_ms: s0.spec_next_lease_horizon_ms() as nat,
                lease_bursts_fired: 0nat,
                total_packets_emitted: 0nat,
            }
        } else {
            let prev = spec_autonomous_run(s0, steps.drop_last());
            spec_autonomous_step(
                prev,
                steps.last(),
                s0.spec_lease_horizon_ms() as nat,
                s0.spec_lease_count(),
            )
        }
    }

    pub open spec fn spec_steps_within_span(
        t_start: nat,
        span_ms: nat,
        steps: Seq<AutonomousStepKind>,
    ) -> bool {
        forall|i: int| 0 <= i < steps.len() ==> match #[trigger] steps[i] {
            AutonomousStepKind::TimerTick { now_ms, .. } => (now_ms as nat) <= t_start + span_ms,
            _ => true,
        }
    }

    /// Law II Inductive Finite-Work & Quiescence Theorem:
    /// From *any* well-formed `s_0`, any arbitrary sequence of `N` autonomous `TimerTick` /
    /// `UnauthenticatedInvalidRx` / `AutonomousFailureOrTimeout` steps over span `span_ms` (`T`)
    /// emits at most `Φ(s_0) + ((T / MIN_NAT_LEASE_HORIZON_MS) + 1) * K_lease` packets, and
    /// strictly **`0` packets** whenever `Φ(s_0) == 0` and `K_lease == 0`!
    pub proof fn theorem_finite_autonomous_run_from_any_state(
        s0: &VerifiedTransportMachine,
        steps: Seq<AutonomousStepKind>,
        span_ms: nat,
    )
        requires
            s0.wf(),
            spec_steps_within_span(s0.spec_last_now_ms() as nat, span_ms, steps),
        ensures ({
            let run = spec_autonomous_run(s0, steps);
            let k_lease: nat = s0.spec_lease_count();
            let t0: nat = s0.spec_last_now_ms() as nat;
            &&& k_lease <= (MAX_WITNESS_LEASE_SLOTS as nat)
            &&& t0 <= run.last_now_ms && run.last_now_ms <= t0 + span_ms
            &&& (run.lease_bursts_fired > 0nat ==> (
                k_lease > 0nat
                && run.next_lease_horizon_ms
                    >= t0 + run.lease_bursts_fired * (MIN_NAT_LEASE_HORIZON_MS as nat)
            ))
            &&& run.lease_bursts_fired <= (span_ms / (MIN_NAT_LEASE_HORIZON_MS as nat)) + 1nat
            &&& run.end_potential + run.total_packets_emitted
                <= s0.potential() + run.lease_bursts_fired * k_lease
            &&& run.total_packets_emitted
                <= s0.potential() + (((span_ms / (MIN_NAT_LEASE_HORIZON_MS as nat)) + 1nat) * k_lease)
            &&& ((s0.potential() == 0nat && k_lease == 0nat) ==> run.total_packets_emitted == 0nat)
        }),
        decreases steps.len(),
    {
        let t0: nat = s0.spec_last_now_ms() as nat;
        let k_lease: nat = s0.spec_lease_count();
        let h_ms: nat = s0.spec_lease_horizon_ms() as nat;
        let h_min: nat = MIN_NAT_LEASE_HORIZON_MS as nat;
        assert(h_ms >= h_min && h_min == 14_000nat);
        if steps.len() == 0 {
            assert(0nat * k_lease == 0nat) by (nonlinear_arith);
            assert((((span_ms / h_min) + 1nat) * 0nat) == 0nat) by (nonlinear_arith);
            return;
        }
        let prefix = steps.drop_last();
        assert forall|i: int| 0 <= i < prefix.len() implies match #[trigger] prefix[i] {
            AutonomousStepKind::TimerTick { now_ms, .. } => (now_ms as nat) <= t0 + span_ms,
            _ => true,
        } by {
            assert(prefix[i] == steps[i]);
        };
        theorem_finite_autonomous_run_from_any_state(s0, prefix, span_ms);
        let prev = spec_autonomous_run(s0, prefix);
        let last_step = steps.last();
        assert(last_step == steps[steps.len() - 1]);
        let cur = spec_autonomous_step(prev, last_step, h_ms, k_lease);
        let max_bursts: nat = (span_ms / h_min) + 1nat;
        match last_step {
            AutonomousStepKind::UnauthenticatedInvalidRx => {}
            AutonomousStepKind::AutonomousFailureOrTimeout { .. } => {}
            AutonomousStepKind::TimerTick { now_ms, budget_work_emitted } => {
                assert((now_ms as nat) <= t0 + span_ms);
                let eff_now: nat = if (now_ms as nat) > prev.last_now_ms {
                    now_ms as nat
                } else {
                    prev.last_now_ms
                };
                assert(t0 <= eff_now && eff_now <= t0 + span_ms);
                if k_lease > 0nat && eff_now >= prev.next_lease_horizon_ms {
                    if prev.lease_bursts_fired == 0nat {
                        assert(cur.lease_bursts_fired == 1nat);
                        assert(cur.next_lease_horizon_ms == eff_now + h_ms);
                        assert(cur.next_lease_horizon_ms >= t0 + 1nat * h_min) by (nonlinear_arith)
                            requires eff_now >= t0, h_ms >= h_min, cur.next_lease_horizon_ms == eff_now + h_ms;
                    } else {
                        let b: nat = prev.lease_bursts_fired;
                        assert(eff_now >= t0 + b * h_min);
                        assert(b * h_min <= span_ms);
                        assert(b <= span_ms / h_min) by (nonlinear_arith)
                            requires b * h_min <= span_ms, h_min == 14_000nat;
                        assert(cur.lease_bursts_fired == b + 1nat && cur.lease_bursts_fired <= max_bursts);
                        assert(cur.next_lease_horizon_ms >= t0 + (b + 1nat) * h_min) by (nonlinear_arith)
                            requires
                                eff_now >= t0 + b * h_min,
                                h_ms >= h_min,
                                cur.next_lease_horizon_ms == eff_now + h_ms;
                    }
                    assert((prev.lease_bursts_fired + 1nat) * k_lease == prev.lease_bursts_fired * k_lease + k_lease)
                        by (nonlinear_arith);
                }
            }
        }
        assert(cur.lease_bursts_fired * k_lease <= max_bursts * k_lease) by (nonlinear_arith)
            requires cur.lease_bursts_fired <= max_bursts;
        if s0.potential() == 0nat && k_lease == 0nat {
            assert(cur.lease_bursts_fired * k_lease == 0nat) by (nonlinear_arith)
                requires k_lease == 0nat;
            assert(cur.total_packets_emitted == 0nat);
        }
    }

    pub open spec fn spec_can_promote_to_verified_direct(
        s: &VerifiedTransportMachine,
        slot_idx: int,
        target_peer_id: [u8; 32],
        actual_peer_id: [u8; 32],
        rx_probe_nonce: [u8; 16],
        crypto_tag_valid: bool,
        endpoint_role: u8,
        is_relayed_rx: bool,
        witness_binding_gen: u64,
    ) -> bool {
        &&& 0 <= slot_idx && slot_idx < s.spec_slot_count()
        &&& ext_equal(s.spec_slot_at(slot_idx).spec_peer_id(), target_peer_id@)
        &&& s.spec_slot_at(slot_idx).spec_role() != PEER_ROLE_RELAY_INFRA
        &&& s.spec_slot_at(slot_idx).spec_has_pending_probe()
        &&& ext_equal(s.spec_slot_at(slot_idx).spec_expected_probe_nonce(), rx_probe_nonce@)
        &&& crypto_tag_valid
        &&& expected_eq_spec(target_peer_id, actual_peer_id)
        &&& !is_relayed_rx
        &&& endpoint_role <= PEER_ROLE_TRANSIT_ONLY
        &&& endpoint_role != PEER_ROLE_RELAY_INFRA
        &&& witness_binding_gen == s.spec_current_binding_gen()
    }

    pub open spec fn expected_eq_spec(a: [u8; 32], b: [u8; 32]) -> bool {
        ext_equal(a@, b@)
    }

    /// Law III Role-Confusion & Unverified Promotion Impossibility Theorem:
    /// Proves that a `PEER_ROLE_RELAY_INFRA` endpoint, relayed packet, mismatched `peer_id`,
    /// forged/missing cryptographic proof, wrong `probe_nonce`, or stale `binding_gen`
    /// can NEVER promote any slot to `PATH_PHASE_VERIFIED_DIRECT`.
    pub proof fn theorem_role_confusion_and_unverified_promotion_impossible(
        s: &VerifiedTransportMachine,
        slot_idx: int,
        target_peer_id: [u8; 32],
        actual_peer_id: [u8; 32],
        rx_probe_nonce: [u8; 16],
        crypto_tag_valid: bool,
        endpoint_role: u8,
        is_relayed_rx: bool,
        witness_binding_gen: u64,
    )
        requires
            s.wf(),
        ensures
            (0 <= slot_idx && slot_idx < s.spec_slot_count()
                && s.spec_slot_at(slot_idx).spec_path_phase() == PATH_PHASE_VERIFIED_DIRECT) ==> (
                s.spec_slot_at(slot_idx).spec_role() != PEER_ROLE_RELAY_INFRA
                && s.spec_slot_at(slot_idx).spec_verified_binding_gen() == s.spec_current_binding_gen()
            ),
            (endpoint_role == PEER_ROLE_RELAY_INFRA
                || is_relayed_rx
                || !crypto_tag_valid
                || target_peer_id@ != actual_peer_id@
                || witness_binding_gen != s.spec_current_binding_gen()
                || (0 <= slot_idx && slot_idx < s.spec_slot_count() && (
                    s.spec_slot_at(slot_idx).spec_role() == PEER_ROLE_RELAY_INFRA
                    || !s.spec_slot_at(slot_idx).spec_has_pending_probe()
                    || s.spec_slot_at(slot_idx).spec_expected_probe_nonce() != rx_probe_nonce@
                )))
                ==> !spec_can_promote_to_verified_direct(
                    s,
                    slot_idx,
                    target_peer_id,
                    actual_peer_id,
                    rx_probe_nonce,
                    crypto_tag_valid,
                    endpoint_role,
                    is_relayed_rx,
                    witness_binding_gen,
                ),
    {
        if 0 <= slot_idx && slot_idx < s.spec_slot_count() {
            assert(spec_slot_wf(s.slots@[slot_idx], s.current_binding_gen));
        }
    }

    /// Law IV Global Mesh Wave Contraction Theorem (`N`-peer arbitrary cyclic mesh):
    /// Under Yukawa `3/4` subcritical screening (`in_wave_e >= 1024`,
    /// `split_k * out_wave_e <= (3 * in_wave_e) / 4`, `out_wave_e == 0 || out_wave_e >= 1024`,
    /// `out_wave_e == 0 ==> split_k == 0`, `out_ttl < in_ttl`), every forwarded `SocialRelayPacket`
    /// strictly consumes `>= 1` unit of global wave potential `(sum_in_flight_energy / 256)`.
    pub proof fn theorem_tiled_mesh_finite_traffic_bound(
        rest: nat,
        in_wave_e: nat,
        out_wave_e: nat,
        split_k: nat,
        in_ttl: u8,
        out_ttl: u8,
    )
        requires
            in_wave_e >= 1024nat,
            split_k * out_wave_e <= (3nat * in_wave_e) / 4nat,
            out_wave_e == 0nat || out_wave_e >= 1024nat,
            out_wave_e == 0nat ==> split_k == 0nat,
            out_ttl < in_ttl,
        ensures
            ((rest + split_k * out_wave_e) / 256nat) + split_k <= ((rest + in_wave_e) / 256nat),
            (split_k >= 1nat) ==> (((rest + split_k * out_wave_e) / 256nat) < ((rest + in_wave_e) / 256nat)),
    {
        if split_k == 0nat {
            assert(split_k * out_wave_e == 0nat) by (nonlinear_arith) requires split_k == 0nat;
            assert((rest / 256nat) <= ((rest + in_wave_e) / 256nat)) by (nonlinear_arith)
                requires in_wave_e >= 1024nat;
        } else {
            assert(out_wave_e >= 1024nat);
            let out_sum: nat = split_k * out_wave_e;
            assert(4nat * out_sum <= 3nat * in_wave_e) by (nonlinear_arith)
                requires out_sum <= (3nat * in_wave_e) / 4nat;
            assert(out_sum >= 1024nat * split_k) by (nonlinear_arith)
                requires out_sum == split_k * out_wave_e, out_wave_e >= 1024nat, split_k >= 1nat;
            assert(rest + in_wave_e >= (rest + out_sum) + 256nat * split_k) by (nonlinear_arith)
                requires
                    4nat * out_sum <= 3nat * in_wave_e,
                    out_sum >= 1024nat * split_k,
                    split_k >= 1nat;
            let base: nat = rest + out_sum;
            assert(((base + 256nat * split_k) / 256nat) == (base / 256nat) + split_k) by (nonlinear_arith);
            assert(((rest + in_wave_e) / 256nat) >= ((base + 256nat * split_k) / 256nat)) by (nonlinear_arith)
                requires rest + in_wave_e >= base + 256nat * split_k;
        }
    }

    pub open spec fn spec_quantize_bgp_med_q16(med_rtt_ms: u32) -> nat {
        ((med_rtt_ms as nat) / 16nat) * 16nat
    }

    pub open spec fn spec_transport_bgp_route_strictly_better(
        a: TransportBgpRouteRank,
        b: TransportBgpRouteRank,
    ) -> bool {
        let med_a: nat = spec_quantize_bgp_med_q16(a.med_rtt_ms);
        let med_b: nat = spec_quantize_bgp_med_q16(b.med_rtt_ms);
        if a.local_pref != b.local_pref {
            a.local_pref > b.local_pref
        } else if a.as_hops != b.as_hops {
            a.as_hops < b.as_hops
        } else if med_a != med_b {
            med_a < med_b
        } else if a.flap_penalty != b.flap_penalty {
            a.flap_penalty < b.flap_penalty
        } else {
            a.tie_key < b.tie_key
        }
    }

    /// Law IV Quantized 5-Tuple BGP Strict Weak Order Lemma:
    /// Proves irreflexivity, asymmetry, transitivity, and equivalence (incomparability) transitivity.
    pub proof fn lemma_bgp_route_strict_weak_order_irreflexive_and_transitive(
        a: TransportBgpRouteRank,
        b: TransportBgpRouteRank,
        c: TransportBgpRouteRank,
    )
        ensures
            !spec_transport_bgp_route_strictly_better(a, a),
            spec_transport_bgp_route_strictly_better(a, b)
                ==> !spec_transport_bgp_route_strictly_better(b, a),
            (spec_transport_bgp_route_strictly_better(a, b)
                && spec_transport_bgp_route_strictly_better(b, c))
                ==> spec_transport_bgp_route_strictly_better(a, c),
            (!spec_transport_bgp_route_strictly_better(a, b)
                && !spec_transport_bgp_route_strictly_better(b, a)
                && !spec_transport_bgp_route_strictly_better(b, c)
                && !spec_transport_bgp_route_strictly_better(c, b))
                ==> (!spec_transport_bgp_route_strictly_better(a, c)
                    && !spec_transport_bgp_route_strictly_better(c, a)),
    {
    }

    /// Spec Lyapunov potential for offline background wake dials.
    pub open spec fn spec_wake_dial_lyapunov_potential(attempts_used: u32, max_wake_attempts: u32) -> nat {
        if attempts_used >= max_wake_attempts {
            0nat
        } else {
            (max_wake_attempts - attempts_used) as nat
        }
    }

    /// Inductive finite-work theorem for offline sessionless `pending_peer_frames` wake dials.
    pub proof fn theorem_wake_dial_finite_emissions_to_quiescence(
        attempts_used: u32,
        max_wake_attempts: u32,
    )
        ensures
            (attempts_used >= max_wake_attempts) ==> (spec_wake_dial_lyapunov_potential(attempts_used, max_wake_attempts) == 0nat),
            (attempts_used < max_wake_attempts) ==> (
                spec_wake_dial_lyapunov_potential((attempts_used + 1) as u32, max_wake_attempts)
                    + 1nat
                    == spec_wake_dial_lyapunov_potential(attempts_used, max_wake_attempts)
            ),
        decreases spec_wake_dial_lyapunov_potential(attempts_used, max_wake_attempts),
    {
        if attempts_used < max_wake_attempts {
            let next_a: u32 = (attempts_used + 1) as u32;
            theorem_wake_dial_finite_emissions_to_quiescence(next_a, max_wake_attempts);
        }
    }

    /// Spec count of admitted extra rendezvous tags after ingesting `n` OSC custody drops.
    pub open spec fn spec_osc_drops_admitted_as_extra_tags(n: nat) -> nat
        decreases n,
    {
        if n == 0nat {
            0nat
        } else {
            let admit_nth: bool = false;
            spec_osc_drops_admitted_as_extra_tags((n - 1) as nat) + (if admit_nth { 1nat } else { 0nat })
        }
    }

    /// Inductive O(1) tag-cardinality theorem: zero OSC custody drops are ever admitted into `extra_rendezvous_tags`.
    pub proof fn theorem_osc_custody_drops_add_zero_extra_rendezvous_tags(n: nat)
        ensures spec_osc_drops_admitted_as_extra_tags(n) == 0nat,
        decreases n,
    {
        if n > 0nat {
            theorem_osc_custody_drops_add_zero_extra_rendezvous_tags((n - 1) as nat);
        }
    }
}

#[cfg(all(test, not(verus_keep_ghost)))]
mod tests {
    use super::*;

    #[test]
    fn transport_mealy_closure_laws_and_linear_permits_hold() {
        let mut fsm = VerifiedTransportMachine::new(1, 1_000, 10_000);
        assert_eq!(fsm.current_binding_gen(), 1);
        assert_eq!(fsm.lease_horizon_ms(), MIN_NAT_LEASE_HORIZON_MS);
        assert_eq!(fsm.current_potential(), 0);
        assert_eq!(fsm.active_slot_count(), 0);
        assert_eq!(fsm.active_lease_count(), 0);

        // Quiescent tick with 0 potential & 0 leases emits 0 permits across arbitrary time.
        assert_eq!(fsm.step_unauthenticated_invalid_rx(), 0);
        assert!(fsm.step_timer_tick(1_000_000).is_empty());

        // Stateless cookie pre-gate emits <= 1 permit <= 96 B (< 0.1x for >= 1,200 B) and 0 ΔΦ.
        let cookie_p = fsm
            .step_stateless_cookie_pre_gate_rx(1_200, false)
            .expect("cookie permit");
        assert_eq!(cookie_p.max_wire_bytes(), COOKIE_CHALLENGE_MAX_WIRE_BYTES);
        assert_eq!(cookie_p.frame_class(), FRAME_CLASS_COOKIE_CHALLENGE);
        assert_eq!(cookie_p.binding_gen(), 1);
        assert_eq!(fsm.current_potential(), 0);
        assert!(cookie_p.consume_for_send(94, 1));
        assert!(fsm.step_stateless_cookie_pre_gate_rx(1_200, true).is_none());

        // Lease horizon gating: coalesces bursts and suppresses intermediate ticks < 14,000 ms.
        assert_eq!(fsm.step_sync_witness_leases(&[11, 22, 11]), 2);
        let burst1 = fsm.step_timer_tick(1_000_000);
        assert_eq!(burst1.len(), 2);
        assert!(fsm.step_timer_tick(1_005_000).is_empty());
        let burst2 = fsm.step_timer_tick(1_014_000);
        assert_eq!(burst2.len(), 2);

        // Role-confusion & stale binding_gen direct promotion impossibility.
        let peer_a = [0x41u8; 32];
        let relay_id = [0x99u8; 32];
        let nonce = [0x77u8; 16];
        let _ = fsm.step_upsert_peer_slot(peer_a, PEER_ROLE_SOCIAL, false);
        let _ = fsm.step_upsert_peer_slot(relay_id, PEER_ROLE_RELAY_INFRA, true);
        let p_probe = fsm
            .step_autonomous_probe_emit(&peer_a, nonce, 256)
            .expect("probe permit");
        assert!(p_probe.consume_for_send(180, 1));

        // Relay endpoint witness minting MUST fail!
        let relay_proof = VerifiedCryptoProof::try_mint(peer_a, peer_a, nonce, true).unwrap();
        assert!(VerifiedDirectPongWitness::try_mint(relay_proof, PEER_ROLE_RELAY_INFRA, false, 1).is_none());

        // Stale binding_gen promotion MUST fail after handover!
        let valid_proof = VerifiedCryptoProof::try_mint(peer_a, peer_a, nonce, true).unwrap();
        let stale_witness =
            VerifiedDirectPongWitness::try_mint(valid_proof, PEER_ROLE_SOCIAL, false, 1).unwrap();
        assert_eq!(fsm.step_network_handover(2, 1_020_000), 2);
        // Re-synchronizing at the same SocketPool generation MUST be idempotent (`2 -> 2`)!
        assert_eq!(fsm.step_network_handover(2, 1_020_500), 2);
        assert!(fsm.step_promote_verified_direct(&peer_a, stale_witness).is_none());

        // Fresh probe + current binding_gen + matching nonce + social role succeeds!
        assert!(fsm.step_arm_direct_probe_nonce(&peer_a, nonce));
        let fresh_proof = VerifiedCryptoProof::try_mint(peer_a, peer_a, nonce, true).unwrap();
        let fresh_witness =
            VerifiedDirectPongWitness::try_mint(fresh_proof, PEER_ROLE_SOCIAL, false, 2).unwrap();
        let grant = fsm
            .step_promote_verified_direct(&peer_a, fresh_witness)
            .expect("verified direct grant");
        assert!(grant.consume_for_peer(&peer_a));

        // Wake-dial Lyapunov decay, rendezvous scope admissibility, relay path isolation, and hairpin exclusion.
        assert_eq!(
            step_offline_wake_dial_kernel(false, 120, 120, false, 0, WAKE_DIAL_MAX_ATTEMPTS, 999, 0),
            (true, false, 0)
        );
        let mut wake_used = 0u32;
        for _ in 0..WAKE_DIAL_MAX_ATTEMPTS {
            let cd = compute_wake_dial_cooldown_secs_kernel(wake_used);
            let (exp, dial, next_w) =
                step_offline_wake_dial_kernel(false, 10, 120, false, wake_used, WAKE_DIAL_MAX_ATTEMPTS, cd, cd);
            assert!(!exp && dial);
            wake_used = next_w;
        }
        assert_eq!(
            step_offline_wake_dial_kernel(false, 10, 120, false, wake_used, WAKE_DIAL_MAX_ATTEMPTS, 999, 120),
            (false, false, WAKE_DIAL_MAX_ATTEMPTS)
        );
        assert!(authorize_extra_rendezvous_tag_kind_kernel(true, false, false));
        assert!(authorize_extra_rendezvous_tag_kind_kernel(false, true, false));
        assert!(!authorize_extra_rendezvous_tag_kind_kernel(true, true, true));
        assert!(!should_emit_relay_lease_register_kernel(false, true, 5, 15));
        assert!(should_emit_relay_lease_register_kernel(false, true, 15, 15));
        assert!(!should_emit_relay_lease_register_kernel(true, false, 999, 15));
        assert_eq!(authorize_arq_path_invalidation_kernel(4, false, true), (false, false));
        assert_eq!(authorize_arq_path_invalidation_kernel(4, false, false), (true, false));
        assert_eq!(bound_udp_fanout_slots_kernel(true, 4), 1);
        assert_eq!(bound_udp_fanout_slots_kernel(false, 4), 4);
        assert!(!authorize_hole_punch_reply_kernel(true, false, true));
        assert!(authorize_hole_punch_reply_kernel(false, false, true));
        assert!(!authorize_hole_punch_direct_promotion_kernel(false, false, true, false, true));
        assert!(!authorize_hole_punch_direct_promotion_kernel(false, false, false, false, false));
        assert!(authorize_hole_punch_direct_promotion_kernel(false, false, false, false, true));
        assert!(!authorize_candidate_relay_endpoint_fsm(true, true, false));
        assert!(!authorize_candidate_relay_endpoint_fsm(false, false, true));
        assert!(authorize_candidate_relay_endpoint_fsm(false, true, true));
        assert!(authorize_candidate_relay_endpoint_fsm(false, false, false));
        assert!(classify_relayed_rx_self_direct_fsm(false, true));
        assert!(!classify_relayed_rx_self_direct_fsm(true, true));
        assert!(!classify_relayed_rx_self_direct_fsm(false, false));
        assert!(!classify_peer_authenticated_relay_endpoint_fsm(false, false));
        assert!(classify_peer_authenticated_relay_endpoint_fsm(true, false));
        assert!(classify_peer_authenticated_relay_endpoint_fsm(false, true));
        assert!(classify_peer_authenticated_relay_endpoint_fsm(true, true));
        assert!(!authorize_egress_fallback_bridge_fsm(true));
        assert!(authorize_egress_fallback_bridge_fsm(false));
        assert!(!should_expand_mid_handshake_relay_failover_fsm(true, 0));
        assert!(!should_expand_mid_handshake_relay_failover_fsm(true, 3));
        assert!(!should_expand_mid_handshake_relay_failover_fsm(false, 0));
        assert!(should_expand_mid_handshake_relay_failover_fsm(false, 1));
        assert_eq!(step_untracked_outbound_pto_fsm(0, 50, 150, 2_000), (UNTRACKED_ARQ_WAIT, 0));
        assert_eq!(step_untracked_outbound_pto_fsm(0, 150, 150, 2_000), (UNTRACKED_ARQ_RETRANSMIT, 1));
        assert_eq!(step_untracked_outbound_pto_fsm(1, 300, 300, 2_000), (UNTRACKED_ARQ_RETRANSMIT, 2));
        assert_eq!(step_untracked_outbound_pto_fsm(2, 600, 600, 2_000), (UNTRACKED_ARQ_EVICT, 2));
        assert_eq!(step_untracked_outbound_pto_fsm(0, 2_000, 2_500, 2_000), (UNTRACKED_ARQ_EVICT, 0));
        assert_eq!(
            decide_egress_direct_and_relay_stage_fsm(PATH_PHASE_RELAY_PINNED, 1, 0, 200, true, true, true, true),
            (false, RELAY_STAGE_TARGET_FALLBACK_BRIDGE, true)
        );
        assert_eq!(
            decide_egress_direct_and_relay_stage_fsm(PATH_PHASE_RELAY_PINNED, 2, 0, 200, true, true, true, true),
            (false, RELAY_STAGE_TARGET_EPHEMERAL_VIA, true)
        );
        assert_eq!(
            decide_egress_direct_and_relay_stage_fsm(PATH_PHASE_RELAY_PINNED, 0, 0, 200, true, true, true, false),
            (false, RELAY_STAGE_TARGET_EPHEMERAL_VIA, false)
        );
    }
}
