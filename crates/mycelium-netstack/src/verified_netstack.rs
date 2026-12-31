// SPDX-License-Identifier: AGPL-3.0-or-later
#![cfg_attr(not(verus_keep_ghost), forbid(unsafe_code))]
#![allow(unexpected_cfgs)]
//! Single-AST Verus-Verified Sans-I/O Mealy Machine for Layer 4 (`mycelium-netstack::verified_netstack`).
//!
//! Unifies Woronin-body ATP metabolic control (`SeptalPoreController`) and the static 512-frame
//! virtual IPv6 slab pool (`Slab512`) into [`VerifiedSeptalNetstackMachine`] with linear
//! [`UlaIpv6AntiSpoofWitness`] ingress gating.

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

macro_rules! dual_verified_const {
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
                $vis fn $name ( $( $arg : $arg_ty ),* ) -> ( $ret_name : $ret_ty )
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
    /// Guaranteed RFC 8200 IPv6 minimum link MTU for `mycelium-netstack` (`1,280 B`).
    pub const NETSTACK_MTU: usize = 1_280;
    /// Global static frame pool capacity (`512` frames * `1,280 B` = `640 KiB`).
    pub const NETSTACK_SLAB_CAPACITY: usize = 512;
    /// Hard per-peer frame reservation ceiling (`64` frames * `1,280 B` = `80 KiB`).
    pub const MAX_PEER_SLAB_FRAMES: usize = 64;
    /// Hard per-peer RX slab frame cap (`64` * `1,280 B` = `80 KiB`).
    pub const MAX_PEER_RX_FRAMES: usize = 64;
    /// Hard per-peer out-of-order TCP sequence gap cap (`8`).
    pub const MAX_PEER_TCP_GAPS: usize = 8;
    /// Hard per-peer concurrent HTTP/2 stream cap (`8`).
    pub const MAX_PEER_HTTP2_STREAMS: usize = 8;
    /// Initial Woronin-body ATP balance for each peer session (`1,000,000`).
    pub const ATP_INITIAL: u32 = 1_000_000;
    /// Maximum Woronin-body ATP balance (`4,000,000`).
    pub const ATP_MAX: u32 = 4_000_000;
    /// ATP synthesized per contiguous verified payload byte (`+4 ATP/byte`).
    pub const ATP_SYNTHESIS_PER_BYTE: u32 = 4;
    /// ATP drained per KiB of pinned out-of-order reassembly bytes every `100 ms` tick (`16 ATP/KiB`).
    pub const ATP_DRAIN_PER_KIB_TICK: u32 = 16;
    /// Maximum additional quadratic osmotic turgor ATP drain per KiB at `100%` global slab occupancy (`64`).
    pub const OSMOTIC_TURGOR_MAX_EXTRA_DRAIN_PER_KIB: u32 = 64;
    /// Cooldown duration in milliseconds for `SeptalState::ReversiblePlug` (`300 s`).
    pub const REVERSIBLE_PLUG_COOLDOWN_MS: u64 = 300_000;
    /// Maximum permitted `ruzstd` decompression expansion ratio (`16:1`).
    pub const ZSTD_MAX_EXPANSION_RATIO: usize = 16;
    /// Hard control-frame decompressed ceiling (`65,536 B` = `64 KiB`).
    pub const CONTROL_FRAME_MAX_BYTES: usize = 65_536;
    /// First octet of the `fd4d:7963::/32` Mycelium Device-AS ULA prefix (`0xfd`).
    pub const MYCELIUM_ULA_B0: u8 = 0xfd;
    /// Second octet of the `fd4d:7963::/32` Mycelium Device-AS ULA prefix (`0x4d`).
    pub const MYCELIUM_ULA_B1: u8 = 0x4d;
    /// Third octet of the `fd4d:7963::/32` Mycelium Device-AS ULA prefix (`0x79`).
    pub const MYCELIUM_ULA_B2: u8 = 0x79;
    /// Fourth octet of the `fd4d:7963::/32` Mycelium Device-AS ULA prefix (`0x63`).
    pub const MYCELIUM_ULA_B3: u8 = 0x63;
    /// Turgor rupture guard result code: no rupture (`0`).
    pub const TURGOR_NONE: u8 = 0;
    /// Turgor rupture guard result code: zstd expansion bomb (`1`).
    pub const TURGOR_ZSTD_BOMB: u8 = 1;
    /// Turgor rupture guard result code: control frame ceiling exceeded (`2`).
    pub const TURGOR_CONTROL_CEILING: u8 = 2;
    /// Turgor rupture guard result code: Bao integrity failure (`3`).
    pub const TURGOR_BAO_FAILURE: u8 = 3;
    /// Septal pore phase tag: open and metabolically active (`0`).
    pub const SEPTAL_PHASE_OPEN: u8 = 0;
    /// Septal pore phase tag: reversibly occluded after ATP exhaustion (`1`).
    pub const SEPTAL_PHASE_REVERSIBLE_PLUG: u8 = 1;
    /// Septal pore phase tag: permanently occluded after turgor rupture (`2`).
    pub const SEPTAL_PHASE_PERMANENT_PLUG: u8 = 2;
}

dual_linear_structs! {
    /// Linear unforgeable Law-III witness proving an inner `fd4d:7963::/32` IPv6 source address
    /// matches the lower 96 bits of the authenticated transport peer's 256-bit `PeerId`.
    #[derive(PartialEq, Eq)]
    pub struct UlaIpv6AntiSpoofWitness {
        verified_ula_tag: u8,
    }

    /// Output of a single `100 ms` sans-I/O metabolic tick on [`VerifiedSeptalNetstackMachine`].
    #[derive(Copy, Clone, PartialEq, Eq)]
    pub struct SeptalTickStepOutcome {
        pub phase_tag: u8,
        pub atp_balance: u32,
        pub reopen_at_ms: u64,
        pub reclaimed_frames: usize,
        pub ticks_halted: bool,
    }

    /// Unified single-AST Woronin-body ATP + 512-frame Slab Mealy Machine.
    ///
    /// All fields are strictly private to enforce Law I conservation and bounds:
    /// - `peer_frames + other_peers_frames + free_frames == 512` (`peer_frames <= 64`),
    /// - `tcp_gaps <= 8`, `h2_streams <= 8`, `atp_balance <= 4_000_000`,
    /// - `Plugged` states hold `0` frames, `0` ATP, `0` gaps, `0` streams, and `0` OOO pinned bytes.
    #[derive(Clone, PartialEq, Eq)]
    pub struct VerifiedSeptalNetstackMachine {
        phase_tag: u8,
        rupture_code: u8,
        reopen_at_ms: u64,
        atp_balance: u32,
        peer_frames: usize,
        other_peers_frames: usize,
        free_frames: usize,
        tcp_gaps: usize,
        h2_streams: usize,
        ooo_pinned_bytes: usize,
    }
}

#[cfg(verus_keep_ghost)]
verus! {
    pub open spec fn ipv6_src_matches_peer_spec(src_ipv6: Seq<u8>, auth_peer_id: Seq<u8>) -> bool {
        &&& src_ipv6.len() == 16
        &&& auth_peer_id.len() == 32
        &&& src_ipv6[0] == MYCELIUM_ULA_B0
        &&& src_ipv6[1] == MYCELIUM_ULA_B1
        &&& src_ipv6[2] == MYCELIUM_ULA_B2
        &&& src_ipv6[3] == MYCELIUM_ULA_B3
        &&& (forall|i: int| 0 <= i < 12 ==> #[trigger] src_ipv6[4 + i] == auth_peer_id[20 + i])
    }

    impl UlaIpv6AntiSpoofWitness {
        pub closed spec fn wf(&self) -> bool {
            self.verified_ula_tag == 1u8
        }
    }

    impl VerifiedSeptalNetstackMachine {
        pub closed spec fn spec_phase_tag(&self) -> u8 { self.phase_tag }
        pub closed spec fn spec_rupture_code(&self) -> u8 { self.rupture_code }
        pub closed spec fn spec_reopen_at_ms(&self) -> u64 { self.reopen_at_ms }
        pub closed spec fn spec_atp(&self) -> u32 { self.atp_balance }
        pub closed spec fn spec_peer_frames(&self) -> usize { self.peer_frames }
        pub closed spec fn spec_other_peers_frames(&self) -> usize { self.other_peers_frames }
        pub closed spec fn spec_free_frames(&self) -> usize { self.free_frames }
        pub closed spec fn spec_tcp_gaps(&self) -> usize { self.tcp_gaps }
        pub closed spec fn spec_h2_streams(&self) -> usize { self.h2_streams }
        pub closed spec fn spec_ooo_pinned_bytes(&self) -> usize { self.ooo_pinned_bytes }

        pub open spec fn spec_needs_tick(&self) -> bool {
            self.spec_phase_tag() == SEPTAL_PHASE_OPEN && self.spec_ooo_pinned_bytes() > 0usize
        }

        /// Law I invariant: 512-frame conservation (`peer_frames + other_peers_frames + free_frames == 512`),
        /// per-peer `<= 64` frames, `tcp_gaps <= 8`, `h2_streams <= 8`, `atp <= 4_000_000`,
        /// and strict zero-resource quiescence whenever occluded (`phase_tag != SEPTAL_PHASE_OPEN`).
        pub closed spec fn wf(&self) -> bool {
            &&& (self.peer_frames as nat) + (self.other_peers_frames as nat) + (self.free_frames as nat)
                == (NETSTACK_SLAB_CAPACITY as nat)
            &&& self.peer_frames <= MAX_PEER_SLAB_FRAMES
            &&& self.other_peers_frames <= NETSTACK_SLAB_CAPACITY
            &&& self.free_frames <= NETSTACK_SLAB_CAPACITY
            &&& self.tcp_gaps <= MAX_PEER_TCP_GAPS
            &&& self.h2_streams <= MAX_PEER_HTTP2_STREAMS
            &&& self.atp_balance <= ATP_MAX
            &&& self.phase_tag <= SEPTAL_PHASE_PERMANENT_PLUG
            &&& (self.phase_tag == SEPTAL_PHASE_OPEN ==> (
                self.atp_balance > 0u32
                && self.rupture_code == TURGOR_NONE
                && self.reopen_at_ms == 0u64
            ))
            &&& (self.phase_tag != SEPTAL_PHASE_OPEN ==> (
                self.atp_balance == 0u32
                && self.peer_frames == 0usize
                && self.tcp_gaps == 0usize
                && self.h2_streams == 0usize
                && self.ooo_pinned_bytes == 0usize
            ))
            &&& (self.phase_tag == SEPTAL_PHASE_REVERSIBLE_PLUG ==> self.rupture_code == TURGOR_NONE)
            &&& (self.phase_tag == SEPTAL_PHASE_PERMANENT_PLUG ==> (
                1u8 <= self.rupture_code
                && self.rupture_code <= TURGOR_BAO_FAILURE
                && self.reopen_at_ms == 0u64
            ))
        }

        pub proof fn lemma_wf_bounds(&self)
            requires self.wf(),
            ensures
                (self.spec_peer_frames() as nat)
                    + (self.spec_other_peers_frames() as nat)
                    + (self.spec_free_frames() as nat) == (NETSTACK_SLAB_CAPACITY as nat),
                self.spec_peer_frames() <= MAX_PEER_SLAB_FRAMES,
                self.spec_tcp_gaps() <= MAX_PEER_TCP_GAPS,
                self.spec_h2_streams() <= MAX_PEER_HTTP2_STREAMS,
                self.spec_atp() <= ATP_MAX,
                self.spec_phase_tag() != SEPTAL_PHASE_OPEN ==> (
                    self.spec_atp() == 0u32
                    && self.spec_peer_frames() == 0usize
                    && self.spec_tcp_gaps() == 0usize
                    && self.spec_h2_streams() == 0usize
                    && !self.spec_needs_tick()
                ),
        {
        }
    }
}

dual_verified_const! {
    /// Compute Woronin-body `100 ms` ATP drain for `pinned_kib` KiB of out-of-order
    /// segments under global slab occupancy `global_pinned_frames / global_max_frames`:
    /// `drain = pinned_kib * (16 + floor(64 * (used / max)^2))`.
    #[inline]
    #[must_use]
    #[allow(clippy::manual_checked_ops)]
    pub const fn osmotic_turgor_atp_drain(
        pinned_kib: u64,
        global_pinned_frames: usize,
        global_max_frames: usize,
    ) -> (drain: u64)
        requires []
        ensures [
            pinned_kib == 0u64 ==> drain == 0u64,
            pinned_kib > 0u64 ==> drain >= 16u64,
            (pinned_kib <= 1_000_000u64 && global_max_frames > 0 && global_pinned_frames <= global_max_frames) ==> (
                drain >= pinned_kib * (ATP_DRAIN_PER_KIB_TICK as u64)
                && drain <= pinned_kib * ((ATP_DRAIN_PER_KIB_TICK + OSMOTIC_TURGOR_MAX_EXTRA_DRAIN_PER_KIB) as u64)
            ),
        ]
    {
        if pinned_kib == 0 {
            return 0;
        }
        verus_proof! {
            assert((pinned_kib as nat) * (ATP_DRAIN_PER_KIB_TICK as nat) >= 16nat
                && (pinned_kib as nat) * (ATP_DRAIN_PER_KIB_TICK as nat) <= (u64::MAX as nat) * 16nat
                && (pinned_kib as nat) * (OSMOTIC_TURGOR_MAX_EXTRA_DRAIN_PER_KIB as nat) <= (u64::MAX as nat) * 64nat
                && (u64::MAX as nat) * 80nat <= (u128::MAX as nat))
                by (nonlinear_arith)
                requires
                    pinned_kib >= 1u64,
                    ATP_DRAIN_PER_KIB_TICK == 16u32,
                    OSMOTIC_TURGOR_MAX_EXTRA_DRAIN_PER_KIB == 64u32,
                    (u64::MAX as nat) == 0xFFFF_FFFF_FFFF_FFFFnat,
                    (u128::MAX as nat) == 0xFFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFFnat;
        }
        let baseline: u128 = (pinned_kib as u128) * (ATP_DRAIN_PER_KIB_TICK as u128);
        let base_extra: u128 = (pinned_kib as u128) * (OSMOTIC_TURGOR_MAX_EXTRA_DRAIN_PER_KIB as u128);
        let extra: u128 = if global_pinned_frames == 0 {
            0u128
        } else if global_max_frames == 0 || global_pinned_frames >= global_max_frames {
            base_extra
        } else if global_max_frames <= (1usize << 28) {
            let used = global_pinned_frames as u128;
            let max = global_max_frames as u128;
            verus_proof! {
                assert((1usize << 28) == 268_435_456usize) by (bit_vector);
                assert(used < max && max <= 268_435_456u128 && max > 0u128);
                assert((base_extra as nat) <= (u64::MAX as nat) * 64nat
                    && (max as nat) * (max as nat) <= (u128::MAX as nat)
                    && (base_extra as nat) * (used as nat) <= (u128::MAX as nat)
                    && (base_extra as nat) * (used as nat) * (used as nat) <= (u128::MAX as nat)
                    && ((base_extra as nat) * (used as nat) * (used as nat)) / ((max as nat) * (max as nat)) <= (base_extra as nat))
                    by (nonlinear_arith)
                    requires
                        base_extra == (pinned_kib as u128) * (OSMOTIC_TURGOR_MAX_EXTRA_DRAIN_PER_KIB as u128),
                        OSMOTIC_TURGOR_MAX_EXTRA_DRAIN_PER_KIB == 64u32,
                        used < max,
                        max <= 268_435_456u128,
                        (u64::MAX as nat) == 0xFFFF_FFFF_FFFF_FFFFnat,
                        (u128::MAX as nat) == 0xFFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFFnat;
            }
            let p1 = base_extra * used;
            let p2 = p1 * used;
            let d2 = max * max;
            verus_proof! {
                assert(d2 > 0u128 && (p2 as nat) / (d2 as nat) <= (base_extra as nat)) by (nonlinear_arith)
                    requires
                        d2 == max * max,
                        max > 0u128,
                        (p2 as nat) == (base_extra as nat) * (used as nat) * (used as nat),
                        ((base_extra as nat) * (used as nat) * (used as nat)) / ((max as nat) * (max as nat)) <= (base_extra as nat);
            }
            p2 / d2
        } else {
            let used = global_pinned_frames as u128;
            let max = global_max_frames as u128;
            verus_proof! {
                assert((1usize << 28) == 268_435_456usize) by (bit_vector);
                assert(used < max && max > 268_435_456u128);
                assert((used << 28) == used * 268_435_456u128 && (used * 268_435_456u128) <= (u64::MAX as u128) * 268_435_456u128)
                    by (bit_vector)
                    requires used <= (u64::MAX as u128);
            }
            let num_q28 = used << 28;
            let r_q28 = num_q28 / max;
            verus_proof! {
                assert((r_q28 as nat) < 268_435_456nat) by (nonlinear_arith)
                    requires
                        r_q28 == num_q28 / max,
                        (num_q28 as nat) == (used as nat) * 268_435_456nat,
                        used < max,
                        max > 0u128;
                assert((base_extra as nat) <= (u64::MAX as nat) * 64nat
                    && (base_extra as nat) * (r_q28 as nat) <= (u128::MAX as nat)
                    && (base_extra as nat) * (r_q28 as nat) * (r_q28 as nat) <= (u128::MAX as nat))
                    by (nonlinear_arith)
                    requires
                        base_extra == (pinned_kib as u128) * (OSMOTIC_TURGOR_MAX_EXTRA_DRAIN_PER_KIB as u128),
                        OSMOTIC_TURGOR_MAX_EXTRA_DRAIN_PER_KIB == 64u32,
                        (r_q28 as nat) < 268_435_456nat,
                        (u64::MAX as nat) == 0xFFFF_FFFF_FFFF_FFFFnat,
                        (u128::MAX as nat) == 0xFFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFFnat;
            }
            let p1 = base_extra * r_q28;
            let prod_q56 = p1 * r_q28;
            verus_proof! {
                assert((prod_q56 >> 56) == prod_q56 / 72_057_594_037_927_936u128) by (bit_vector);
                assert(((prod_q56 / 72_057_594_037_927_936u128) as nat) <= (base_extra as nat))
                    by (nonlinear_arith)
                    requires
                        (prod_q56 as nat) == (base_extra as nat) * (r_q28 as nat) * (r_q28 as nat),
                        (r_q28 as nat) < 268_435_456nat,
                        268_435_456nat * 268_435_456nat == 72_057_594_037_927_936nat;
            }
            prod_q56 >> 56
        };
        verus_proof! {
            assert(extra <= (pinned_kib as u128) * (OSMOTIC_TURGOR_MAX_EXTRA_DRAIN_PER_KIB as u128)) by (nonlinear_arith)
                requires
                    OSMOTIC_TURGOR_MAX_EXTRA_DRAIN_PER_KIB == 64u32,
                    extra <= (base_extra as u128),
                    base_extra == (pinned_kib as u128) * (OSMOTIC_TURGOR_MAX_EXTRA_DRAIN_PER_KIB as u128);
            assert((baseline + extra) >= (pinned_kib as u128) * (ATP_DRAIN_PER_KIB_TICK as u128)
                && (baseline + extra) >= 16u128
                && (baseline + extra) <= (pinned_kib as u128) * ((ATP_DRAIN_PER_KIB_TICK + OSMOTIC_TURGOR_MAX_EXTRA_DRAIN_PER_KIB) as u128)
                && (pinned_kib <= 1_000_000u64 ==> (baseline + extra) <= (u64::MAX as u128))) by (nonlinear_arith)
                requires
                    pinned_kib >= 1u64,
                    ATP_DRAIN_PER_KIB_TICK == 16u32,
                    OSMOTIC_TURGOR_MAX_EXTRA_DRAIN_PER_KIB == 64u32,
                    baseline == (pinned_kib as u128) * (ATP_DRAIN_PER_KIB_TICK as u128),
                    extra <= (pinned_kib as u128) * (OSMOTIC_TURGOR_MAX_EXTRA_DRAIN_PER_KIB as u128),
                    (u64::MAX as nat) == 0xFFFF_FFFF_FFFF_FFFFnat;
        }
        let total = baseline + extra;
        if total > (u64::MAX as u128) {
            u64::MAX
        } else {
            total as u64
        }
    }
}

dual_impl_verified! {
    impl UlaIpv6AntiSpoofWitness {
        /// Mint a Law-III [`UlaIpv6AntiSpoofWitness`] iff `src_ipv6` is in `fd4d:7963::/32`
        /// and its lower 96 bits match bytes `[20..32]` of `auth_peer_id`.
        #[inline]
        #[must_use]
        pub fn try_verify(
            src_ipv6: &[u8],
            auth_peer_id: &[u8],
        ) -> (res: Option<UlaIpv6AntiSpoofWitness>)
            requires []
            ensures [
                res.is_some() <==> ipv6_src_matches_peer_spec(src_ipv6@, auth_peer_id@),
                match res {
                    Some(w) => w.wf(),
                    None => true,
                },
            ]
        {
            if src_ipv6.len() != 16 || auth_peer_id.len() != 32 {
                return None;
            }
            let ok = src_ipv6[0] == MYCELIUM_ULA_B0
                && src_ipv6[1] == MYCELIUM_ULA_B1
                && src_ipv6[2] == MYCELIUM_ULA_B2
                && src_ipv6[3] == MYCELIUM_ULA_B3
                && src_ipv6[4] == auth_peer_id[20]
                && src_ipv6[5] == auth_peer_id[21]
                && src_ipv6[6] == auth_peer_id[22]
                && src_ipv6[7] == auth_peer_id[23]
                && src_ipv6[8] == auth_peer_id[24]
                && src_ipv6[9] == auth_peer_id[25]
                && src_ipv6[10] == auth_peer_id[26]
                && src_ipv6[11] == auth_peer_id[27]
                && src_ipv6[12] == auth_peer_id[28]
                && src_ipv6[13] == auth_peer_id[29]
                && src_ipv6[14] == auth_peer_id[30]
                && src_ipv6[15] == auth_peer_id[31];
            verus_proof! {
                if ok {
                    assert forall|i: int| 0 <= i < 12 implies #[trigger] src_ipv6@[4 + i] == auth_peer_id@[20 + i] by {
                        if i == 0 { assert(src_ipv6@[4] == auth_peer_id@[20]); }
                        else if i == 1 { assert(src_ipv6@[5] == auth_peer_id@[21]); }
                        else if i == 2 { assert(src_ipv6@[6] == auth_peer_id@[22]); }
                        else if i == 3 { assert(src_ipv6@[7] == auth_peer_id@[23]); }
                        else if i == 4 { assert(src_ipv6@[8] == auth_peer_id@[24]); }
                        else if i == 5 { assert(src_ipv6@[9] == auth_peer_id@[25]); }
                        else if i == 6 { assert(src_ipv6@[10] == auth_peer_id@[26]); }
                        else if i == 7 { assert(src_ipv6@[11] == auth_peer_id@[27]); }
                        else if i == 8 { assert(src_ipv6@[12] == auth_peer_id@[28]); }
                        else if i == 9 { assert(src_ipv6@[13] == auth_peer_id@[29]); }
                        else if i == 10 { assert(src_ipv6@[14] == auth_peer_id@[30]); }
                        else { assert(src_ipv6@[15] == auth_peer_id@[31]); }
                    };
                } else {
                    if src_ipv6@[4int] != auth_peer_id@[20int] { assert(src_ipv6@[4int + 0int] != auth_peer_id@[20int + 0int]); }
                    else if src_ipv6@[5int] != auth_peer_id@[21int] { assert(src_ipv6@[4int + 1int] != auth_peer_id@[20int + 1int]); }
                    else if src_ipv6@[6int] != auth_peer_id@[22int] { assert(src_ipv6@[4int + 2int] != auth_peer_id@[20int + 2int]); }
                    else if src_ipv6@[7int] != auth_peer_id@[23int] { assert(src_ipv6@[4int + 3int] != auth_peer_id@[20int + 3int]); }
                    else if src_ipv6@[8int] != auth_peer_id@[24int] { assert(src_ipv6@[4int + 4int] != auth_peer_id@[20int + 4int]); }
                    else if src_ipv6@[9int] != auth_peer_id@[25int] { assert(src_ipv6@[4int + 5int] != auth_peer_id@[20int + 5int]); }
                    else if src_ipv6@[10int] != auth_peer_id@[26int] { assert(src_ipv6@[4int + 6int] != auth_peer_id@[20int + 6int]); }
                    else if src_ipv6@[11int] != auth_peer_id@[27int] { assert(src_ipv6@[4int + 7int] != auth_peer_id@[20int + 7int]); }
                    else if src_ipv6@[12int] != auth_peer_id@[28int] { assert(src_ipv6@[4int + 8int] != auth_peer_id@[20int + 8int]); }
                    else if src_ipv6@[13int] != auth_peer_id@[29int] { assert(src_ipv6@[4int + 9int] != auth_peer_id@[20int + 9int]); }
                    else if src_ipv6@[14int] != auth_peer_id@[30int] { assert(src_ipv6@[4int + 10int] != auth_peer_id@[20int + 10int]); }
                    else if src_ipv6@[15int] != auth_peer_id@[31int] { assert(src_ipv6@[4int + 11int] != auth_peer_id@[20int + 11int]); }
                }
            }
            if ok {
                Some(UlaIpv6AntiSpoofWitness { verified_ula_tag: 1 })
            } else {
                None
            }
        }
    }
}

dual_verified! {
    /// Verified inner IPv6 `fd4d:7963::/32` ingress anti-spoof admission gate backed by
    /// [`UlaIpv6AntiSpoofWitness::try_verify`].
    #[inline]
    #[must_use]
    pub fn verify_inner_ipv6_ingress_anti_spoof(
        src_ipv6: &[u8],
        auth_peer_id: &[u8],
        peer_is_open: bool,
    ) -> (admitted: bool)
        requires []
        ensures [
            admitted <==> (peer_is_open && ipv6_src_matches_peer_spec(src_ipv6@, auth_peer_id@)),
        ]
    {
        if !peer_is_open {
            return false;
        }
        UlaIpv6AntiSpoofWitness::try_verify(src_ipv6, auth_peer_id).is_some()
    }
}

dual_impl_verified! {
    impl VerifiedSeptalNetstackMachine {
        /// Construct a quiescent, open Woronin septal + 512-frame slab machine
        /// (`atp = 1_000_000`, `free_frames = 512`, `0` idle ticks).
        #[inline]
        #[must_use]
        pub fn new() -> (m: Self)
            requires []
            ensures [
                m.wf(),
                m.spec_phase_tag() == SEPTAL_PHASE_OPEN,
                m.spec_atp() == ATP_INITIAL,
                m.spec_peer_frames() == 0usize,
                m.spec_other_peers_frames() == 0usize,
                m.spec_free_frames() == NETSTACK_SLAB_CAPACITY,
                m.spec_tcp_gaps() == 0usize,
                m.spec_h2_streams() == 0usize,
                !m.spec_needs_tick(),
            ]
        {
            Self {
                phase_tag: SEPTAL_PHASE_OPEN,
                rupture_code: TURGOR_NONE,
                reopen_at_ms: 0,
                atp_balance: ATP_INITIAL,
                peer_frames: 0,
                other_peers_frames: 0,
                free_frames: NETSTACK_SLAB_CAPACITY,
                tcp_gaps: 0,
                h2_streams: 0,
                ooo_pinned_bytes: 0,
            }
        }

        /// Construct an open [`VerifiedSeptalNetstackMachine`] projected from an observed
        /// `(peer_frames, free_frames)` slice of the global 512-frame slab pool.
        #[inline]
        #[must_use]
        pub fn from_open_pool_view(peer_frames: usize, free_frames: usize) -> (res: Option<Self>)
            requires []
            ensures [
                res.is_some() <==> (
                    peer_frames <= MAX_PEER_SLAB_FRAMES
                    && (peer_frames as nat) + (free_frames as nat) <= (NETSTACK_SLAB_CAPACITY as nat)
                ),
                match res {
                    Some(m) => m.wf()
                        && m.spec_phase_tag() == SEPTAL_PHASE_OPEN
                        && m.spec_peer_frames() == peer_frames
                        && m.spec_free_frames() == free_frames,
                    None => true,
                },
            ]
        {
            if peer_frames > MAX_PEER_SLAB_FRAMES
                || free_frames > NETSTACK_SLAB_CAPACITY
                || peer_frames > NETSTACK_SLAB_CAPACITY - free_frames
            {
                None
            } else {
                let other = NETSTACK_SLAB_CAPACITY - peer_frames - free_frames;
                Some(Self {
                    phase_tag: SEPTAL_PHASE_OPEN,
                    rupture_code: TURGOR_NONE,
                    reopen_at_ms: 0,
                    atp_balance: ATP_INITIAL,
                    peer_frames,
                    other_peers_frames: other,
                    free_frames,
                    tcp_gaps: 0,
                    h2_streams: 0,
                    ooo_pinned_bytes: 0,
                })
            }
        }

        /// Current septal phase tag (`0 = Open`, `1 = ReversiblePlug`, `2 = PermanentPlug`).
        #[inline]
        #[must_use]
        pub fn phase_tag(&self) -> (tag: u8)
            requires [ self.wf(), ]
            ensures [ tag == self.spec_phase_tag(), tag <= SEPTAL_PHASE_PERMANENT_PLUG, ]
        {
            self.phase_tag
        }

        /// Turgor rupture reason code (`0` unless `PermanentPlug`, `1..=3` when `PermanentPlug`).
        #[inline]
        #[must_use]
        pub fn rupture_code(&self) -> (code: u8)
            requires [ self.wf(), ]
            ensures [ code == self.spec_rupture_code(), code <= TURGOR_BAO_FAILURE, ]
        {
            self.rupture_code
        }

        /// Cooldown expiration timestamp in milliseconds (`0` unless `ReversiblePlug`).
        #[inline]
        #[must_use]
        pub fn reopen_at_ms(&self) -> (ts: u64)
            requires [ self.wf(), ]
            ensures [ ts == self.spec_reopen_at_ms(), ]
        {
            self.reopen_at_ms
        }

        /// Returns `true` iff the pore is open (`phase_tag == SEPTAL_PHASE_OPEN`).
        #[inline]
        #[must_use]
        pub fn is_open(&self) -> (open: bool)
            requires [ self.wf(), ]
            ensures [ open == (self.spec_phase_tag() == SEPTAL_PHASE_OPEN), ]
        {
            self.phase_tag == SEPTAL_PHASE_OPEN
        }

        /// Current Woronin ATP Lyapunov potential `Φ = atp_balance` (`<= ATP_MAX`, `0` when occluded).
        #[inline]
        #[must_use]
        pub fn atp_balance(&self) -> (atp: u32)
            requires [ self.wf(), ]
            ensures [
                atp == self.spec_atp(),
                atp <= ATP_MAX,
                self.spec_phase_tag() != SEPTAL_PHASE_OPEN ==> atp == 0u32,
            ]
        {
            self.atp_balance
        }

        /// Frames currently held by this peer (`<= 64`, `0` when occluded).
        #[inline]
        #[must_use]
        pub fn peer_frames(&self) -> (frames: usize)
            requires [ self.wf(), ]
            ensures [
                frames == self.spec_peer_frames(),
                frames <= MAX_PEER_SLAB_FRAMES,
                self.spec_phase_tag() != SEPTAL_PHASE_OPEN ==> frames == 0usize,
            ]
        {
            self.peer_frames
        }

        /// Frames currently held by other peers/TX in the shared 512-frame slab pool.
        #[inline]
        #[must_use]
        pub fn other_peers_frames(&self) -> (other: usize)
            requires [ self.wf(), ]
            ensures [
                other == self.spec_other_peers_frames(),
                other <= NETSTACK_SLAB_CAPACITY,
            ]
        {
            self.other_peers_frames
        }

        /// Free frames remaining in the 512-frame slab pool (`peer_frames + other_peers_frames + free_frames == 512`).
        #[inline]
        #[must_use]
        pub fn free_frames(&self) -> (free: usize)
            requires [ self.wf(), ]
            ensures [
                free == self.spec_free_frames(),
                free <= NETSTACK_SLAB_CAPACITY,
                (self.spec_peer_frames() as nat) + (self.spec_other_peers_frames() as nat) + (free as nat)
                    == (NETSTACK_SLAB_CAPACITY as nat),
            ]
        {
            self.free_frames
        }

        /// Active TCP out-of-order sequence gaps (`<= 8`, `0` when occluded).
        #[inline]
        #[must_use]
        pub fn tcp_gaps(&self) -> (gaps: usize)
            requires [ self.wf(), ]
            ensures [
                gaps == self.spec_tcp_gaps(),
                gaps <= MAX_PEER_TCP_GAPS,
                self.spec_phase_tag() != SEPTAL_PHASE_OPEN ==> gaps == 0usize,
            ]
        {
            self.tcp_gaps
        }

        /// Active concurrent HTTP/2 streams (`<= 8`, `0` when occluded).
        #[inline]
        #[must_use]
        pub fn h2_streams(&self) -> (streams: usize)
            requires [ self.wf(), ]
            ensures [
                streams == self.spec_h2_streams(),
                streams <= MAX_PEER_HTTP2_STREAMS,
                self.spec_phase_tag() != SEPTAL_PHASE_OPEN ==> streams == 0usize,
            ]
        {
            self.h2_streams
        }

        /// Returns `true` iff a `100 ms` metabolic drain tick is needed (`Open && ooo_pinned_bytes > 0`).
        /// Proves `0` idle ticks when quiescent (`ooo_pinned_bytes == 0`) or occluded (`Plugged`).
        #[inline]
        #[must_use]
        pub fn needs_metabolic_tick(&self) -> (needs: bool)
            requires [ self.wf(), ]
            ensures [
                needs == self.spec_needs_tick(),
                self.spec_phase_tag() != SEPTAL_PHASE_OPEN ==> !needs,
                self.spec_ooo_pinned_bytes() == 0usize ==> !needs,
            ]
        {
            self.phase_tag == SEPTAL_PHASE_OPEN && self.ooo_pinned_bytes > 0
        }

        /// Synchronize frames held by other peers in the shared 512-frame pool while preserving
        /// exact `peer_frames + other_peers_frames + free_frames == 512` conservation.
        #[inline]
        pub fn sync_other_peers_frames(&mut self, observed_other_frames: usize) -> (free: usize)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                final(self).spec_phase_tag() == old(self).spec_phase_tag(),
                final(self).spec_atp() == old(self).spec_atp(),
                final(self).spec_peer_frames() == old(self).spec_peer_frames(),
                free == final(self).spec_free_frames(),
            ]
        {
            let max_other = NETSTACK_SLAB_CAPACITY - self.peer_frames;
            let clamped_other = if observed_other_frames > max_other {
                max_other
            } else {
                observed_other_frames
            };
            self.other_peers_frames = clamped_other;
            self.free_frames = max_other - clamped_other;
            self.free_frames
        }

        /// Law-III Witness-gated packet frame admission: requires an unforgeable
        /// [`UlaIpv6AntiSpoofWitness`] and enforces `Open`, `free_frames > 0`, and `peer_frames < 64`.
        #[inline]
        #[must_use]
        pub fn admit_verified_packet(&mut self, witness: UlaIpv6AntiSpoofWitness) -> (admitted: bool)
            requires [
                old(self).wf(),
                witness.wf(),
            ]
            ensures [
                final(self).wf(),
                admitted <==> (
                    old(self).spec_phase_tag() == SEPTAL_PHASE_OPEN
                    && old(self).spec_free_frames() > 0usize
                    && old(self).spec_peer_frames() < MAX_PEER_SLAB_FRAMES
                ),
                admitted ==> (
                    final(self).spec_peer_frames() == old(self).spec_peer_frames() + 1usize
                    && final(self).spec_free_frames() + 1usize == old(self).spec_free_frames()
                    && final(self).spec_other_peers_frames() == old(self).spec_other_peers_frames()
                ),
                !admitted ==> (*final(self) == *old(self)),
            ]
        {
            let _ = witness.verified_ula_tag;
            self.allocate_slab_frame()
        }

        /// Allocate one RX slab frame for this peer (`<= 64`/peer, `sum + free == 512`).
        #[inline]
        #[must_use]
        pub fn allocate_slab_frame(&mut self) -> (admitted: bool)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                admitted <==> (
                    old(self).spec_phase_tag() == SEPTAL_PHASE_OPEN
                    && old(self).spec_free_frames() > 0usize
                    && old(self).spec_peer_frames() < MAX_PEER_SLAB_FRAMES
                ),
                admitted ==> (
                    final(self).spec_peer_frames() == old(self).spec_peer_frames() + 1usize
                    && final(self).spec_free_frames() + 1usize == old(self).spec_free_frames()
                    && final(self).spec_other_peers_frames() == old(self).spec_other_peers_frames()
                    && final(self).spec_phase_tag() == old(self).spec_phase_tag()
                    && final(self).spec_atp() == old(self).spec_atp()
                ),
                !admitted ==> (*final(self) == *old(self)),
            ]
        {
            if self.phase_tag != SEPTAL_PHASE_OPEN
                || self.free_frames == 0
                || self.peer_frames >= MAX_PEER_SLAB_FRAMES
            {
                false
            } else {
                self.free_frames -= 1;
                self.peer_frames += 1;
                true
            }
        }

        /// Release one RX slab frame back to `free_frames`, preserving exact 512-frame conservation.
        #[inline]
        pub fn release_slab_frame(&mut self) -> (released: bool)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                released <==> (old(self).spec_peer_frames() > 0usize),
                released ==> (
                    final(self).spec_peer_frames() + 1usize == old(self).spec_peer_frames()
                    && final(self).spec_free_frames() == old(self).spec_free_frames() + 1usize
                    && final(self).spec_other_peers_frames() == old(self).spec_other_peers_frames()
                    && final(self).spec_phase_tag() == old(self).spec_phase_tag()
                ),
                !released ==> (*final(self) == *old(self)),
            ]
        {
            if self.peer_frames == 0 {
                false
            } else {
                self.peer_frames -= 1;
                self.free_frames += 1;
                true
            }
        }

        /// Admit one TCP out-of-order sequence gap (`<= 8` while `Open`).
        #[inline]
        #[must_use]
        pub fn try_admit_tcp_gap(&mut self) -> (admitted: bool)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                admitted <==> (
                    old(self).spec_phase_tag() == SEPTAL_PHASE_OPEN
                    && old(self).spec_tcp_gaps() < MAX_PEER_TCP_GAPS
                ),
                admitted ==> final(self).spec_tcp_gaps() == old(self).spec_tcp_gaps() + 1usize,
                !admitted ==> (*final(self) == *old(self)),
            ]
        {
            if self.phase_tag != SEPTAL_PHASE_OPEN || self.tcp_gaps >= MAX_PEER_TCP_GAPS {
                false
            } else {
                self.tcp_gaps += 1;
                true
            }
        }

        /// Release one filled TCP sequence gap.
        #[inline]
        pub fn release_tcp_gap(&mut self) -> (gaps: usize)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                gaps == final(self).spec_tcp_gaps(),
                gaps <= old(self).spec_tcp_gaps(),
            ]
        {
            if self.tcp_gaps > 0 {
                self.tcp_gaps -= 1;
            }
            self.tcp_gaps
        }

        /// Set active TCP out-of-order sequence gaps (`<= 8` while `Open`).
        #[inline]
        #[must_use]
        pub fn try_set_tcp_gaps(&mut self, gaps: usize) -> (ok: bool)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                ok <==> (
                    old(self).spec_phase_tag() == SEPTAL_PHASE_OPEN
                    && gaps <= MAX_PEER_TCP_GAPS
                ),
                ok ==> final(self).spec_tcp_gaps() == gaps,
                !ok ==> (*final(self) == *old(self)),
            ]
        {
            if self.phase_tag != SEPTAL_PHASE_OPEN || gaps > MAX_PEER_TCP_GAPS {
                false
            } else {
                self.tcp_gaps = gaps;
                true
            }
        }

        /// Admit one concurrent HTTP/2 stream (`<= 8` while `Open`).
        #[inline]
        #[must_use]
        pub fn try_admit_http2_stream(&mut self) -> (admitted: bool)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                admitted <==> (
                    old(self).spec_phase_tag() == SEPTAL_PHASE_OPEN
                    && old(self).spec_h2_streams() < MAX_PEER_HTTP2_STREAMS
                ),
                admitted ==> final(self).spec_h2_streams() == old(self).spec_h2_streams() + 1usize,
                !admitted ==> (*final(self) == *old(self)),
            ]
        {
            if self.phase_tag != SEPTAL_PHASE_OPEN || self.h2_streams >= MAX_PEER_HTTP2_STREAMS {
                false
            } else {
                self.h2_streams += 1;
                true
            }
        }

        /// Release one closed HTTP/2 stream.
        #[inline]
        pub fn release_http2_stream(&mut self) -> (streams: usize)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                streams == final(self).spec_h2_streams(),
                streams <= old(self).spec_h2_streams(),
            ]
        {
            if self.h2_streams > 0 {
                self.h2_streams -= 1;
            }
            self.h2_streams
        }

        /// Synthesize `+4 ATP/byte` for contiguous verified delivery while `Open` (clamped at `ATP_MAX = 4_000_000`).
        #[inline]
        #[must_use]
        pub fn try_credit_contiguous_delivery(&mut self, verified_bytes: usize) -> (res: Option<u32>)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                res.is_some() <==> (old(self).spec_phase_tag() == SEPTAL_PHASE_OPEN),
                match res {
                    Some(bal) => bal == final(self).spec_atp()
                        && bal >= old(self).spec_atp()
                        && bal <= ATP_MAX,
                    None => *final(self) == *old(self),
                },
            ]
        {
            if self.phase_tag != SEPTAL_PHASE_OPEN {
                return None;
            }
            let add_atp_usize = verified_bytes.saturating_mul(ATP_SYNTHESIS_PER_BYTE as usize);
            let add_atp: u32 = if add_atp_usize > (ATP_MAX as usize) {
                ATP_MAX
            } else {
                add_atp_usize as u32
            };
            let sum = (self.atp_balance as u64) + (add_atp as u64);
            let next = if sum > (ATP_MAX as u64) { ATP_MAX } else { sum as u32 };
            self.atp_balance = next;
            Some(next)
        }

        /// Law-IV `Open -> ReversiblePlug` transition with severity absorption (`PermanentPlug`
        /// is never downgraded), reclaiming 100% of peer frames to `free_frames` and halting ticks.
        #[inline]
        pub fn trigger_reversible_plug(&mut self, now_ms: u64) -> (reclaimed: usize)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                final(self).spec_phase_tag() >= old(self).spec_phase_tag(),
                old(self).spec_phase_tag() == SEPTAL_PHASE_PERMANENT_PLUG ==> (
                    *final(self) == *old(self) && reclaimed == 0usize
                ),
                old(self).spec_phase_tag() != SEPTAL_PHASE_PERMANENT_PLUG ==> (
                    final(self).spec_phase_tag() == SEPTAL_PHASE_REVERSIBLE_PLUG
                    && final(self).spec_reopen_at_ms() == now_ms.saturating_add(REVERSIBLE_PLUG_COOLDOWN_MS)
                    && final(self).spec_atp() == 0u32
                    && final(self).spec_peer_frames() == 0usize
                    && final(self).spec_free_frames() == old(self).spec_free_frames() + old(self).spec_peer_frames()
                    && final(self).spec_tcp_gaps() == 0usize
                    && final(self).spec_h2_streams() == 0usize
                    && !final(self).spec_needs_tick()
                    && reclaimed == old(self).spec_peer_frames()
                ),
            ]
        {
            if self.phase_tag == SEPTAL_PHASE_PERMANENT_PLUG {
                return 0;
            }
            let reclaimed = self.peer_frames;
            self.free_frames += reclaimed;
            self.peer_frames = 0;
            self.atp_balance = 0;
            self.tcp_gaps = 0;
            self.h2_streams = 0;
            self.ooo_pinned_bytes = 0;
            self.rupture_code = TURGOR_NONE;
            self.reopen_at_ms = now_ms.saturating_add(REVERSIBLE_PLUG_COOLDOWN_MS);
            self.phase_tag = SEPTAL_PHASE_REVERSIBLE_PLUG;
            reclaimed
        }

        /// Law-IV irreversible `PermanentPlug` transition (`Open | ReversiblePlug -> PermanentPlug`),
        /// reclaiming 100% of peer frames to `free_frames` and permanently halting ticks.
        #[inline]
        pub fn trigger_permanent_plug(&mut self, rupture_code: u8) -> (reclaimed: usize)
            requires [
                old(self).wf(),
                1u8 <= rupture_code && rupture_code <= TURGOR_BAO_FAILURE,
            ]
            ensures [
                final(self).wf(),
                final(self).spec_phase_tag() == SEPTAL_PHASE_PERMANENT_PLUG,
                final(self).spec_phase_tag() >= old(self).spec_phase_tag(),
                final(self).spec_atp() == 0u32,
                final(self).spec_peer_frames() == 0usize,
                final(self).spec_free_frames() == old(self).spec_free_frames() + old(self).spec_peer_frames(),
                final(self).spec_tcp_gaps() == 0usize,
                final(self).spec_h2_streams() == 0usize,
                !final(self).spec_needs_tick(),
                reclaimed == old(self).spec_peer_frames(),
                old(self).spec_phase_tag() == SEPTAL_PHASE_PERMANENT_PLUG
                    ==> final(self).spec_rupture_code() == old(self).spec_rupture_code(),
                old(self).spec_phase_tag() != SEPTAL_PHASE_PERMANENT_PLUG
                    ==> final(self).spec_rupture_code() == rupture_code,
            ]
        {
            if self.phase_tag == SEPTAL_PHASE_PERMANENT_PLUG {
                return 0;
            }
            let reclaimed = self.peer_frames;
            self.free_frames += reclaimed;
            self.peer_frames = 0;
            self.atp_balance = 0;
            self.tcp_gaps = 0;
            self.h2_streams = 0;
            self.ooo_pinned_bytes = 0;
            self.reopen_at_ms = 0;
            self.rupture_code = rupture_code;
            self.phase_tag = SEPTAL_PHASE_PERMANENT_PLUG;
            reclaimed
        }

        /// Instant `< 1 ms` Turgor-Rupture guard (`16:1` zstd expansion, `64 KiB` control ceiling,
        /// `MYCBAO11` integrity), immediately transitioning to `PermanentPlug` on violation.
        #[inline]
        pub fn check_and_apply_turgor_rupture(
            &mut self,
            compressed_bytes: usize,
            decompressed_bytes: usize,
            bao_chunk_valid: bool,
        ) -> (res: (u8, usize))
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                res.0 <= TURGOR_BAO_FAILURE,
                (decompressed_bytes > compressed_bytes.saturating_mul(ZSTD_MAX_EXPANSION_RATIO))
                    ==> (res.0 == TURGOR_ZSTD_BOMB && final(self).spec_phase_tag() == SEPTAL_PHASE_PERMANENT_PLUG),
                (decompressed_bytes <= compressed_bytes.saturating_mul(ZSTD_MAX_EXPANSION_RATIO)
                    && decompressed_bytes > CONTROL_FRAME_MAX_BYTES)
                    ==> (res.0 == TURGOR_CONTROL_CEILING && final(self).spec_phase_tag() == SEPTAL_PHASE_PERMANENT_PLUG),
                (decompressed_bytes <= compressed_bytes.saturating_mul(ZSTD_MAX_EXPANSION_RATIO)
                    && decompressed_bytes <= CONTROL_FRAME_MAX_BYTES
                    && !bao_chunk_valid)
                    ==> (res.0 == TURGOR_BAO_FAILURE && final(self).spec_phase_tag() == SEPTAL_PHASE_PERMANENT_PLUG),
                (decompressed_bytes <= compressed_bytes.saturating_mul(ZSTD_MAX_EXPANSION_RATIO)
                    && decompressed_bytes <= CONTROL_FRAME_MAX_BYTES
                    && bao_chunk_valid)
                    ==> (res.0 == TURGOR_NONE && *final(self) == *old(self)),
            ]
        {
            let ratio_limit = compressed_bytes.saturating_mul(ZSTD_MAX_EXPANSION_RATIO);
            let code = if decompressed_bytes > ratio_limit {
                TURGOR_ZSTD_BOMB
            } else if decompressed_bytes > CONTROL_FRAME_MAX_BYTES {
                TURGOR_CONTROL_CEILING
            } else if !bao_chunk_valid {
                TURGOR_BAO_FAILURE
            } else {
                TURGOR_NONE
            };
            if code == TURGOR_NONE {
                (TURGOR_NONE, 0)
            } else {
                let reclaimed = self.trigger_permanent_plug(code);
                (code, reclaimed)
            }
        }

        /// Law-IV clean `try_reopen` budget reset: reopens iff `ReversiblePlug && now_ms >= reopen_at_ms`
        /// (`PermanentPlug` is permanently absorbing), resetting `atp_balance = ATP_INITIAL` with `0` held frames/gaps/streams.
        #[inline]
        pub fn try_reopen(&mut self, now_ms: u64) -> (reopened: bool)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                reopened <==> (
                    old(self).spec_phase_tag() == SEPTAL_PHASE_REVERSIBLE_PLUG
                    && now_ms >= old(self).spec_reopen_at_ms()
                ),
                old(self).spec_phase_tag() == SEPTAL_PHASE_PERMANENT_PLUG ==> (
                    !reopened && *final(self) == *old(self)
                ),
                reopened ==> (
                    final(self).spec_phase_tag() == SEPTAL_PHASE_OPEN
                    && final(self).spec_atp() == ATP_INITIAL
                    && final(self).spec_peer_frames() == 0usize
                    && final(self).spec_free_frames() == old(self).spec_free_frames()
                    && final(self).spec_tcp_gaps() == 0usize
                    && final(self).spec_h2_streams() == 0usize
                    && final(self).spec_reopen_at_ms() == 0u64
                    && final(self).spec_rupture_code() == TURGOR_NONE
                    && !final(self).spec_needs_tick()
                ),
                !reopened ==> (*final(self) == *old(self)),
            ]
        {
            if self.phase_tag == SEPTAL_PHASE_REVERSIBLE_PLUG && now_ms >= self.reopen_at_ms {
                self.phase_tag = SEPTAL_PHASE_OPEN;
                self.rupture_code = TURGOR_NONE;
                self.reopen_at_ms = 0;
                self.atp_balance = ATP_INITIAL;
                self.peer_frames = 0;
                self.tcp_gaps = 0;
                self.h2_streams = 0;
                self.ooo_pinned_bytes = 0;
                true
            } else {
                false
            }
        }

        /// Law-II Passivity `100 ms` metabolic tick (`Φ = atp_balance`):
        /// - OOO pinned bytes drain `>= 16 ATP / KiB / tick` strictly toward `0`,
        /// - Exhausting ATP automatically transitions to `ReversiblePlug`, reclaims 100% of peer
        ///   frames back into `free_frames`, and halts ticks (`ticks_halted == true`, `0` idle ticks).
        #[inline]
        pub fn step_metabolic_tick(
            &mut self,
            now_ms: u64,
            ooo_pinned_bytes: usize,
            contiguous_bytes: usize,
            global_pinned_frames: usize,
            global_max_frames: usize,
        ) -> (out: SeptalTickStepOutcome)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                out.phase_tag == final(self).spec_phase_tag(),
                out.atp_balance == final(self).spec_atp(),
                out.reopen_at_ms == final(self).spec_reopen_at_ms(),
                out.ticks_halted == !final(self).spec_needs_tick(),
                old(self).spec_phase_tag() == SEPTAL_PHASE_PERMANENT_PLUG ==> (
                    *final(self) == *old(self)
                    && out.reclaimed_frames == 0usize
                    && out.ticks_halted
                ),
                (old(self).spec_phase_tag() == SEPTAL_PHASE_OPEN
                    && contiguous_bytes == 0usize
                    && ooo_pinned_bytes > 0usize) ==> (
                    final(self).spec_atp() < old(self).spec_atp()
                    && (final(self).spec_atp() == 0u32 ==> (
                        final(self).spec_phase_tag() == SEPTAL_PHASE_REVERSIBLE_PLUG
                        && final(self).spec_peer_frames() == 0usize
                        && final(self).spec_free_frames() == old(self).spec_free_frames() + old(self).spec_peer_frames()
                        && out.reclaimed_frames == old(self).spec_peer_frames()
                        && out.ticks_halted
                    ))
                ),
                (old(self).spec_phase_tag() == SEPTAL_PHASE_OPEN
                    && contiguous_bytes == 0usize
                    && ooo_pinned_bytes >= 1_024usize
                    && ooo_pinned_bytes <= 1_024usize * 1_024usize
                    && global_max_frames > 0usize
                    && global_pinned_frames <= global_max_frames) ==> (
                    final(self).spec_phase_tag() == SEPTAL_PHASE_REVERSIBLE_PLUG
                    || (final(self).spec_atp() as int)
                        + (((((ooo_pinned_bytes as int) - 1int) / 1_024int) + 1int) * 16int)
                        <= (old(self).spec_atp() as int)
                ),
                ooo_pinned_bytes == 0usize ==> out.ticks_halted,
            ]
        {
            if self.phase_tag != SEPTAL_PHASE_OPEN && !self.try_reopen(now_ms) {
                return SeptalTickStepOutcome {
                    phase_tag: self.phase_tag,
                    atp_balance: 0,
                    reopen_at_ms: self.reopen_at_ms,
                    reclaimed_frames: 0,
                    ticks_halted: true,
                };
            }
            if contiguous_bytes > 0 {
                let _ = self.try_credit_contiguous_delivery(contiguous_bytes);
            }
            let credited = self.atp_balance;
            let pinned_kib: u64 = if ooo_pinned_bytes == 0 {
                0
            } else {
                ((ooo_pinned_bytes - 1) / 1_024 + 1) as u64
            };
            verus_proof! {
                if ooo_pinned_bytes > 0 {
                    assert(pinned_kib >= 1u64);
                }
                if ooo_pinned_bytes >= 1_024 && ooo_pinned_bytes <= 1_024 * 1_024 {
                    assert(1u64 <= pinned_kib && pinned_kib <= 1_024u64) by (nonlinear_arith)
                        requires
                            ooo_pinned_bytes >= 1_024usize,
                            ooo_pinned_bytes <= 1_048_576usize,
                            pinned_kib == (((ooo_pinned_bytes - 1) / 1_024 + 1) as u64);
                }
            }
            let drain_u64 = osmotic_turgor_atp_drain(pinned_kib, global_pinned_frames, global_max_frames);
            let drain: u32 = if drain_u64 > (u32::MAX as u64) {
                u32::MAX
            } else {
                drain_u64 as u32
            };
            verus_proof! {
                if ooo_pinned_bytes > 0 {
                    assert(drain >= 16u32);
                }
                if ooo_pinned_bytes >= 1_024 && ooo_pinned_bytes <= 1_024 * 1_024
                    && global_max_frames > 0 && global_pinned_frames <= global_max_frames
                {
                    assert(drain_u64 >= pinned_kib * 16u64) by (nonlinear_arith)
                        requires
                            drain_u64 >= pinned_kib * (ATP_DRAIN_PER_KIB_TICK as u64),
                            ATP_DRAIN_PER_KIB_TICK == 16u32;
                    assert((drain as nat) >= (pinned_kib as nat) * 16nat);
                }
            }
            if drain >= credited {
                let reclaimed = self.trigger_reversible_plug(now_ms);
                SeptalTickStepOutcome {
                    phase_tag: self.phase_tag,
                    atp_balance: 0,
                    reopen_at_ms: self.reopen_at_ms,
                    reclaimed_frames: reclaimed,
                    ticks_halted: true,
                }
            } else {
                self.atp_balance = credited - drain;
                self.ooo_pinned_bytes = ooo_pinned_bytes;
                SeptalTickStepOutcome {
                    phase_tag: self.phase_tag,
                    atp_balance: self.atp_balance,
                    reopen_at_ms: 0,
                    reclaimed_frames: 0,
                    ticks_halted: ooo_pinned_bytes == 0,
                }
            }
        }
    }
}

#[cfg(not(verus_keep_ghost))]
impl Default for VerifiedSeptalNetstackMachine {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(verus_keep_ghost)]
verus! {
    /// Deductive OOO pinning bounded-termination theorem for [`VerifiedSeptalNetstackMachine`]:
    /// any peer pinning `>= 1 KiB` (`drain_per_tick >= 16`) without contiguous delivery
    /// exhausts `ATP_MAX = 4,000,000` in bounded ticks (`<= 782` ticks from `ATP_INITIAL = 1,000,000`
    /// at `80 KiB` full per-peer slab quota, and `<= 131` ticks under maximum osmotic turgor),
    /// transitioning automatically to `Plugged` and halting ticks (`0` idle ticks).
    pub proof fn theorem_ooo_pinning_terminates_in_bounded_ticks(
        ticks: nat,
        rem_atp: int,
        drain_per_tick: int,
    )
        requires
            rem_atp >= 0,
            drain_per_tick >= 1_280,
            rem_atp + (ticks as int) * drain_per_tick <= (ATP_INITIAL as int),
        ensures
            rem_atp > 0 ==> ticks < 782nat,
            (rem_atp == 0 && ticks >= 1nat && ((ticks as int) - 1) * drain_per_tick < (ATP_INITIAL as int))
                ==> ticks <= 782nat,
            (drain_per_tick >= 7_680 && rem_atp == 0 && ticks >= 1nat
                && ((ticks as int) - 1) * drain_per_tick < (ATP_INITIAL as int))
                ==> ticks <= 131nat,
    {
        if rem_atp > 0 {
            assert(ticks < 782nat) by (nonlinear_arith)
                requires
                    rem_atp > 0,
                    drain_per_tick >= 1_280,
                    rem_atp + (ticks as int) * drain_per_tick <= 1_000_000;
        }
        if rem_atp == 0 && ticks >= 1nat && ((ticks as int) - 1) * drain_per_tick < (ATP_INITIAL as int) {
            assert(ticks <= 782nat) by (nonlinear_arith)
                requires
                    drain_per_tick >= 1_280,
                    ((ticks as int) - 1) * drain_per_tick < 1_000_000;
            if drain_per_tick >= 7_680 {
                assert(ticks <= 131nat) by (nonlinear_arith)
                    requires
                        drain_per_tick >= 7_680,
                        ((ticks as int) - 1) * drain_per_tick < 1_000_000;
            }
        }
    }

    pub proof fn lemma_osmotic_turgor_atp_drain_monotone_and_bounded(
        pinned_kib: int,
        u1: int,
        u2: int,
        max_frames: int,
    )
        requires pinned_kib >= 0, 0 <= u1 <= u2 <= max_frames, max_frames > 0,
        ensures ({
            let d1 = pinned_kib * 16 + (pinned_kib * 64 * u1 * u1) / (max_frames * max_frames);
            let d2 = pinned_kib * 16 + (pinned_kib * 64 * u2 * u2) / (max_frames * max_frames);
            pinned_kib * 16 <= d1 && d1 <= d2 && d2 <= pinned_kib * 80
        }),
    {
        let denom = max_frames * max_frames;
        let n1 = pinned_kib * 64 * u1 * u1;
        let n2 = pinned_kib * 64 * u2 * u2;
        assert(denom > 0 && 0 <= n1 <= n2 <= pinned_kib * 64 * denom) by (nonlinear_arith)
            requires
                pinned_kib >= 0,
                0 <= u1 <= u2 <= max_frames,
                max_frames > 0,
                denom == max_frames * max_frames,
                n1 == pinned_kib * 64 * u1 * u1,
                n2 == pinned_kib * 64 * u2 * u2;
        assert(0 <= n1 / denom && n1 / denom <= n2 / denom && n2 / denom <= pinned_kib * 64)
            by (nonlinear_arith)
            requires denom > 0, 0 <= n1 <= n2 <= pinned_kib * 64 * denom;
    }
}
