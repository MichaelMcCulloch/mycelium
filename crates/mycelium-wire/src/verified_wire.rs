// SPDX-License-Identifier: AGPL-3.0-or-later
#![cfg_attr(not(verus_keep_ghost), forbid(unsafe_code))]
#![allow(unexpected_cfgs)]
//! Single-AST Verus-Verified Production Execution Kernels & Mealy Machines (`mycelium-wire::verified_wire`).

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
use vstd::map::*;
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

macro_rules! dual_structs {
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
            #[allow(clippy::manual_range_contains, clippy::manual_clamp, clippy::implicit_saturating_sub)]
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
                    clippy::implicit_saturating_add,
                    clippy::new_without_default
                )]
                $(#[$meta])*
                $vis const fn $mname ( $($params)* ) -> $ret_ty
                $body
            )*
        }
    };
}

dual_consts! {
    /// Maximum outer UDP payload under an IPv6 + UDP header (`1,420 - 40 - 8 = 1,372` B).
    pub const MAX_OUTER_UDP_PAYLOAD: usize = 1_372;
    /// Guaranteed RFC 8200 minimum IPv6 link MTU exposed to Layer 4 `smoltcp` (`1,280` B).
    pub const INNER_IPV6_MTU: usize = 1_280;
    /// Stealth Envelope prefix nonce size (`24` B).
    pub const NONCE_BYTES: usize = 24;
    /// Stealth Envelope header-protected ciphertext size (`16` B).
    pub const HDR_CIPHERTEXT_BYTES: usize = 16;
    /// Ephemeral Identity Hint (EIH) tag size (`16` B).
    pub const EIH_TAG_BYTES: usize = 16;
    /// Stealth Envelope inner frame-type byte (`1` B).
    pub const FRAME_TYPE_BYTES: usize = 1;
    /// Stealth Envelope inner padding-length byte (`1` B).
    pub const PAD_LEN_BYTES: usize = 1;
    /// Stealth Envelope Poly1305 AEAD body tag (`16` B).
    pub const BODY_TAG_BYTES: usize = 16;
    /// Stealth Envelope fixed overhead without EIH (`24 + 16 + 1 + 1 + 16 = 58` B).
    pub const STEALTH_OVERHEAD_NO_EIH: usize = 58;
    /// Stealth Envelope fixed overhead with EIH (`58 + 16 = 74` B).
    pub const STEALTH_OVERHEAD_WITH_EIH: usize = 74;
    /// Sliding replay window size in packets (`65,536`).
    pub const REPLAY_WINDOW_BITS: u64 = 65_536;
    /// Sliding replay window ring-buffer length in `u64` words (`1,024`).
    pub const REPLAY_WINDOW_WORDS: u64 = 1_024;
    /// *het*-loci prefix quarantine duration in seconds (`1,800` s).
    pub const QUARANTINE_TTL_SECS: u64 = 1_800;
    /// Fixed packet slab buffer size in bytes (`1,500` B).
    pub const FRAME_SLAB_BYTES: usize = 1_500;
    /// Fixed capacity for cross-layer data plane channels (`256`).
    pub const DATA_CHANNEL_CAPACITY: usize = 256;
    /// Fixed capacity for cross-layer control plane channels (`64`).
    pub const CONTROL_CHANNEL_CAPACITY: usize = 64;
    /// Minimum UDP datagram size for QUIC Initial synthesis (`1,200` B).
    pub const QUIC_INITIAL_MIN_BYTES: usize = 1_200;
    /// Maximum UDP datagram size for QUIC Initial synthesis (`1,350` B).
    pub const QUIC_INITIAL_MAX_BYTES: usize = 1_350;
    /// Maximum QUIC Initial CRYPTO stream reassembly ceiling (`4,096` B).
    pub const QUIC_CRYPTO_STREAM_MAX_BYTES: usize = 4_096;
    /// Maximum TLS record payload length per RFC 8446 Section 5.1 (`16,384` B).
    pub const TLS_MAX_RECORD_PAYLOAD: usize = 16_384;
    /// Minimum SIP022 initial padding length (`1` B).
    pub const SIP022_MIN_PADDING: usize = 1;
    /// Maximum SIP022 initial padding length (`900` B).
    pub const SIP022_MAX_PADDING: usize = 900;
    /// Combined SIP022 payload + initial padding bound (`16,384 + 900 = 17,284` B).
    pub const MAX_SIP022_FRAME_WITH_PADDING_BYTES: usize = 16_384 + 900;
    /// Maximum SIP022 initial payload length (`2,048` B).
    pub const SIP022_MAX_INITIAL_PAYLOAD: usize = 2_048;
    /// Allowed timestamp skew on SIP022 initial header (`±300` s).
    pub const SIP022_MAX_TIMESTAMP_SKEW_SECS: u64 = 300;
    /// Maximum bytes drained on a failed SIP022 decoy read before closing (`16,384` B = 16 KiB).
    pub const MAX_SIP022_DECOY_DRAIN_BYTES: usize = 16_384;
    /// Maximum total wall-clock time spent draining a failed SIP022 decoy stream (`1,500` ms).
    pub const SIP022_DECOY_DRAIN_TIMEOUT_MS: u64 = 1_500;
    /// Minimum overhead for a stateless SIP022 PSK UDP datagram (`24 + 8 + 1 + 16 = 49` B).
    pub const SIP022_PSK_UDP_MIN_OVERHEAD: usize = 49;
    /// Salt byte length for AmneziaWG-style pre-session datagram framing (`8` B).
    pub const AMNEZIA_WIRE_SALT_BYTES: usize = 8;
    /// Minimum overhead for an AmneziaWG-style pre-session datagram (`8 + 1 = 9` B).
    pub const AMNEZIA_WIRE_MIN_OVERHEAD: usize = 9;
    /// Maximum random `S1..S4` junk prefix length packed in the high nibble (`15` B).
    pub const AMNEZIA_MAX_JUNK_PREFIX: u8 = 15;
    /// SomaticGate verdict: source prefix is currently quarantined.
    pub const SOMATIC_VERDICT_DROPPED_QUARANTINED: u8 = 0;
    /// SomaticGate verdict: rejected at Checkpoint 1 (cookie/puzzle required).
    pub const SOMATIC_VERDICT_REJECTED_CP1_COOKIE: u8 = 1;
    /// SomaticGate verdict: rejected at Checkpoint 2 pre-gate before slot allocation.
    pub const SOMATIC_VERDICT_REJECTED_CP2_PREGATE: u8 = 2;
    /// SomaticGate verdict: slot allocated, awaiting remaining chunks.
    pub const SOMATIC_VERDICT_SLOT_AWAITING_CHUNKS: u8 = 3;
    /// SomaticGate verdict: handshake established at Checkpoint 3.
    pub const SOMATIC_VERDICT_HANDSHAKE_ESTABLISHED: u8 = 4;
    /// SomaticGate verdict: post-CP2 failure triggered 1,800 s prefix quarantine.
    pub const SOMATIC_VERDICT_QUARANTINED_1800S: u8 = 5;
    /// Hard finite capacity on SomaticGate reassembly ring slots (`256`).
    pub const MAX_SOMATIC_REASSEMBLY_SLOTS: usize = 256;
    /// Hard finite capacity on SomaticGate quarantined `/24` & `/48` prefixes (`4,096`).
    pub const MAX_SOMATIC_QUARANTINE_PREFIXES: usize = 4_096;
    /// Fixed wire size of a sealed de-amplifying `CookieChallenge64B` packet (`81` B).
    pub const SOMATIC_COOKIE_CHALLENGE_WIRE_BYTES: usize = 81;
    /// Fixed byte size of the Somatic Chunk 0 header (`140` B).
    pub const SOMATIC_CHUNK0_MIN_WIRE_BYTES: usize = 140;
    /// Maximum Somatic Checkpoint-1 micro-puzzle leading-zero difficulty (`20` bits).
    pub const SOMATIC_MAX_C_LOAD: u8 = 20;
    /// SomaticGate low-load hysteresis engage threshold (`25%`).
    pub const SOMATIC_LOAD_ENGAGE_PCT: u8 = 25;
    /// SomaticGate low-load hysteresis disengage threshold (`15%`).
    pub const SOMATIC_LOAD_DISENGAGE_PCT: u8 = 15;
    /// SomaticGate high-load hysteresis engage threshold (`75%`).
    pub const SOMATIC_HIGH_LOAD_ENGAGE_PCT: u8 = 75;
    /// SomaticGate high-load hysteresis disengage threshold (`50%`).
    pub const SOMATIC_HIGH_LOAD_DISENGAGE_PCT: u8 = 50;
    /// Mycelium BLE 4-byte fragment header length (`msg_id_be(2) || frag_idx(1) || frag_count(1)`).
    pub const BLE_FRAGMENT_HEADER_BYTES: usize = 4;
    /// Mycelium BLE 12-byte GATT wire header length (`4B fragment header || 8B sender_ble_link_id`).
    pub const BLE_GATT_WIRE_HEADER_BYTES: usize = 12;
    /// Hard maximum reassembled BLE datagram payload size (`16,384` B = `16 KiB`).
    pub const MAX_BLE_DATAGRAM_BYTES: usize = 16_384;
    /// Hard maximum fragment count per BLE datagram (`64`).
    pub const MAX_BLE_FRAGMENTS: usize = 64;
    /// Hard maximum concurrent `(peer_key, msg_id)` BLE reassembly slots (`64`).
    pub const MAX_BLE_REASSEMBLY_ENTRIES: usize = 64;
    /// Hard maximum total buffered bytes across all concurrent BLE reassembly slots (`64 * 16,384 = 1 MiB`).
    pub const MAX_BLE_REASSEMBLY_TOTAL_BYTES: usize = 64 * 16_384;
    /// Stale BLE partial datagram reassembly timeout in milliseconds (`10,000` ms).
    pub const BLE_REASSEMBLY_TTL_MS: u64 = 10_000;
    /// Minimum clamped BLE fragment payload chunk size (`20` B).
    pub const BLE_MIN_CHUNK_BYTES: usize = 20;
    /// Maximum clamped BLE fragment payload chunk size (`512` B).
    pub const BLE_MAX_CHUNK_BYTES: usize = 512;
    /// L2CAP stream length-prefix header size (`4` B big-endian `u32`).
    pub const L2CAP_LENGTH_PREFIX_BYTES: usize = 4;
    /// Hard maximum L2CAP length-prefixed stream frame payload size (`65,536` B = `64 KiB`).
    pub const MAX_L2CAP_FRAME_LEN: usize = 65_536;
    /// L2CAP header commit outcome: valid `1..=65,536` B frame length; reading payload.
    pub const L2CAP_HEADER_OK: u8 = 0;
    /// L2CAP header commit outcome: invalid `0`-byte frame length; stream poisoned.
    pub const L2CAP_HEADER_ZERO_LEN_POISONED: u8 = 1;
    /// L2CAP header commit outcome: oversized `> 65,536` B frame length; stream poisoned immediately with 0 allocation.
    pub const L2CAP_HEADER_TOO_LARGE_POISONED: u8 = 2;
    /// L2CAP header commit outcome: stream framer was already poisoned.
    pub const L2CAP_HEADER_ALREADY_POISONED: u8 = 3;
}

dual_structs! {
    /// Live two-phase replay window metadata machine replacing the former ghost `ReplayWindowSpec`.
    pub struct VerifiedReplayWindowMachine {
        initialized: bool,
        highest_seen: u64,
    }

    /// Stateless verified BLE datagram fragmentation planner (`20..=512` B chunks, `<= 64` fragments, `<= 16,384` B).
    pub struct VerifiedBleFramerSpec {
        _unit: u8,
    }
}

dual_linear_structs! {
    /// Move-only linear witness minted by read-only pre-AEAD replay check and consumed post-AEAD.
    pub struct ReplayPreCheckWitness {
        counter: u64,
        _seal: u8,
    }

    /// Move-only linear capability minted exclusively upon Checkpoint-3 somatic handshake authentication.
    pub struct TransportSessionPermit {
        handshake_id: u64,
        _seal: u8,
    }

    /// Single-AST private-field Mealy machine governing `SomaticGate` slot bounds (`<= 256`),
    /// quarantine prefix bounds (`<= 4,096`), Schmitt-trigger load hysteresis, Law II passivity,
    /// and Law III `TransportSessionPermit` minting.
    pub struct VerifiedSomaticGateMachine {
        active_slots: usize,
        quarantine_count: usize,
        load_pct: u8,
        engage_pct: u8,
        disengage_pct: u8,
        cookie_gate_active: bool,
        force_cookie_under_load: bool,
        c_load: u8,
    }

    /// Single-AST private-field Mealy machine governing post-handshake `SIP022` stream counters
    /// (`>= 2`, failing closed at `u64::MAX`), frame bounds (`<= 16,384 + 900`), and bounded
    /// `16 KiB` decoy drain Lyapunov potential `Φ = 16,384 - bytes_drained`.
    pub struct VerifiedSip022SessionMachine {
        next_ctr: u64,
        exhausted: bool,
        bytes_drained: usize,
    }

    /// Single-AST private-field Mealy machine governing `BleDatagramReassembler` slot bounds (`<= 64`)
    /// and cumulative buffered memory bounds (`<= 64 * 16,384` B = `1 MiB`).
    pub struct VerifiedBleReassemblerMachine {
        active_entries: usize,
        buffered_bytes: usize,
    }

    /// Single-AST private-field Mealy machine governing 4-byte big-endian `L2capLengthPrefixedFramer`
    /// stream parsing with hard `64 KiB` (`65,536` B) frame ceiling and immediate poison-on-oversize.
    pub struct VerifiedL2capFramerMachine {
        buffered_header: usize,
        expected_payload: usize,
        buffered_payload: usize,
        reading_payload: bool,
        poisoned: bool,
    }
}

#[cfg(verus_keep_ghost)]
verus! {
    pub open spec fn spec_eih_bytes(with_eih: bool) -> nat {
        if with_eih { EIH_TAG_BYTES as nat } else { 0nat }
    }

    pub open spec fn spec_outer_overhead(with_eih: bool) -> nat {
        (NONCE_BYTES + HDR_CIPHERTEXT_BYTES) as nat + spec_eih_bytes(with_eih)
            + (FRAME_TYPE_BYTES + PAD_LEN_BYTES + BODY_TAG_BYTES) as nat
    }

    pub open spec fn spec_max_clamped_pad_len(inner_len: usize, with_eih: bool) -> Option<u8> {
        let overhead = spec_outer_overhead(with_eih);
        if overhead + (inner_len as nat) > MAX_OUTER_UDP_PAYLOAD as nat { None } else {
            let room = (MAX_OUTER_UDP_PAYLOAD as nat) - (overhead + (inner_len as nat));
            if room > 255 {
                Some(255u8)
            } else { Some(room as u8) }
        }
    }

    pub open spec fn spec_clamped_pad_len(inner_len: usize, requested_pad: u8, with_eih: bool) -> Option<u8> {
        match spec_max_clamped_pad_len(inner_len, with_eih) {
            None => None,
            Some(max_pad) => Some(if requested_pad <= max_pad { requested_pad } else { max_pad }),
        }
    }

    pub proof fn lemma_zero_fragmentation_budget_and_eih_contraction(
        inner_len: usize,
        requested_pad: u8,
        with_eih: bool,
    )
        requires inner_len <= INNER_IPV6_MTU,
        ensures
            spec_outer_overhead(false) == 58,
            spec_outer_overhead(true) == 74,
            spec_max_clamped_pad_len(INNER_IPV6_MTU, false) == Some(34u8),
            spec_max_clamped_pad_len(INNER_IPV6_MTU, true) == Some(18u8),
            match spec_clamped_pad_len(inner_len, requested_pad, with_eih) {
                Some(pad) =>
                    24 + 16 + spec_eih_bytes(with_eih) + 1 + 1 + (pad as nat) + (inner_len as nat) + 16
                        <= MAX_OUTER_UDP_PAYLOAD as nat,
                None => false,
            },
    { }

    impl ReplayPreCheckWitness {
        pub closed spec fn spec_counter(&self) -> u64 {
            self.counter
        }

        pub closed spec fn wf(&self) -> bool {
            self._seal == 1u8
        }
    }

    impl VerifiedReplayWindowMachine {
        pub closed spec fn spec_initialized(&self) -> bool {
            self.initialized
        }

        pub closed spec fn spec_highest_seen(&self) -> u64 {
            self.highest_seen
        }

        pub closed spec fn wf(&self) -> bool {
            !self.initialized ==> self.highest_seen == 0
        }

        pub open spec fn spec_is_fresh(&self, counter: u64, bitmap_bit_set: bool) -> bool {
            !self.spec_initialized()
            || counter > self.spec_highest_seen()
            || ((self.spec_highest_seen() - counter) < REPLAY_WINDOW_BITS && !bitmap_bit_set)
        }
    }

    impl TransportSessionPermit {
        pub closed spec fn spec_handshake_id(&self) -> u64 {
            self.handshake_id
        }

        pub closed spec fn wf(&self) -> bool {
            self._seal == 1u8
        }
    }

    impl VerifiedSomaticGateMachine {
        pub closed spec fn spec_active_slots(&self) -> usize {
            self.active_slots
        }

        pub closed spec fn spec_quarantine_count(&self) -> usize {
            self.quarantine_count
        }

        pub closed spec fn spec_load_pct(&self) -> u8 {
            self.load_pct
        }

        pub closed spec fn spec_engage_pct(&self) -> u8 {
            self.engage_pct
        }

        pub closed spec fn spec_disengage_pct(&self) -> u8 {
            self.disengage_pct
        }

        pub closed spec fn spec_cookie_latch(&self) -> bool {
            self.cookie_gate_active
        }

        pub closed spec fn spec_force_cookie(&self) -> bool {
            self.force_cookie_under_load
        }

        pub closed spec fn spec_c_load(&self) -> u8 {
            self.c_load
        }

        /// Law I: Finite capacity & Schmitt-trigger threshold well-formedness.
        pub closed spec fn wf(&self) -> bool {
            &&& self.active_slots <= MAX_SOMATIC_REASSEMBLY_SLOTS
            &&& self.quarantine_count <= MAX_SOMATIC_QUARANTINE_PREFIXES
            &&& self.load_pct <= 100
            &&& self.disengage_pct < self.engage_pct
            &&& self.engage_pct <= 100
            &&& self.c_load <= SOMATIC_MAX_C_LOAD
        }
    }

    impl VerifiedSip022SessionMachine {
        pub closed spec fn spec_next_ctr(&self) -> u64 {
            self.next_ctr
        }

        pub closed spec fn spec_exhausted(&self) -> bool {
            self.exhausted
        }

        pub closed spec fn spec_bytes_drained(&self) -> usize {
            self.bytes_drained
        }

        pub open spec fn spec_drain_potential(&self) -> nat {
            (MAX_SIP022_DECOY_DRAIN_BYTES - self.spec_bytes_drained()) as nat
        }

        /// Law I: Post-handshake counter >= 2 (unless exhausted after u64::MAX) and drain <= 16 KiB.
        pub closed spec fn wf(&self) -> bool {
            &&& (!self.exhausted ==> self.next_ctr >= 2)
            &&& self.bytes_drained <= MAX_SIP022_DECOY_DRAIN_BYTES
        }
    }

    impl VerifiedBleReassemblerMachine {
        pub closed spec fn spec_active_entries(&self) -> usize {
            self.active_entries
        }

        pub closed spec fn spec_buffered_bytes(&self) -> usize {
            self.buffered_bytes
        }

        /// Law I: Strictly <= 64 concurrent slots and <= 64 * 16,384 B (1 MiB) buffered memory.
        pub closed spec fn wf(&self) -> bool {
            &&& self.active_entries <= MAX_BLE_REASSEMBLY_ENTRIES
            &&& self.buffered_bytes <= MAX_BLE_REASSEMBLY_TOTAL_BYTES
            &&& (self.active_entries == 0 ==> self.buffered_bytes == 0)
        }
    }

    impl VerifiedL2capFramerMachine {
        pub closed spec fn spec_buffered_header(&self) -> usize {
            self.buffered_header
        }

        pub closed spec fn spec_expected_payload(&self) -> usize {
            self.expected_payload
        }

        pub closed spec fn spec_buffered_payload(&self) -> usize {
            self.buffered_payload
        }

        pub closed spec fn spec_reading_payload(&self) -> bool {
            self.reading_payload
        }

        pub closed spec fn spec_poisoned(&self) -> bool {
            self.poisoned
        }

        pub open spec fn spec_total_buffered(&self) -> nat {
            (self.spec_buffered_header() + self.spec_buffered_payload()) as nat
        }

        /// Law I: Strictly bounded <= 4 + 65,536 B buffer and zero retained memory once poisoned.
        pub closed spec fn wf(&self) -> bool {
            &&& self.buffered_header <= L2CAP_LENGTH_PREFIX_BYTES
            &&& self.expected_payload <= MAX_L2CAP_FRAME_LEN
            &&& self.buffered_payload <= self.expected_payload
            &&& (!self.reading_payload ==> (self.expected_payload == 0 && self.buffered_payload == 0))
            &&& (self.reading_payload ==> (
                !self.poisoned
                && self.buffered_header == L2CAP_LENGTH_PREFIX_BYTES
                && self.expected_payload >= 1
                && self.buffered_payload < self.expected_payload
            ))
            &&& (self.poisoned ==> (
                !self.reading_payload
                && self.buffered_header == 0
                && self.expected_payload == 0
                && self.buffered_payload == 0
            ))
        }
    }

    pub open spec fn ring_word_idx(counter: u64) -> nat {
        ((counter / 64u64) % REPLAY_WINDOW_WORDS) as nat
    }

    pub open spec fn ring_bit_pos(counter: u64) -> nat {
        (counter % 64u64) as nat
    }

    pub proof fn lemma_replay_ring_65536_no_aliasing(highest: u64, c1: u64, c2: u64)
        requires
            c1 <= highest,
            c2 <= highest,
            highest - c1 < REPLAY_WINDOW_BITS,
            highest - c2 < REPLAY_WINDOW_BITS,
        ensures
            (ring_word_idx(c1) == ring_word_idx(c2) && ring_bit_pos(c1) == ring_bit_pos(c2)) <==> (c1 == c2),
    {
        if ring_word_idx(c1) == ring_word_idx(c2) && ring_bit_pos(c1) == ring_bit_pos(c2) {
            let w1 = c1 / 64u64;
            let w2 = c2 / 64u64;
            let b1 = c1 % 64u64;
            let b2 = c2 % 64u64;
            assert(b1 == b2);
            assert(c1 as int == 64 * (w1 as int) + (b1 as int));
            assert(c2 as int == 64 * (w2 as int) + (b2 as int));
            if w1 != w2 {
                assert(w1 % 1024u64 == w2 % 1024u64);
                if w1 > w2 {
                    assert((w1 - w2) % 1024 == 0) by (nonlinear_arith)
                        requires w1 > w2, w1 % 1024u64 == w2 % 1024u64;
                    assert(w1 - w2 >= 1024);
                    assert(c1 - c2 >= 65_536) by (nonlinear_arith)
                        requires w1 - w2 >= 1024, c1 as int == 64 * (w1 as int) + (b1 as int),
                            c2 as int == 64 * (w2 as int) + (b1 as int);
                    assert(false);
                } else {
                    assert((w2 - w1) % 1024 == 0) by (nonlinear_arith)
                        requires w2 > w1, w1 % 1024u64 == w2 % 1024u64;
                    assert(w2 - w1 >= 1024);
                    assert(c2 - c1 >= 65_536) by (nonlinear_arith)
                        requires w2 - w1 >= 1024, c1 as int == 64 * (w1 as int) + (b1 as int),
                            c2 as int == 64 * (w2 as int) + (b1 as int);
                    assert(false);
                }
            }
            assert(w1 == w2);
            assert(c1 == c2);
        }
    }

    #[derive(Copy, Clone, PartialEq, Eq)]
    pub enum IpPrefixSpec {
        V4Slash24(u32),
        V6Slash48(u64),
    }

    #[verifier::bit_vector]
    pub proof fn lemma_normalize_ipv4_slash24_low_byte_zero(addr_be: u32)
        ensures ((addr_be & 0xFFFF_FF00u32) & 0x0000_00FFu32) == 0u32,
    { }

    #[verifier::bit_vector]
    pub proof fn lemma_normalize_ipv6_slash48_low_word_zero(top64_be: u64)
        ensures ((top64_be & 0xFFFF_FFFF_FFFF_0000u64) & 0x0000_0000_0000_FFFFu64) == 0u64,
    { }

    pub open spec fn normalize_ipv4_slash24_spec(addr_be: u32) -> IpPrefixSpec {
        IpPrefixSpec::V4Slash24(addr_be & 0xFFFF_FF00u32)
    }

    pub open spec fn normalize_ipv6_slash48_spec(top64_be: u64) -> IpPrefixSpec {
        IpPrefixSpec::V6Slash48(top64_be & 0xFFFF_FFFF_FFFF_0000u64)
    }

    pub struct SomaticGateState {
        pub slots_allocated: nat,
        pub quarantine: Map<IpPrefixSpec, u64>,
    }

    #[derive(Copy, Clone, PartialEq, Eq)]
    pub enum GateVerdict {
        DroppedQuarantined,
        RejectedCheckpoint1Cookie,
        RejectedCheckpoint2PreGate,
        SlotAllocatedAwaitingChunks,
        HandshakeEstablished,
        QuarantinedHetLoci1800s,
    }

    pub open spec fn is_prefix_quarantined(st: SomaticGateState, prefix: IpPrefixSpec, now_secs: u64) -> bool {
        st.quarantine.dom().contains(prefix) && now_secs < st.quarantine[prefix]
    }

    pub open spec fn spec_gate_process_handshake(
        st: SomaticGateState,
        prefix: IpPrefixSpec,
        now_secs: u64,
        cp1_ok: bool,
        cp2_pregate_ok: bool,
        all_chunks_present: bool,
        cp3_inner_auth_ok: bool,
    ) -> (SomaticGateState, GateVerdict) {
        if is_prefix_quarantined(st, prefix, now_secs) {
            (st, GateVerdict::DroppedQuarantined)
        } else if !cp1_ok {
            (st, GateVerdict::RejectedCheckpoint1Cookie)
        } else if !cp2_pregate_ok {
            (st, GateVerdict::RejectedCheckpoint2PreGate)
        } else {
            let st_alloc = SomaticGateState { slots_allocated: st.slots_allocated + 1, quarantine: st.quarantine };
            if !all_chunks_present {
                (st_alloc, GateVerdict::SlotAllocatedAwaitingChunks)
            } else {
                let freed_slots = (st_alloc.slots_allocated - 1) as nat;
                if cp3_inner_auth_ok {
                    (
                        SomaticGateState { slots_allocated: freed_slots, quarantine: st.quarantine },
                        GateVerdict::HandshakeEstablished,
                    )
                } else {
                    let expiry = if now_secs <= u64::MAX - QUARANTINE_TTL_SECS {
                        (now_secs + QUARANTINE_TTL_SECS) as u64
                    } else { u64::MAX };
                    (
                        SomaticGateState {
                            slots_allocated: freed_slots,
                            quarantine: st.quarantine.insert(prefix, expiry),
                        },
                        GateVerdict::QuarantinedHetLoci1800s,
                    )
                }
            }
        }
    }

    pub proof fn lemma_zero_slot_allocation_before_checkpoint2(
        st: SomaticGateState,
        prefix: IpPrefixSpec,
        now_secs: u64,
        cp1_ok: bool,
        cp2_pregate_ok: bool,
        all_chunks_present: bool,
        cp3_inner_auth_ok: bool,
    )
        requires !cp1_ok || !cp2_pregate_ok || is_prefix_quarantined(st, prefix, now_secs),
        ensures
            ({
                let (st_post, verdict) = spec_gate_process_handshake(
                    st, prefix, now_secs, cp1_ok, cp2_pregate_ok, all_chunks_present, cp3_inner_auth_ok
                );
                st_post.slots_allocated == st.slots_allocated && st_post == st
                    && (verdict == GateVerdict::DroppedQuarantined
                        || verdict == GateVerdict::RejectedCheckpoint1Cookie
                        || verdict == GateVerdict::RejectedCheckpoint2PreGate)
            }),
    { }

    pub proof fn lemma_het_loci_1800s_quarantine_on_post_cp2_failure(
        st: SomaticGateState,
        prefix: IpPrefixSpec,
        now_secs: u64,
        t_query: u64,
    )
        requires
            !is_prefix_quarantined(st, prefix, now_secs),
            now_secs <= u64::MAX - QUARANTINE_TTL_SECS,
        ensures
            ({
                let (st_post, verdict) = spec_gate_process_handshake(
                    st, prefix, now_secs, true, true, true, false
                );
                verdict == GateVerdict::QuarantinedHetLoci1800s
                    && st_post.slots_allocated == st.slots_allocated
                    && ((now_secs <= t_query && t_query < now_secs + 1_800u64) ==>
                        is_prefix_quarantined(st_post, prefix, t_query))
                    && (t_query >= now_secs + 1_800u64 ==> !is_prefix_quarantined(st_post, prefix, t_query))
            }),
    { }

    pub proof fn witness_stealth_envelope_bounds()
        ensures
            spec_max_clamped_pad_len(1_280usize, false) == Some(34u8),
            spec_max_clamped_pad_len(1_280usize, true) == Some(18u8),
    {
        lemma_zero_fragmentation_budget_and_eih_contraction(1_280usize, 255u8, false);
        lemma_zero_fragmentation_budget_and_eih_contraction(1_280usize, 255u8, true);
    }

    pub proof fn witness_somatic_gate_het_loci_quarantine()
        ensures
            ({
                let p1 = normalize_ipv4_slash24_spec(0xC0A8_010Au32);
                let p2 = normalize_ipv4_slash24_spec(0xC0A8_01FEu32);
                let st0 = SomaticGateState { slots_allocated: 0, quarantine: Map::empty() };
                let (st1, v1) = spec_gate_process_handshake(st0, p1, 10_000u64, true, false, false, false);
                let (st2, v2) = spec_gate_process_handshake(st1, p1, 10_000u64, true, true, true, false);
                let (st3, v3) = spec_gate_process_handshake(st2, p2, 11_799u64, true, true, true, true);
                p1 == p2 && v1 == GateVerdict::RejectedCheckpoint2PreGate && st1.slots_allocated == 0
                    && v2 == GateVerdict::QuarantinedHetLoci1800s && st2.slots_allocated == 0
                    && v3 == GateVerdict::DroppedQuarantined && st3.slots_allocated == 0
                    && !is_prefix_quarantined(st2, p2, 11_800u64)
            }),
    {
        assert((0xC0A8_010Au32 & 0xFFFF_FF00u32) == (0xC0A8_01FEu32 & 0xFFFF_FF00u32)) by (bit_vector);
        let p1 = normalize_ipv4_slash24_spec(0xC0A8_010Au32);
        let st0 = SomaticGateState { slots_allocated: 0, quarantine: Map::empty() };
        lemma_zero_slot_allocation_before_checkpoint2(st0, p1, 10_000u64, true, false, false, false);
        lemma_het_loci_1800s_quarantine_on_post_cp2_failure(st0, p1, 10_000u64, 11_799u64);
        lemma_het_loci_1800s_quarantine_on_post_cp2_failure(st0, p1, 10_000u64, 11_800u64);
    }

    #[verifier::bit_vector]
    pub proof fn lemma_amnezia_pack_unpack_bitwise_equiv(junk_prefix_len: u8, msg_tag: u8)
        requires junk_prefix_len <= 15u8,
        ensures
            ((junk_prefix_len << 4u8) | (msg_tag & 0x0Fu8)) == (add(mul(junk_prefix_len, 16u8), (msg_tag & 0x0Fu8))),
            (((junk_prefix_len << 4u8) | (msg_tag & 0x0Fu8)) >> 4u8) == junk_prefix_len,
            (((junk_prefix_len << 4u8) | (msg_tag & 0x0Fu8)) & 0x0Fu8) == (msg_tag & 0x0Fu8),
    { }

    #[verifier::bit_vector]
    pub proof fn lemma_amnezia_pack_unpack_bijection(junk_prefix_len: u8, msg_tag: u8)
        requires
            junk_prefix_len <= 15u8,
            msg_tag <= 15u8,
        ensures
            (((junk_prefix_len << 4u8) | (msg_tag & 0x0Fu8)) >> 4u8) == junk_prefix_len,
            (((junk_prefix_len << 4u8) | (msg_tag & 0x0Fu8)) & 0x0Fu8) == msg_tag,
    { }

    pub proof fn witness_amnezia_framing_bounds()
        ensures
            ((15u8 << 4u8) | (0x0Fu8 & 0x0Fu8)) == 0xFFu8,
            ((0u8 << 4u8) | (0x05u8 & 0x0Fu8)) == 0x05u8,
    {
        assert(((15u8 << 4u8) | (0x0Fu8 & 0x0Fu8)) == 0xFFu8) by (bit_vector);
        assert(((0u8 << 4u8) | (0x05u8 & 0x0Fu8)) == 0x05u8) by (bit_vector);
        lemma_amnezia_pack_unpack_bijection(15u8, 0x0Fu8);
        lemma_amnezia_pack_unpack_bijection(0u8, 0x05u8);
    }

    pub open spec fn spec_sip022_decoy_drain_remaining(drained: nat) -> nat {
        if drained >= MAX_SIP022_DECOY_DRAIN_BYTES as nat {
            0nat
        } else {
            (MAX_SIP022_DECOY_DRAIN_BYTES as nat - drained) as nat
        }
    }

    pub open spec fn spec_sip022_decoy_drain_step(
        drained: nat,
        read_bytes: nat,
        timed_out: bool,
    ) -> (nat, bool) {
        let clamped: nat = if drained > MAX_SIP022_DECOY_DRAIN_BYTES as nat {
            MAX_SIP022_DECOY_DRAIN_BYTES as nat
        } else {
            drained
        };
        if timed_out || read_bytes == 0 {
            (clamped, false)
        } else {
            let remaining = (MAX_SIP022_DECOY_DRAIN_BYTES as nat - clamped) as nat;
            if read_bytes >= remaining {
                (MAX_SIP022_DECOY_DRAIN_BYTES as nat, false)
            } else {
                (clamped + read_bytes, true)
            }
        }
    }

    pub open spec fn spec_sip022_decoy_drain_run(
        drained: nat,
        reads: Seq<(nat, bool)>,
    ) -> (nat, bool)
        decreases reads.len(),
    {
        let clamped: nat = if drained > MAX_SIP022_DECOY_DRAIN_BYTES as nat {
            MAX_SIP022_DECOY_DRAIN_BYTES as nat
        } else {
            drained
        };
        if reads.len() == 0 {
            (clamped, clamped < MAX_SIP022_DECOY_DRAIN_BYTES as nat)
        } else {
            let (read_bytes, timed_out) = reads[0];
            let (next_drained, cont) = spec_sip022_decoy_drain_step(clamped, read_bytes, timed_out);
            if !cont {
                (next_drained, false)
            } else {
                spec_sip022_decoy_drain_run(next_drained, reads.skip(1))
            }
        }
    }

    pub proof fn lemma_sip022_decoy_drain_bounded_termination(
        drained: nat,
        read_bytes: nat,
        timed_out: bool,
    )
        ensures
            ({
                let (next_drained, cont) = spec_sip022_decoy_drain_step(drained, read_bytes, timed_out);
                &&& next_drained <= MAX_SIP022_DECOY_DRAIN_BYTES as nat
                &&& (timed_out ==> !cont)
                &&& (read_bytes == 0 ==> !cont)
                &&& (drained >= MAX_SIP022_DECOY_DRAIN_BYTES as nat ==> !cont)
                &&& (next_drained >= MAX_SIP022_DECOY_DRAIN_BYTES as nat ==> !cont)
                &&& (cont ==> (
                    !timed_out
                    && read_bytes > 0
                    && next_drained < MAX_SIP022_DECOY_DRAIN_BYTES as nat
                    && next_drained > drained
                    && spec_sip022_decoy_drain_remaining(next_drained)
                        < spec_sip022_decoy_drain_remaining(drained)
                ))
            }),
    { }

    pub proof fn lemma_sip022_decoy_drain_run_bounded(
        drained: nat,
        reads: Seq<(nat, bool)>,
    )
        ensures
            ({
                let (final_drained, cont) = spec_sip022_decoy_drain_run(drained, reads);
                &&& final_drained <= MAX_SIP022_DECOY_DRAIN_BYTES as nat
                &&& (final_drained >= MAX_SIP022_DECOY_DRAIN_BYTES as nat ==> !cont)
                &&& (reads.len() >= spec_sip022_decoy_drain_remaining(drained) ==> !cont)
            }),
        decreases reads.len(),
    {
        let clamped: nat = if drained > MAX_SIP022_DECOY_DRAIN_BYTES as nat {
            MAX_SIP022_DECOY_DRAIN_BYTES as nat
        } else {
            drained
        };
        if reads.len() > 0 {
            let (read_bytes, timed_out) = reads[0];
            let (next_drained, cont) = spec_sip022_decoy_drain_step(clamped, read_bytes, timed_out);
            lemma_sip022_decoy_drain_bounded_termination(clamped, read_bytes, timed_out);
            if cont {
                lemma_sip022_decoy_drain_run_bounded(next_drained, reads.skip(1));
            }
        }
    }

    pub proof fn witness_sip022_decoy_drain_bounds()
        ensures
            spec_sip022_decoy_drain_step(0, 2_048, false) == (2_048nat, true),
            spec_sip022_decoy_drain_step(14_336, 2_048, false) == (16_384nat, false),
            spec_sip022_decoy_drain_step(14_336, 99_999, false) == (16_384nat, false),
            spec_sip022_decoy_drain_step(2_048, 0, false) == (2_048nat, false),
            spec_sip022_decoy_drain_step(2_048, 512, true) == (2_048nat, false),
    {
        lemma_sip022_decoy_drain_bounded_termination(0, 2_048, false);
        lemma_sip022_decoy_drain_bounded_termination(14_336, 2_048, false);
        lemma_sip022_decoy_drain_bounded_termination(14_336, 99_999, false);
        lemma_sip022_decoy_drain_bounded_termination(2_048, 0, false);
        lemma_sip022_decoy_drain_bounded_termination(2_048, 512, true);
    }

    pub proof fn lemma_quantum_padded_mod(raw_len: usize, block: usize, rem: usize, out: usize)
        requires
            block > 0,
            rem == raw_len % block,
            rem > 0,
            out == raw_len + (block - rem),
        ensures
            out % block == 0,
    {
        let q = raw_len / block;
        vstd::arithmetic::div_mod::lemma_fundamental_div_mod(raw_len as int, block as int);
        vstd::arithmetic::div_mod::lemma_mod_bound(raw_len as int, block as int);
        assert((out as int) == ((q as int) + 1) * (block as int)) by (nonlinear_arith)
            requires
                raw_len as int == (block as int) * (q as int) + (rem as int),
                (rem as int) < (block as int),
                (out as int) == (raw_len as int) + ((block as int) - (rem as int));
        vstd::arithmetic::div_mod::lemma_mod_multiples_basic((q as int) + 1, block as int);
        assert(((out as int) % (block as int)) == 0);
    }

    #[inline(always)]
    fn ghost_quantum_padded_mod(raw_len: usize, block: usize, rem: usize, out: usize)
        requires
            block > 0,
            rem == raw_len % block,
            rem > 0,
            out == raw_len + (block - rem),
        ensures
            out % block == 0,
    {
        proof {
            lemma_quantum_padded_mod(raw_len, block, rem, out);
        }
    }

    pub proof fn lemma_ble_fragment_plan_bounds(
        payload_len: usize,
        min_chunk: usize,
        chunk: usize,
        total_usize: usize,
    )
        requires
            1 <= payload_len,
            payload_len <= MAX_BLE_DATAGRAM_BYTES,
            min_chunk == (((payload_len - 1) as usize) / MAX_BLE_FRAGMENTS) + 1,
            chunk >= min_chunk,
            BLE_MIN_CHUNK_BYTES <= chunk,
            chunk <= BLE_MAX_CHUNK_BYTES,
            total_usize == (((payload_len - 1) as usize) / chunk) + 1,
        ensures
            1 <= total_usize,
            total_usize <= MAX_BLE_FRAGMENTS,
            ((total_usize - 1) as nat) * (chunk as nat) < (payload_len as nat),
            (payload_len as nat) <= (total_usize as nat) * (chunk as nat),
    {
        let m: int = payload_len - 1;
        let c: int = chunk as int;
        vstd::arithmetic::div_mod::lemma_fundamental_div_mod(m, 64);
        vstd::arithmetic::div_mod::lemma_mod_bound(m, 64);
        assert(m < 64 * (min_chunk as int)) by (nonlinear_arith)
            requires
                m == 64 * (m / 64) + (m % 64),
                (m % 64) < 64,
                (min_chunk as int) == (m / 64) + 1;
        assert(m < 64 * c) by (nonlinear_arith)
            requires
                m < 64 * (min_chunk as int),
                c >= (min_chunk as int);
        let q: int = m / c;
        let r: int = m % c;
        vstd::arithmetic::div_mod::lemma_fundamental_div_mod(m, c);
        vstd::arithmetic::div_mod::lemma_mod_bound(m, c);
        if q >= 64 {
            assert(m >= 64 * c) by (nonlinear_arith)
                requires
                    m == c * q + r,
                    q >= 64,
                    r >= 0,
                    c >= 20;
            assert(false);
        }
        assert(0 <= q && q <= 63);
        assert(1 <= total_usize && total_usize <= 64);
        assert(((total_usize - 1) as nat) * (chunk as nat) < (payload_len as nat)) by (nonlinear_arith)
            requires
                total_usize >= 1,
                q >= 0,
                (total_usize as int) == q + 1,
                (payload_len as int) == m + 1,
                m == c * q + r,
                r >= 0,
                c == (chunk as int);
        assert((payload_len as nat) <= (total_usize as nat) * (chunk as nat)) by (nonlinear_arith)
            requires
                (total_usize as int) == q + 1,
                (payload_len as int) == m + 1,
                m == c * q + r,
                r < c,
                c == (chunk as int);
    }

    #[inline(always)]
    fn ghost_ble_fragment_plan_bounds(
        payload_len: usize,
        min_chunk: usize,
        chunk: usize,
        total_usize: usize,
    )
        requires
            1 <= payload_len,
            payload_len <= MAX_BLE_DATAGRAM_BYTES,
            min_chunk == (((payload_len - 1) as usize) / MAX_BLE_FRAGMENTS) + 1,
            chunk >= min_chunk,
            BLE_MIN_CHUNK_BYTES <= chunk,
            chunk <= BLE_MAX_CHUNK_BYTES,
            total_usize == (((payload_len - 1) as usize) / chunk) + 1,
        ensures
            1 <= total_usize,
            total_usize <= MAX_BLE_FRAGMENTS,
            ((total_usize - 1) as nat) * (chunk as nat) < (payload_len as nat),
            (payload_len as nat) <= (total_usize as nat) * (chunk as nat),
    {
        proof {
            lemma_ble_fragment_plan_bounds(payload_len, min_chunk, chunk, total_usize);
        }
    }
} // verus!

#[cfg(not(verus_keep_ghost))]
#[inline(always)]
const fn ghost_quantum_padded_mod(_raw_len: usize, _block: usize, _rem: usize, _out: usize) {}

#[cfg(not(verus_keep_ghost))]
#[inline(always)]
const fn ghost_ble_fragment_plan_bounds(
    _payload_len: usize,
    _min_chunk: usize,
    _chunk: usize,
    _total_usize: usize,
) {
}

// ============================================================================
// 1. Live Two-Phase `VerifiedReplayWindowMachine` & `ReplayPreCheckWitness`
// ============================================================================

dual_impl_const_verified! {
    impl ReplayPreCheckWitness {
        /// Inspect the pre-checked packet counter carried by this linear witness.
        #[inline]
        #[must_use]
        pub const fn counter(&self) -> (c: u64)
            requires [ self.wf(), ]
            ensures [ c == self.spec_counter(), ]
        {
            self.counter
        }

        /// Consume this linear pre-AEAD witness and extract its counter.
        #[inline]
        #[must_use]
        pub const fn consume(self) -> (c: u64)
            requires [ self.wf(), ]
            ensures [ c == self.spec_counter(), ]
        {
            self.counter
        }
    }
}

dual_impl_const_verified! {
    impl VerifiedReplayWindowMachine {
        /// Construct an empty, uninitialized two-phase replay window state machine.
        #[inline]
        #[must_use]
        pub const fn new() -> (m: Self)
            requires []
            ensures [
                m.wf(),
                !m.spec_initialized(),
                m.spec_highest_seen() == 0,
            ]
        {
            Self {
                initialized: false,
                highest_seen: 0,
            }
        }

        /// Return `true` iff at least one AEAD-authenticated packet counter has been committed.
        #[inline]
        #[must_use]
        pub const fn is_initialized(&self) -> (init: bool)
            requires [ self.wf(), ]
            ensures [ init == self.spec_initialized(), ]
        {
            self.initialized
        }

        /// Highest AEAD-authenticated packet counter committed so far (`0` when uninitialized).
        #[inline]
        #[must_use]
        pub const fn highest_seen(&self) -> (h: u64)
            requires [ self.wf(), ]
            ensures [
                h == self.spec_highest_seen(),
                !self.spec_initialized() ==> h == 0,
            ]
        {
            self.highest_seen
        }
    }
}

dual_impl_verified! {
    impl VerifiedReplayWindowMachine {
        /// Phase 1 (Pre-AEAD): Read-only freshness check (`&self` => zero mutation before AEAD!).
        /// Mints a move-only linear [`ReplayPreCheckWitness`] iff `counter` is fresh.
        #[inline]
        #[must_use]
        pub fn pre_check(
            &self,
            counter: u64,
            bitmap_bit_set: bool,
        ) -> (res: Option<ReplayPreCheckWitness>)
            requires [ self.wf(), ]
            ensures [
                (res is Some) <==> self.spec_is_fresh(counter, bitmap_bit_set),
                match res {
                    Some(w) => w.wf() && w.spec_counter() == counter,
                    None => !self.spec_is_fresh(counter, bitmap_bit_set),
                },
            ]
        {
            if replay_window_is_fresh(self.initialized, self.highest_seen, counter, bitmap_bit_set) {
                Some(ReplayPreCheckWitness { counter, _seal: 1 })
            } else {
                None
            }
        }

        /// Phase 2 (Post-AEAD): Consume linear [`ReplayPreCheckWitness`] and commit `counter`
        /// monotonically iff still fresh against the live 65,536-bit ring bitmap.
        #[inline]
        pub fn commit_with_witness(
            &mut self,
            witness: ReplayPreCheckWitness,
            bitmap_bit_set_now: bool,
        ) -> (committed: bool)
            requires [
                old(self).wf(),
                witness.wf(),
            ]
            ensures [
                final(self).wf(),
                !old(self).spec_is_fresh(witness.spec_counter(), bitmap_bit_set_now) ==> (
                    !committed && *final(self) == *old(self)
                ),
                old(self).spec_is_fresh(witness.spec_counter(), bitmap_bit_set_now) ==> (
                    committed
                    && final(self).spec_initialized()
                    && final(self).spec_highest_seen() >= old(self).spec_highest_seen()
                    && final(self).spec_highest_seen() >= witness.spec_counter()
                    && (!old(self).spec_initialized() || witness.spec_counter() > old(self).spec_highest_seen()
                        ==> final(self).spec_highest_seen() == witness.spec_counter())
                    && (old(self).spec_initialized() && witness.spec_counter() <= old(self).spec_highest_seen()
                        ==> final(self).spec_highest_seen() == old(self).spec_highest_seen())
                ),
            ]
        {
            let counter = witness.consume();
            if !replay_window_is_fresh(
                self.initialized,
                self.highest_seen,
                counter,
                bitmap_bit_set_now,
            ) {
                return false;
            }
            if !self.initialized || counter > self.highest_seen {
                self.highest_seen = counter;
            }
            self.initialized = true;
            true
        }
    }
}

// ============================================================================
// 2. Live `VerifiedSomaticGateMachine` & Move-Only `TransportSessionPermit`
// ============================================================================

dual_impl_const_verified! {
    impl TransportSessionPermit {
        /// Handshake identifier bound to this linear Checkpoint-3 session permit.
        #[inline]
        #[must_use]
        pub const fn handshake_id(&self) -> (id: u64)
            requires [ self.wf(), ]
            ensures [ id == self.spec_handshake_id(), ]
        {
            self.handshake_id
        }

        /// Consume this linear permit at session-key derivation time.
        #[inline]
        #[must_use]
        pub const fn consume(self) -> (id: u64)
            requires [ self.wf(), ]
            ensures [ id == self.spec_handshake_id(), ]
        {
            self.handshake_id
        }
    }
}

dual_impl_const_verified! {
    impl VerifiedSomaticGateMachine {
        /// Construct with `25% / 15%` low-load Schmitt-trigger hysteresis thresholds.
        #[inline]
        #[must_use]
        pub const fn new_somatic_25_15() -> (m: Self)
            requires []
            ensures [
                m.wf(),
                m.spec_active_slots() == 0,
                m.spec_quarantine_count() == 0,
                m.spec_engage_pct() == SOMATIC_LOAD_ENGAGE_PCT,
                m.spec_disengage_pct() == SOMATIC_LOAD_DISENGAGE_PCT,
                !m.spec_cookie_latch(),
                !m.spec_force_cookie(),
                m.spec_c_load() == 0,
            ]
        {
            Self {
                active_slots: 0,
                quarantine_count: 0,
                load_pct: 0,
                engage_pct: SOMATIC_LOAD_ENGAGE_PCT,
                disengage_pct: SOMATIC_LOAD_DISENGAGE_PCT,
                cookie_gate_active: false,
                force_cookie_under_load: false,
                c_load: 0,
            }
        }

        /// Construct with `75% / 50%` high-load Schmitt-trigger hysteresis thresholds.
        #[inline]
        #[must_use]
        pub const fn new_high_load_75_50() -> (m: Self)
            requires []
            ensures [
                m.wf(),
                m.spec_active_slots() == 0,
                m.spec_quarantine_count() == 0,
                m.spec_engage_pct() == SOMATIC_HIGH_LOAD_ENGAGE_PCT,
                m.spec_disengage_pct() == SOMATIC_HIGH_LOAD_DISENGAGE_PCT,
                !m.spec_cookie_latch(),
                !m.spec_force_cookie(),
                m.spec_c_load() == 0,
            ]
        {
            Self {
                active_slots: 0,
                quarantine_count: 0,
                load_pct: 0,
                engage_pct: SOMATIC_HIGH_LOAD_ENGAGE_PCT,
                disengage_pct: SOMATIC_HIGH_LOAD_DISENGAGE_PCT,
                cookie_gate_active: false,
                force_cookie_under_load: false,
                c_load: 0,
            }
        }

        /// Current encapsulated Checkpoint-1 micro-puzzle leading-zero difficulty (`0..=20`).
        #[inline]
        #[must_use]
        pub const fn c_load(&self) -> (c: u8)
            requires [ self.wf(), ]
            ensures [ c == self.spec_c_load(), c <= SOMATIC_MAX_C_LOAD, ]
        {
            self.c_load
        }

        /// Whether Checkpoint-1 cookie gating is explicitly forced on regardless of load.
        #[inline]
        #[must_use]
        pub const fn force_cookie_under_load(&self) -> (f: bool)
            requires [ self.wf(), ]
            ensures [ f == self.spec_force_cookie(), ]
        {
            self.force_cookie_under_load
        }

        /// Returns `true` when Checkpoint-1 stateless cookie/puzzle gating is engaged.
        #[inline]
        #[must_use]
        pub const fn is_cookie_gate_active(&self) -> (active: bool)
            requires [ self.wf(), ]
            ensures [ active == (self.spec_cookie_latch() || self.spec_force_cookie()), ]
        {
            self.cookie_gate_active || self.force_cookie_under_load
        }

        /// Current clamped CPU load percentage (`0..=100`).
        #[inline]
        #[must_use]
        pub const fn load_pct(&self) -> (pct: u8)
            requires [ self.wf(), ]
            ensures [ pct == self.spec_load_pct(), pct <= 100, ]
        {
            self.load_pct
        }

        /// Tracked active reassembly slot count (`<= 256`).
        #[inline]
        #[must_use]
        pub const fn active_slots(&self) -> (slots: usize)
            requires [ self.wf(), ]
            ensures [ slots == self.spec_active_slots(), slots <= MAX_SOMATIC_REASSEMBLY_SLOTS, ]
        {
            self.active_slots
        }

        /// Tracked active prefix quarantine count (`<= 4,096`).
        #[inline]
        #[must_use]
        pub const fn quarantine_count(&self) -> (cnt: usize)
            requires [ self.wf(), ]
            ensures [ cnt == self.spec_quarantine_count(), cnt <= MAX_SOMATIC_QUARANTINE_PREFIXES, ]
        {
            self.quarantine_count
        }

        /// Law II Passivity: unauthenticated noise or quarantined ingress produces strictly
        /// `0` outbound packets, `0` outbound wire bytes, and `0` state-potential `ΔΦ`.
        #[inline]
        #[must_use]
        pub const fn on_unauthenticated_noise(&self, _wire_in_bytes: usize) -> (out: (usize, usize, usize))
            requires [ self.wf(), ]
            ensures [
                out.0 == 0usize,
                out.1 == 0usize,
                out.2 == 0usize,
            ]
        {
            (0, 0, 0)
        }

        /// Law II Passivity & De-Amplification: pre-gate Checkpoint-1 `CookieChallenge` emits
        /// `<= 1` packet (`81` B `< 0.1x` for `wire_in >= 1,200` B) and strictly `0` slot `ΔΦ`.
        #[inline]
        #[must_use]
        pub const fn on_cp1_cookie_challenge(&self, wire_in_bytes: usize) -> (out: (usize, usize, usize))
            requires [ self.wf(), ]
            ensures [
                out.0 <= 1usize,
                out.1 <= SOMATIC_COOKIE_CHALLENGE_WIRE_BYTES,
                out.2 == 0usize,
                wire_in_bytes < SOMATIC_CHUNK0_MIN_WIRE_BYTES ==> (out.0 == 0 && out.1 == 0),
                wire_in_bytes >= QUIC_INITIAL_MIN_BYTES ==> (
                    out.0 == 1
                    && out.1 == SOMATIC_COOKIE_CHALLENGE_WIRE_BYTES
                    && (out.1 as nat) * 10 < (wire_in_bytes as nat)
                ),
            ]
        {
            if wire_in_bytes < SOMATIC_CHUNK0_MIN_WIRE_BYTES {
                (0, 0, 0)
            } else {
                (1, SOMATIC_COOKIE_CHALLENGE_WIRE_BYTES, 0)
            }
        }
    }
}

dual_impl_verified! {
    impl VerifiedSomaticGateMachine {
        /// Construct a `VerifiedSomaticGateMachine` with arbitrary validated hysteresis thresholds.
        #[inline]
        #[must_use]
        pub fn new_with_hysteresis(engage_pct: u8, disengage_pct: u8) -> (res: Option<Self>)
            requires []
            ensures [
                (disengage_pct >= engage_pct || engage_pct > 100) ==> res is None,
                (disengage_pct < engage_pct && engage_pct <= 100) ==> match res {
                    Some(m) => m.wf()
                        && m.spec_engage_pct() == engage_pct
                        && m.spec_disengage_pct() == disengage_pct
                        && m.spec_active_slots() == 0
                        && m.spec_quarantine_count() == 0,
                    None => false,
                },
            ]
        {
            if disengage_pct >= engage_pct || engage_pct > 100 {
                None
            } else {
                Some(Self {
                    active_slots: 0,
                    quarantine_count: 0,
                    load_pct: 0,
                    engage_pct,
                    disengage_pct,
                    cookie_gate_active: false,
                    force_cookie_under_load: false,
                    c_load: 0,
                })
            }
        }

        /// Update Checkpoint-1 micro-puzzle leading-zero difficulty, clamping to `<= 20`.
        #[inline]
        pub fn set_c_load(&mut self, c_load: u8) -> (clamped: u8)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                clamped <= SOMATIC_MAX_C_LOAD,
                final(self).spec_c_load() == clamped,
                c_load <= SOMATIC_MAX_C_LOAD ==> clamped == c_load,
                c_load > SOMATIC_MAX_C_LOAD ==> clamped == SOMATIC_MAX_C_LOAD,
            ]
        {
            let clamped = if c_load > SOMATIC_MAX_C_LOAD {
                SOMATIC_MAX_C_LOAD
            } else {
                c_load
            };
            self.c_load = clamped;
            clamped
        }

        /// Toggle explicit forced Checkpoint-1 cookie gating without breaking `wf(&self)`.
        #[inline]
        pub fn set_force_cookie_under_load(&mut self, enabled: bool) -> (unit: ())
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                final(self).spec_force_cookie() == enabled,
                final(self).spec_active_slots() == old(self).spec_active_slots(),
                final(self).spec_quarantine_count() == old(self).spec_quarantine_count(),
            ]
        {
            self.force_cookie_under_load = enabled;
        }

        /// Update load percentage with verified Schmitt-trigger hysteresis (`engage_pct / disengage_pct`).
        #[inline]
        pub fn update_load_pct(&mut self, raw_load_pct: u8) -> (active: bool)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                final(self).spec_load_pct() <= 100,
                raw_load_pct >= old(self).spec_engage_pct() ==> final(self).spec_cookie_latch(),
                raw_load_pct <= old(self).spec_disengage_pct() ==> !final(self).spec_cookie_latch(),
                (old(self).spec_disengage_pct() < raw_load_pct && raw_load_pct < old(self).spec_engage_pct())
                    ==> final(self).spec_cookie_latch() == old(self).spec_cookie_latch(),
                active == (final(self).spec_cookie_latch() || final(self).spec_force_cookie()),
            ]
        {
            let clamped = if raw_load_pct > 100 { 100 } else { raw_load_pct };
            self.load_pct = clamped;
            if clamped >= self.engage_pct {
                self.cookie_gate_active = true;
            } else if clamped <= self.disengage_pct {
                self.cookie_gate_active = false;
            }
            self.cookie_gate_active || self.force_cookie_under_load
        }

        /// Reconcile live slot & quarantine counts after TTL expiry sweeps, clamping within hard bounds.
        #[inline]
        pub fn sync_after_ttl_sweep(&mut self, live_slots: usize, live_quarantine: usize) -> (unit: ())
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                live_slots <= MAX_SOMATIC_REASSEMBLY_SLOTS ==> final(self).spec_active_slots() == live_slots,
                live_quarantine <= MAX_SOMATIC_QUARANTINE_PREFIXES ==> final(self).spec_quarantine_count() == live_quarantine,
            ]
        {
            self.active_slots = if live_slots > MAX_SOMATIC_REASSEMBLY_SLOTS {
                MAX_SOMATIC_REASSEMBLY_SLOTS
            } else {
                live_slots
            };
            self.quarantine_count = if live_quarantine > MAX_SOMATIC_QUARANTINE_PREFIXES {
                MAX_SOMATIC_QUARANTINE_PREFIXES
            } else {
                live_quarantine
            };
        }

        /// Allocate one Checkpoint-2 reassembly slot (`<= 256`).
        #[inline]
        pub fn try_allocate_slot(&mut self) -> (ok: bool)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                old(self).spec_active_slots() >= MAX_SOMATIC_REASSEMBLY_SLOTS ==> (
                    !ok && final(self).spec_active_slots() == old(self).spec_active_slots()
                ),
                old(self).spec_active_slots() < MAX_SOMATIC_REASSEMBLY_SLOTS ==> (
                    ok && final(self).spec_active_slots() == old(self).spec_active_slots() + 1
                ),
            ]
        {
            if self.active_slots >= MAX_SOMATIC_REASSEMBLY_SLOTS {
                false
            } else {
                self.active_slots += 1;
                true
            }
        }

        /// Release one active Checkpoint-2 reassembly slot upon expiry or abort.
        #[inline]
        pub fn release_slot(&mut self) -> (unit: ())
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                old(self).spec_active_slots() > 0 ==> final(self).spec_active_slots() == old(self).spec_active_slots() - 1,
                old(self).spec_active_slots() == 0 ==> final(self).spec_active_slots() == 0,
            ]
        {
            if self.active_slots > 0 {
                self.active_slots -= 1;
            }
        }

        /// Law III: Complete Checkpoint 3, releasing the reassembly slot and EITHER minting a
        /// move-only linear [`TransportSessionPermit`] (when `cp3_auth_ok`) OR computing a bounded
        /// `<= 4,096` prefix quarantine action `(evict_oldest_first, expiry_secs)`.
        #[inline]
        pub fn complete_checkpoint3(
            &mut self,
            handshake_id: u64,
            cp3_auth_ok: bool,
            allow_quarantine: bool,
            already_quarantined: bool,
            now_secs: u64,
        ) -> (res: (Option<TransportSessionPermit>, Option<(bool, u64)>))
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                cp3_auth_ok ==> (
                    res.0 is Some
                    && res.0.unwrap().wf()
                    && res.0.unwrap().spec_handshake_id() == handshake_id
                    && res.1 is None
                ),
                !cp3_auth_ok ==> res.0 is None,
                (!cp3_auth_ok && !allow_quarantine) ==> res.1 is None,
                (!cp3_auth_ok && allow_quarantine) ==> (
                    res.1 is Some
                    && final(self).spec_quarantine_count() <= MAX_SOMATIC_QUARANTINE_PREFIXES
                ),
            ]
        {
            if self.active_slots > 0 {
                self.active_slots -= 1;
            }
            let (verdict, expiry) = somatic_gate_decide_admission(
                false,
                true,
                true,
                true,
                cp3_auth_ok,
                now_secs,
            );
            if cp3_auth_ok && verdict == SOMATIC_VERDICT_HANDSHAKE_ESTABLISHED {
                (
                    Some(TransportSessionPermit {
                        handshake_id,
                        _seal: 1,
                    }),
                    None,
                )
            } else if allow_quarantine && verdict == SOMATIC_VERDICT_QUARANTINED_1800S {
                let evict_oldest = if already_quarantined {
                    false
                } else if self.quarantine_count < MAX_SOMATIC_QUARANTINE_PREFIXES {
                    self.quarantine_count += 1;
                    false
                } else {
                    true
                };
                (None, Some((evict_oldest, expiry)))
            } else {
                (None, None)
            }
        }

        /// Law III: Mint an initiator-side [`TransportSessionPermit`] iff mutual responder
        /// confirmation tag and optional cohort signature succeeded.
        #[inline]
        #[must_use]
        pub fn mint_initiator_session_permit(
            handshake_id: u64,
            mutual_confirm_verified: bool,
        ) -> (res: Option<TransportSessionPermit>)
            requires []
            ensures [
                (res is Some) <==> mutual_confirm_verified,
                match res {
                    Some(p) => p.wf() && p.spec_handshake_id() == handshake_id,
                    None => !mutual_confirm_verified,
                },
            ]
        {
            if mutual_confirm_verified {
                Some(TransportSessionPermit {
                    handshake_id,
                    _seal: 1,
                })
            } else {
                None
            }
        }
    }
}

// ============================================================================
// 3. Live `VerifiedSip022SessionMachine` (Counter Monotonicity & Decoy Drain Φ)
// ============================================================================

dual_impl_const_verified! {
    impl VerifiedSip022SessionMachine {
        /// Construct a post-handshake SIP022 half starting at `chunk_counter = 2` and `Φ = 16,384`.
        #[inline]
        #[must_use]
        pub const fn new_post_handshake() -> (m: Self)
            requires []
            ensures [
                m.wf(),
                !m.spec_exhausted(),
                m.spec_next_ctr() == 2,
                m.spec_bytes_drained() == 0,
                m.spec_drain_potential() == MAX_SIP022_DECOY_DRAIN_BYTES as nat,
            ]
        {
            Self {
                next_ctr: 2,
                exhausted: false,
                bytes_drained: 0,
            }
        }

        /// Inspect the next monotonic chunk counter, or `None` once `u64::MAX` has been consumed.
        #[inline]
        #[must_use]
        pub const fn next_counter(&self) -> (res: Option<u64>)
            requires [ self.wf(), ]
            ensures [
                self.spec_exhausted() ==> res is None,
                !self.spec_exhausted() ==> (res == Some(self.spec_next_ctr()) && self.spec_next_ctr() >= 2),
            ]
        {
            if self.exhausted {
                None
            } else {
                Some(self.next_ctr)
            }
        }

        /// Cumulative decoy bytes drained so far (`0..=16,384`).
        #[inline]
        #[must_use]
        pub const fn bytes_drained(&self) -> (d: usize)
            requires [ self.wf(), ]
            ensures [ d == self.spec_bytes_drained(), d <= MAX_SIP022_DECOY_DRAIN_BYTES, ]
        {
            self.bytes_drained
        }

        /// Remaining decoy drain Lyapunov potential `Φ = 16,384 - bytes_drained`.
        #[inline]
        #[must_use]
        pub const fn drain_potential(&self) -> (phi: usize)
            requires [ self.wf(), ]
            ensures [
                (phi as nat) == self.spec_drain_potential(),
                phi <= MAX_SIP022_DECOY_DRAIN_BYTES,
                phi + self.spec_bytes_drained() == MAX_SIP022_DECOY_DRAIN_BYTES,
            ]
        {
            MAX_SIP022_DECOY_DRAIN_BYTES - self.bytes_drained
        }
    }
}

dual_impl_verified! {
    impl VerifiedSip022SessionMachine {
        /// Construct a SIP022 counter machine at an explicit starting counter (`>= 2`).
        #[inline]
        #[must_use]
        pub fn with_starting_counter(start_ctr: u64) -> (res: Option<Self>)
            requires []
            ensures [
                start_ctr < 2 ==> res is None,
                start_ctr >= 2 ==> match res {
                    Some(m) => m.wf() && !m.spec_exhausted() && m.spec_next_ctr() == start_ctr,
                    None => false,
                },
            ]
        {
            if start_ctr < 2 {
                None
            } else {
                Some(Self {
                    next_ctr: start_ctr,
                    exhausted: false,
                    bytes_drained: 0,
                })
            }
        }

        /// Advance the SIP022 record counter strictly monotonically, failing closed permanently
        /// once `u64::MAX` has been consumed (never wrapping to `0` or `2`).
        #[inline]
        pub fn advance_counter(&mut self) -> (res: Option<u64>)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                old(self).spec_exhausted() ==> (
                    res is None && final(self).spec_exhausted()
                ),
                (!old(self).spec_exhausted() && old(self).spec_next_ctr() == u64::MAX) ==> (
                    res == Some(u64::MAX) && final(self).spec_exhausted()
                ),
                (!old(self).spec_exhausted() && old(self).spec_next_ctr() < u64::MAX) ==> (
                    res == Some(old(self).spec_next_ctr())
                    && !final(self).spec_exhausted()
                    && final(self).spec_next_ctr() == old(self).spec_next_ctr() + 1
                    && final(self).spec_next_ctr() > old(self).spec_next_ctr()
                ),
            ]
        {
            if self.exhausted {
                return None;
            }
            let cur = self.next_ctr;
            if cur == u64::MAX {
                self.exhausted = true;
            } else {
                self.next_ctr = cur + 1;
            }
            Some(cur)
        }

        /// Validate SIP022 payload (`<= 16,384` B) and padding (`<= 900` B) combined ceiling (`<= 16,384 + 900`).
        #[inline]
        #[must_use]
        pub fn validate_frame_with_padding(payload_len: usize, pad_len: usize) -> (ok: bool)
            requires []
            ensures [
                ok <==> (
                    payload_len <= TLS_MAX_RECORD_PAYLOAD
                    && pad_len <= SIP022_MAX_PADDING
                ),
                ok ==> payload_len + pad_len <= MAX_SIP022_FRAME_WITH_PADDING_BYTES,
            ]
        {
            payload_len <= TLS_MAX_RECORD_PAYLOAD && pad_len <= SIP022_MAX_PADDING
        }

        /// Overflow-free computation of SIP022 `TLSInnerPlaintext` AEAD ciphertext length
        /// (`plaintext_len + 1 + pad_len + 16 <= 16,384` B).
        #[inline]
        #[must_use]
        pub fn validate_data_record_cipher_len(plaintext_len: usize, pad_len: usize) -> (res: Option<usize>)
            requires []
            ensures [
                match res {
                    Some(cipher_len) => (cipher_len as nat) == (plaintext_len as nat) + 1 + (pad_len as nat) + 16
                        && cipher_len <= TLS_MAX_RECORD_PAYLOAD,
                    None => (plaintext_len as nat) + 1 + (pad_len as nat) + 16 > (TLS_MAX_RECORD_PAYLOAD as nat),
                },
            ]
        {
            if plaintext_len > TLS_MAX_RECORD_PAYLOAD - 17 {
                None
            } else {
                let min_cipher = plaintext_len + 17;
                if pad_len > TLS_MAX_RECORD_PAYLOAD - min_cipher {
                    None
                } else {
                    Some(min_cipher + pad_len)
                }
            }
        }

        /// Compute the bounded next decoy-drain read slice length (`<= buf_len` and `<= Φ`).
        #[inline]
        #[must_use]
        pub fn next_decoy_read_len(&self, buf_len: usize) -> (next_len: usize)
            requires [ self.wf(), ]
            ensures [
                next_len <= buf_len,
                (next_len as nat) <= self.spec_drain_potential(),
                self.spec_drain_potential() == 0 ==> next_len == 0,
                (self.spec_drain_potential() > 0 && buf_len > 0) ==> next_len > 0,
            ]
        {
            sip022_decoy_drain_next_read_len(self.bytes_drained, buf_len)
        }

        /// Advance decoy drain by one observation, proving strict Lyapunov descent `Φ' < Φ` whenever continuing.
        #[inline]
        pub fn advance_decoy_drain(&mut self, read_bytes: usize, timed_out: bool) -> (should_continue: bool)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                timed_out ==> !should_continue,
                read_bytes == 0 ==> !should_continue,
                final(self).spec_drain_potential() == 0 ==> !should_continue,
                should_continue ==> (
                    !timed_out
                    && read_bytes > 0
                    && final(self).spec_drain_potential() < old(self).spec_drain_potential()
                ),
            ]
        {
            let (next_drained, cont) =
                sip022_decoy_drain_step(self.bytes_drained, read_bytes, timed_out);
            self.bytes_drained = next_drained;
            cont
        }
    }
}

// ============================================================================
// 4. Unified Verified BLE Fragmenter, BLE Reassembler & L2CAP Stream Framer
// ============================================================================

dual_impl_verified! {
    impl VerifiedBleFramerSpec {
        /// Compute the clamped `(effective_chunk_bytes, total_fragments)` plan for a BLE datagram
        /// (`payload_len <= 16,384` B, `chunk in 20..=512` B, `total_fragments in 1..=64`).
        #[inline]
        #[must_use]
        pub fn compute_plan(
            payload_len: usize,
            max_chunk_bytes: usize,
        ) -> (res: Option<(usize, u8)>)
            requires []
            ensures [
                payload_len > MAX_BLE_DATAGRAM_BYTES ==> res is None,
                payload_len <= MAX_BLE_DATAGRAM_BYTES ==> match res {
                    Some((chunk, total)) => {
                        &&& BLE_MIN_CHUNK_BYTES <= chunk
                        &&& chunk <= BLE_MAX_CHUNK_BYTES
                        &&& 1u8 <= total
                        &&& (total as usize) <= MAX_BLE_FRAGMENTS
                        &&& (payload_len == 0 ==> total == 1u8)
                        &&& (payload_len > 0 ==> (
                            (((total as usize) - 1) as nat) * (chunk as nat) < (payload_len as nat)
                            && (payload_len as nat) <= ((total as usize) as nat) * (chunk as nat)
                        ))
                    },
                    None => false,
                },
            ]
        {
            if payload_len > MAX_BLE_DATAGRAM_BYTES {
                return None;
            }
            let req = if max_chunk_bytes < BLE_MIN_CHUNK_BYTES {
                BLE_MIN_CHUNK_BYTES
            } else if max_chunk_bytes > BLE_MAX_CHUNK_BYTES {
                BLE_MAX_CHUNK_BYTES
            } else {
                max_chunk_bytes
            };
            if payload_len == 0 {
                return Some((req, 1u8));
            }
            let min_chunk = ((payload_len - 1) / MAX_BLE_FRAGMENTS) + 1;
            let chunk = if req >= min_chunk { req } else { min_chunk };
            let total_usize = ((payload_len - 1) / chunk) + 1;
            ghost_ble_fragment_plan_bounds(payload_len, min_chunk, chunk, total_usize);
            Some((chunk, total_usize as u8))
        }

        /// Compute bounds-checked `(start, end)` slice indices for BLE fragment `frag_idx`.
        #[inline]
        #[must_use]
        pub fn fragment_slice_bounds(
            payload_len: usize,
            chunk_bytes: usize,
            frag_idx: u8,
        ) -> (bounds: (usize, usize))
            requires [
                1 <= payload_len,
                payload_len <= MAX_BLE_DATAGRAM_BYTES,
                BLE_MIN_CHUNK_BYTES <= chunk_bytes,
                chunk_bytes <= BLE_MAX_CHUNK_BYTES,
                (frag_idx as nat) * (chunk_bytes as nat) < (payload_len as nat),
            ]
            ensures [
                bounds.0 == (frag_idx as usize) * chunk_bytes,
                bounds.0 < bounds.1,
                bounds.1 <= payload_len,
                bounds.1 - bounds.0 <= chunk_bytes,
            ]
        {
            let start = (frag_idx as usize) * chunk_bytes;
            let rem = payload_len - start;
            let len = if rem < chunk_bytes { rem } else { chunk_bytes };
            (start, start + len)
        }

        /// Validate the 4-byte Mycelium BLE fragment header invariants (`1 <= total <= 64`,
        /// `frag_idx < total`, and `slice_len <= 16,384` B).
        #[inline]
        #[must_use]
        pub fn validate_fragment_header(
            frag_idx: u8,
            frag_count: u8,
            slice_len: usize,
        ) -> (ok: bool)
            requires []
            ensures [
                ok <==> (
                    1u8 <= frag_count
                    && (frag_count as usize) <= MAX_BLE_FRAGMENTS
                    && frag_idx < frag_count
                    && slice_len <= MAX_BLE_DATAGRAM_BYTES
                ),
            ]
        {
            frag_count >= 1
                && (frag_count as usize) <= MAX_BLE_FRAGMENTS
                && frag_idx < frag_count
                && slice_len <= MAX_BLE_DATAGRAM_BYTES
        }
    }
}

dual_impl_const_verified! {
    impl VerifiedBleReassemblerMachine {
        /// Construct an empty BLE reassembler state machine (`0` slots, `0` buffered bytes).
        #[inline]
        #[must_use]
        pub const fn new() -> (m: Self)
            requires []
            ensures [
                m.wf(),
                m.spec_active_entries() == 0,
                m.spec_buffered_bytes() == 0,
            ]
        {
            Self {
                active_entries: 0,
                buffered_bytes: 0,
            }
        }

        /// Active concurrent `(peer_key, msg_id)` reassembly slots (`<= 64`).
        #[inline]
        #[must_use]
        pub const fn active_entries(&self) -> (cnt: usize)
            requires [ self.wf(), ]
            ensures [ cnt == self.spec_active_entries(), cnt <= MAX_BLE_REASSEMBLY_ENTRIES, ]
        {
            self.active_entries
        }

        /// Total bytes buffered across all active partial BLE datagrams (`<= 64 * 16,384` B).
        #[inline]
        #[must_use]
        pub const fn buffered_bytes(&self) -> (bytes: usize)
            requires [ self.wf(), ]
            ensures [ bytes == self.spec_buffered_bytes(), bytes <= MAX_BLE_REASSEMBLY_TOTAL_BYTES, ]
        {
            self.buffered_bytes
        }

        /// Duplicate fragment idempotence witness: zero slot or byte mutation.
        #[inline]
        #[must_use]
        pub const fn on_duplicate_fragment(&self) -> (delta_bytes: usize)
            requires [ self.wf(), ]
            ensures [ delta_bytes == 0usize, ]
        {
            0
        }
    }
}

dual_impl_verified! {
    impl VerifiedBleReassemblerMachine {
        /// Reset all tracked reassembly slots and buffered bytes to `0`.
        #[inline]
        pub fn clear(&mut self) -> (unit: ())
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                final(self).spec_active_entries() == 0,
                final(self).spec_buffered_bytes() == 0,
            ]
        {
            self.active_entries = 0;
            self.buffered_bytes = 0;
        }

        /// Check whether an entry created at `created_at_ms` has exceeded `BLE_REASSEMBLY_TTL_MS` (`10,000` ms).
        #[inline]
        #[must_use]
        pub fn is_entry_expired(created_at_ms: u64, now_ms: u64) -> (expired: bool)
            requires []
            ensures [
                expired <==> (now_ms > created_at_ms && now_ms - created_at_ms > BLE_REASSEMBLY_TTL_MS),
            ]
        {
            now_ms > created_at_ms && (now_ms - created_at_ms) > BLE_REASSEMBLY_TTL_MS
        }

        /// Release one active partial reassembly slot (on TTL expiry, completion, or overflow eviction).
        #[inline]
        pub fn remove_slot(&mut self, slot_bytes: usize) -> (unit: ())
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                old(self).spec_active_entries() > 0 ==> (
                    final(self).spec_active_entries() == old(self).spec_active_entries() - 1
                ),
                final(self).spec_buffered_bytes() <= old(self).spec_buffered_bytes(),
            ]
        {
            if self.active_entries <= 1 {
                self.active_entries = 0;
                self.buffered_bytes = 0;
            } else {
                self.active_entries -= 1;
                if slot_bytes >= self.buffered_bytes {
                    self.buffered_bytes = 0;
                } else {
                    self.buffered_bytes -= slot_bytes;
                }
            }
        }

        /// Returns `true` iff inserting a fresh `(peer_key, msg_id)` slot requires evicting the oldest slot first.
        #[inline]
        #[must_use]
        pub fn needs_eviction_before_insert(&self) -> (evict: bool)
            requires [ self.wf(), ]
            ensures [
                evict <==> (self.spec_active_entries() >= MAX_BLE_REASSEMBLY_ENTRIES),
            ]
        {
            self.active_entries >= MAX_BLE_REASSEMBLY_ENTRIES
        }

        /// Register a newly created empty slot (`0` initial bytes) when `active_entries < 64`.
        #[inline]
        pub fn insert_empty_slot(&mut self) -> (ok: bool)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                old(self).spec_active_entries() >= MAX_BLE_REASSEMBLY_ENTRIES ==> (
                    !ok && *final(self) == *old(self)
                ),
                old(self).spec_active_entries() < MAX_BLE_REASSEMBLY_ENTRIES ==> (
                    ok
                    && final(self).spec_active_entries() == old(self).spec_active_entries() + 1
                    && final(self).spec_buffered_bytes() == old(self).spec_buffered_bytes()
                ),
            ]
        {
            if self.active_entries >= MAX_BLE_REASSEMBLY_ENTRIES {
                false
            } else {
                self.active_entries += 1;
                true
            }
        }

        /// Admit a fresh non-duplicate fragment payload of `slice_len` bytes into an active slot currently
        /// holding `slot_current_bytes`, enforcing `slot_bytes <= 16,384` and `total_bytes <= 64 * 16,384`.
        #[inline]
        pub fn try_add_fragment_bytes(
            &mut self,
            slot_current_bytes: usize,
            slice_len: usize,
        ) -> (res: Option<usize>)
            requires [
                old(self).wf(),
                old(self).spec_active_entries() >= 1,
                slot_current_bytes <= MAX_BLE_DATAGRAM_BYTES,
            ]
            ensures [
                final(self).wf(),
                final(self).spec_active_entries() == old(self).spec_active_entries(),
                match res {
                    Some(new_slot_bytes) => {
                        &&& new_slot_bytes == slot_current_bytes + slice_len
                        &&& new_slot_bytes <= MAX_BLE_DATAGRAM_BYTES
                        &&& final(self).spec_buffered_bytes() == old(self).spec_buffered_bytes() + slice_len
                        &&& final(self).spec_buffered_bytes() <= MAX_BLE_REASSEMBLY_TOTAL_BYTES
                    },
                    None => {
                        &&& (slice_len > MAX_BLE_DATAGRAM_BYTES - slot_current_bytes
                            || slice_len > MAX_BLE_REASSEMBLY_TOTAL_BYTES - old(self).spec_buffered_bytes())
                        &&& *final(self) == *old(self)
                    },
                },
            ]
        {
            if slice_len > MAX_BLE_DATAGRAM_BYTES - slot_current_bytes
                || slice_len > MAX_BLE_REASSEMBLY_TOTAL_BYTES - self.buffered_bytes
            {
                None
            } else {
                self.buffered_bytes += slice_len;
                Some(slot_current_bytes + slice_len)
            }
        }
    }
}

dual_impl_const_verified! {
    impl VerifiedL2capFramerMachine {
        /// Construct a clean 4-byte big-endian length-prefixed L2CAP stream framer machine.
        #[inline]
        #[must_use]
        pub const fn new() -> (m: Self)
            requires []
            ensures [
                m.wf(),
                !m.spec_poisoned(),
                !m.spec_reading_payload(),
                m.spec_total_buffered() == 0,
            ]
        {
            Self {
                buffered_header: 0,
                expected_payload: 0,
                buffered_payload: 0,
                reading_payload: false,
                poisoned: false,
            }
        }

        /// Returns `true` iff an invalid (`0` or `> 65,536` B) length prefix poisoned this stream.
        #[inline]
        #[must_use]
        pub const fn is_poisoned(&self) -> (p: bool)
            requires [ self.wf(), ]
            ensures [ p == self.spec_poisoned(), ]
        {
            self.poisoned
        }

        /// Returns `true` iff the 4-byte header was validated and payload bytes are currently being read.
        #[inline]
        #[must_use]
        pub const fn is_reading_payload(&self) -> (r: bool)
            requires [ self.wf(), ]
            ensures [ r == self.spec_reading_payload(), ]
        {
            self.reading_payload
        }

        /// Number of header bytes buffered so far (`0..=4`).
        #[inline]
        #[must_use]
        pub const fn buffered_header(&self) -> (h: usize)
            requires [ self.wf(), ]
            ensures [ h == self.spec_buffered_header(), h <= L2CAP_LENGTH_PREFIX_BYTES, ]
        {
            self.buffered_header
        }

        /// Validated expected payload length when `is_reading_payload()` (`1..=65,536`, else `0`).
        #[inline]
        #[must_use]
        pub const fn expected_payload(&self) -> (e: usize)
            requires [ self.wf(), ]
            ensures [ e == self.spec_expected_payload(), e <= MAX_L2CAP_FRAME_LEN, ]
        {
            self.expected_payload
        }

        /// Buffered payload bytes accumulated so far (`0..=expected_payload <= 65,536`).
        #[inline]
        #[must_use]
        pub const fn buffered_payload(&self) -> (b: usize)
            requires [ self.wf(), ]
            ensures [ b == self.spec_buffered_payload(), b <= self.spec_expected_payload(), b <= MAX_L2CAP_FRAME_LEN, ]
        {
            self.buffered_payload
        }

        /// Total bytes buffered across header + payload (`<= 4 + 65,536 = 65,540` B, `0` if poisoned).
        #[inline]
        #[must_use]
        pub const fn total_buffered(&self) -> (tot: usize)
            requires [ self.wf(), ]
            ensures [
                (tot as nat) == self.spec_total_buffered(),
                tot <= L2CAP_LENGTH_PREFIX_BYTES + MAX_L2CAP_FRAME_LEN,
                self.spec_poisoned() ==> tot == 0,
            ]
        {
            self.buffered_header + self.buffered_payload
        }
    }
}

dual_impl_verified! {
    impl VerifiedL2capFramerMachine {
        /// Reset this framer back to a clean unpoisoned header-reading state (`0` buffered bytes).
        #[inline]
        pub fn reset(&mut self) -> (unit: ())
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                !final(self).spec_poisoned(),
                !final(self).spec_reading_payload(),
                final(self).spec_total_buffered() == 0,
            ]
        {
            self.buffered_header = 0;
            self.expected_payload = 0;
            self.buffered_payload = 0;
            self.reading_payload = false;
            self.poisoned = false;
        }

        /// Advance header buffering by `added` bytes (`1..=4 - buffered_header`).
        /// Returns `Some(true)` once all 4 big-endian length prefix bytes are ready to validate.
        #[inline]
        pub fn advance_header(&mut self, added: usize) -> (res: Option<bool>)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                (old(self).spec_poisoned()
                    || old(self).spec_reading_payload()
                    || added > L2CAP_LENGTH_PREFIX_BYTES - old(self).spec_buffered_header())
                    ==> (res is None && *final(self) == *old(self)),
                (!old(self).spec_poisoned()
                    && !old(self).spec_reading_payload()
                    && added <= L2CAP_LENGTH_PREFIX_BYTES - old(self).spec_buffered_header())
                    ==> match res {
                        Some(header_complete) => {
                            &&& !final(self).spec_poisoned()
                            &&& !final(self).spec_reading_payload()
                            &&& final(self).spec_buffered_header() == old(self).spec_buffered_header() + added
                            &&& (header_complete <==> final(self).spec_buffered_header() == L2CAP_LENGTH_PREFIX_BYTES)
                        },
                        None => false,
                    },
            ]
        {
            if self.poisoned
                || self.reading_payload
                || added > L2CAP_LENGTH_PREFIX_BYTES - self.buffered_header
            {
                return None;
            }
            self.buffered_header += added;
            Some(self.buffered_header == L2CAP_LENGTH_PREFIX_BYTES)
        }

        /// Validate a parsed 4-byte big-endian `raw_frame_len`:
        /// - Rejects `raw_frame_len > MAX_L2CAP_FRAME_LEN` (`65,536`) immediately with
        ///   `L2CAP_HEADER_TOO_LARGE_POISONED`, poisoning the stream with `0` allocated bytes!
        /// - Rejects `raw_frame_len == 0` with `L2CAP_HEADER_ZERO_LEN_POISONED`!
        /// - Admits `1..=65,536` into `reading_payload = true`.
        #[inline]
        pub fn commit_parsed_header(&mut self, raw_frame_len: usize) -> (code: u8)
            requires [
                old(self).wf(),
                !old(self).spec_poisoned() ==> (
                    !old(self).spec_reading_payload()
                    && old(self).spec_buffered_header() == L2CAP_LENGTH_PREFIX_BYTES
                ),
            ]
            ensures [
                final(self).wf(),
                old(self).spec_poisoned() ==> (
                    code == L2CAP_HEADER_ALREADY_POISONED && final(self).spec_poisoned()
                ),
                (!old(self).spec_poisoned() && raw_frame_len == 0) ==> (
                    code == L2CAP_HEADER_ZERO_LEN_POISONED
                    && final(self).spec_poisoned()
                    && final(self).spec_total_buffered() == 0
                ),
                (!old(self).spec_poisoned() && raw_frame_len > MAX_L2CAP_FRAME_LEN) ==> (
                    code == L2CAP_HEADER_TOO_LARGE_POISONED
                    && final(self).spec_poisoned()
                    && final(self).spec_total_buffered() == 0
                ),
                (!old(self).spec_poisoned() && 1 <= raw_frame_len && raw_frame_len <= MAX_L2CAP_FRAME_LEN) ==> (
                    code == L2CAP_HEADER_OK
                    && !final(self).spec_poisoned()
                    && final(self).spec_reading_payload()
                    && final(self).spec_expected_payload() == raw_frame_len
                    && final(self).spec_buffered_payload() == 0
                ),
            ]
        {
            if self.poisoned {
                return L2CAP_HEADER_ALREADY_POISONED;
            }
            if raw_frame_len == 0 {
                self.buffered_header = 0;
                self.expected_payload = 0;
                self.buffered_payload = 0;
                self.reading_payload = false;
                self.poisoned = true;
                return L2CAP_HEADER_ZERO_LEN_POISONED;
            }
            if raw_frame_len > MAX_L2CAP_FRAME_LEN {
                self.buffered_header = 0;
                self.expected_payload = 0;
                self.buffered_payload = 0;
                self.reading_payload = false;
                self.poisoned = true;
                return L2CAP_HEADER_TOO_LARGE_POISONED;
            }
            self.expected_payload = raw_frame_len;
            self.buffered_payload = 0;
            self.reading_payload = true;
            L2CAP_HEADER_OK
        }

        /// Advance payload buffering by `added` bytes (`1..=expected_payload - buffered_payload`).
        /// Returns `Some(true)` and resets to clean `ReadingHeader(0)` when the frame completes!
        #[inline]
        pub fn advance_payload(&mut self, added: usize) -> (res: Option<bool>)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                (old(self).spec_poisoned()
                    || !old(self).spec_reading_payload()
                    || added == 0
                    || added > old(self).spec_expected_payload() - old(self).spec_buffered_payload())
                    ==> (res is None && *final(self) == *old(self)),
                (!old(self).spec_poisoned()
                    && old(self).spec_reading_payload()
                    && 1 <= added
                    && added < old(self).spec_expected_payload() - old(self).spec_buffered_payload())
                    ==> (
                        res == Some(false)
                        && final(self).spec_reading_payload()
                        && final(self).spec_expected_payload() == old(self).spec_expected_payload()
                        && final(self).spec_buffered_payload() == old(self).spec_buffered_payload() + added
                    ),
                (!old(self).spec_poisoned()
                    && old(self).spec_reading_payload()
                    && added == old(self).spec_expected_payload() - old(self).spec_buffered_payload())
                    ==> (
                        res == Some(true)
                        && !final(self).spec_reading_payload()
                        && !final(self).spec_poisoned()
                        && final(self).spec_total_buffered() == 0
                    ),
            ]
        {
            if self.poisoned
                || !self.reading_payload
                || added == 0
                || added > self.expected_payload - self.buffered_payload
            {
                return None;
            }
            let next_buffered = self.buffered_payload + added;
            if next_buffered == self.expected_payload {
                self.buffered_header = 0;
                self.expected_payload = 0;
                self.buffered_payload = 0;
                self.reading_payload = false;
                Some(true)
            } else {
                self.buffered_payload = next_buffered;
                Some(false)
            }
        }
    }
}

// ============================================================================
// 5. Verified Wire Envelope, QUIC, SIP022, AmneziaWG & Slab Kernels
// ============================================================================

dual_verified! {
    /// Compute the maximum allowable Stealth Envelope `pad_len` (`0..=255`) clamping outer size `<= 1,372` B.
    #[inline]
    #[must_use]
    pub fn exec_max_clamped_pad_len(inner_len: usize, with_eih: bool) -> (res: Option<u8>)
        requires []
        ensures [ res == spec_max_clamped_pad_len(inner_len, with_eih) ]
    {
        let overhead: usize = if with_eih { STEALTH_OVERHEAD_WITH_EIH } else { STEALTH_OVERHEAD_NO_EIH };
        if inner_len > MAX_OUTER_UDP_PAYLOAD - overhead {
            None
        } else {
            let room = MAX_OUTER_UDP_PAYLOAD - (overhead + inner_len);
            if room > 255 {
                Some(255u8)
            } else {
                Some(room as u8)
            }
        }
    }

    /// Compute the clamped `(pad_len, total_outer_len)` for a Stealth Envelope, ensuring `total_outer_len <= 1,372` B.
    #[inline]
    #[must_use]
    pub fn exec_clamped_pad_and_outer_len(
        inner_len: usize,
        requested_pad: u8,
        with_eih: bool,
    ) -> (res: Option<(u8, usize)>)
        requires []
        ensures [
            match res {
                Some((pad, total_len)) => {
                    &&& total_len <= MAX_OUTER_UDP_PAYLOAD
                    &&& (inner_len <= INNER_IPV6_MTU ==> total_len <= MAX_OUTER_UDP_PAYLOAD)
                    &&& (inner_len == INNER_IPV6_MTU && !with_eih) ==> (pad <= 34 && total_len - inner_len - STEALTH_OVERHEAD_NO_EIH <= 34)
                    &&& (inner_len == INNER_IPV6_MTU && with_eih) ==> (pad <= 18 && total_len - inner_len - STEALTH_OVERHEAD_WITH_EIH <= 18)
                },
                None => spec_max_clamped_pad_len(inner_len, with_eih) is None,
            }
        ]
    {
        if let Some(max_pad) = exec_max_clamped_pad_len(inner_len, with_eih) {
            let pad_len: u8 = if requested_pad <= max_pad { requested_pad } else { max_pad };
            let overhead: usize = if with_eih { STEALTH_OVERHEAD_WITH_EIH } else { STEALTH_OVERHEAD_NO_EIH };
            Some((pad_len, overhead + (pad_len as usize) + inner_len))
        } else {
            None
        }
    }

    /// Map a 64-bit packet counter to its 1,024-word replay-window slot index.
    #[inline]
    #[must_use]
    pub fn replay_window_word_idx(counter: u64) -> (word_idx: usize)
        requires []
        ensures [
            (word_idx as nat) == ring_word_idx(counter),
            word_idx < (REPLAY_WINDOW_WORDS as usize),
        ]
    {
        ((counter / 64u64) % REPLAY_WINDOW_WORDS) as usize
    }

    /// Map a 64-bit packet counter to its bit offset (`0..64`) inside a replay-window word.
    #[inline]
    #[must_use]
    pub fn replay_window_bit_pos(counter: u64) -> (bit_pos: u32)
        requires []
        ensures [
            (bit_pos as nat) == ring_bit_pos(counter),
            bit_pos < 64u32,
        ]
    {
        (counter % 64u64) as u32
    }

    /// Determine whether `counter` is fresh relative to `(initialized, highest_seen, bitmap_bit_set)`.
    #[inline]
    #[must_use]
    pub fn replay_window_is_fresh(
        initialized: bool,
        highest_seen: u64,
        counter: u64,
        bitmap_bit_set: bool,
    ) -> (fresh: bool)
        requires []
        ensures [
            fresh <==> (
                !initialized
                || counter > highest_seen
                || ((highest_seen - counter) < REPLAY_WINDOW_BITS && !bitmap_bit_set)
            ),
            (initialized && counter <= highest_seen && (highest_seen - counter) >= REPLAY_WINDOW_BITS) ==> !fresh,
            (initialized && counter <= highest_seen && bitmap_bit_set) ==> !fresh,
        ]
    {
        if !initialized || counter > highest_seen {
            true
        } else {
            let delta = highest_seen - counter;
            delta < REPLAY_WINDOW_BITS && !bitmap_bit_set
        }
    }

    /// Normalize a big-endian IPv4 address into its `/24` prefix word.
    #[inline]
    #[must_use]
    pub fn somatic_normalize_ipv4_slash24(addr_be: u32) -> (masked: u32)
        requires []
        ensures [ masked == (addr_be & 0xFFFF_FF00u32) ]
    {
        addr_be & 0xFFFF_FF00u32
    }

    /// Normalize the top 64 bits of an IPv6 address into its `/48` prefix word.
    #[inline]
    #[must_use]
    pub fn somatic_normalize_ipv6_slash48(top64_be: u64) -> (masked: u64)
        requires []
        ensures [ masked == (top64_be & 0xFFFF_FFFF_FFFF_0000u64) ]
    {
        top64_be & 0xFFFF_FFFF_FFFF_0000u64
    }

    /// Verified SomaticGate Checkpoint 1/2/3 & 1,800 s quarantine decision kernel.
    #[inline]
    #[must_use]
    pub fn somatic_gate_decide_admission(
        is_quarantined: bool,
        cp1_ok: bool,
        cp2_pregate_ok: bool,
        all_chunks_present: bool,
        cp3_inner_auth_ok: bool,
        now_secs: u64,
    ) -> (res: (u8, u64))
        requires []
        ensures [
            is_quarantined ==> res.0 == SOMATIC_VERDICT_DROPPED_QUARANTINED,
            (!is_quarantined && !cp1_ok) ==> res.0 == SOMATIC_VERDICT_REJECTED_CP1_COOKIE,
            (!is_quarantined && cp1_ok && !cp2_pregate_ok) ==> res.0 == SOMATIC_VERDICT_REJECTED_CP2_PREGATE,
            (!is_quarantined && cp1_ok && cp2_pregate_ok && !all_chunks_present) ==> res.0 == SOMATIC_VERDICT_SLOT_AWAITING_CHUNKS,
            (!is_quarantined && cp1_ok && cp2_pregate_ok && all_chunks_present && cp3_inner_auth_ok) ==> res.0 == SOMATIC_VERDICT_HANDSHAKE_ESTABLISHED,
            (!is_quarantined && cp1_ok && cp2_pregate_ok && all_chunks_present && !cp3_inner_auth_ok) ==> (
                res.0 == SOMATIC_VERDICT_QUARANTINED_1800S
                && (now_secs <= u64::MAX - QUARANTINE_TTL_SECS ==> res.1 == now_secs + QUARANTINE_TTL_SECS)
                && (now_secs > u64::MAX - QUARANTINE_TTL_SECS ==> res.1 == u64::MAX)
            ),
        ]
    {
        if is_quarantined {
            (SOMATIC_VERDICT_DROPPED_QUARANTINED, 0)
        } else if !cp1_ok {
            (SOMATIC_VERDICT_REJECTED_CP1_COOKIE, 0)
        } else if !cp2_pregate_ok {
            (SOMATIC_VERDICT_REJECTED_CP2_PREGATE, 0)
        } else if !all_chunks_present {
            (SOMATIC_VERDICT_SLOT_AWAITING_CHUNKS, 0)
        } else if cp3_inner_auth_ok {
            (SOMATIC_VERDICT_HANDSHAKE_ESTABLISHED, 0)
        } else {
            let expiry = if now_secs <= u64::MAX - QUARANTINE_TTL_SECS {
                now_secs + QUARANTINE_TTL_SECS
            } else {
                u64::MAX
            };
            (SOMATIC_VERDICT_QUARANTINED_1800S, expiry)
        }
    }

    /// Validate that a slab frame payload length fits within `FRAME_SLAB_BYTES` (`1,500` B).
    #[inline]
    #[must_use]
    pub fn slab_frame_len_valid(len: usize) -> (valid: bool)
        requires []
        ensures [ valid <==> len <= FRAME_SLAB_BYTES ]
    {
        len <= FRAME_SLAB_BYTES
    }

    /// Compute the 64-bit bitmap word count `ceil(capacity / 64)` for [`StaticFramePool`].
    #[inline]
    #[must_use]
    pub fn slab_pool_word_count(capacity: usize) -> (words: usize)
        requires [ 1 <= capacity, capacity <= 1_048_576, ]
        ensures [ words >= 1, words * 64 >= capacity, (words - 1) * 64 < capacity ]
    {
        ((capacity - 1) / 64) + 1
    }

    /// Return the deterministic shed-counter delta (`0` when admitted, `1` when shed) for bounded channels.
    #[inline]
    #[must_use]
    pub fn slab_channel_shed_delta(is_full: bool) -> (delta: u64)
        requires []
        ensures [
            (!is_full ==> delta == 0u64),
            (is_full ==> delta == 1u64),
        ]
    {
        if is_full { 1 } else { 0 }
    }

    /// Validate QUIC Initial packet size bounds (`1,200..=1,350` B) and compute plaintext payload budget.
    #[inline]
    #[must_use]
    pub fn quic_initial_plaintext_budget(
        target_size: usize,
        total_header_len: usize,
        gcm_tag_len: usize,
    ) -> (budget: Option<usize>)
        requires [ total_header_len <= 512, gcm_tag_len <= 32, ]
        ensures [
            match budget {
                Some(p) => QUIC_INITIAL_MIN_BYTES <= target_size
                    && target_size <= QUIC_INITIAL_MAX_BYTES
                    && total_header_len + gcm_tag_len + p == target_size,
                None => target_size < QUIC_INITIAL_MIN_BYTES
                    || target_size > QUIC_INITIAL_MAX_BYTES
                    || total_header_len + gcm_tag_len > target_size,
            }
        ]
    {
        if target_size < QUIC_INITIAL_MIN_BYTES || target_size > QUIC_INITIAL_MAX_BYTES {
            return None;
        }
        let overhead = total_header_len + gcm_tag_len;
        if overhead > target_size {
            None
        } else {
            Some(target_size - overhead)
        }
    }

    /// Validate QUIC Initial CRYPTO stream fragment `[offset, offset + len)` against the `4 KiB` ceiling.
    #[inline]
    #[must_use]
    pub fn quic_crypto_stream_bounds_ok(offset: usize, len: usize) -> (end_opt: Option<usize>)
        requires []
        ensures [
            match end_opt {
                Some(end) => offset <= QUIC_CRYPTO_STREAM_MAX_BYTES
                    && len <= QUIC_CRYPTO_STREAM_MAX_BYTES - offset
                    && end == offset + len
                    && end <= QUIC_CRYPTO_STREAM_MAX_BYTES,
                None => offset > QUIC_CRYPTO_STREAM_MAX_BYTES
                    || len > QUIC_CRYPTO_STREAM_MAX_BYTES - offset,
            }
        ]
    {
        if offset > QUIC_CRYPTO_STREAM_MAX_BYTES {
            return None;
        }
        if len > QUIC_CRYPTO_STREAM_MAX_BYTES - offset {
            return None;
        }
        Some(offset + len)
    }

    /// Validate TLS 1.3 record payload length (`<= 16,384` B).
    #[inline]
    #[must_use]
    pub fn tls_record_payload_fits(payload_len: usize) -> (fits: bool)
        requires []
        ensures [ fits <==> payload_len <= TLS_MAX_RECORD_PAYLOAD ]
    {
        payload_len <= TLS_MAX_RECORD_PAYLOAD
    }

    /// Validate SIP022 initial flight padding (`1..=900` B) and payload (`<= 2,048` B) bounds.
    #[inline]
    #[must_use]
    pub fn sip022_initial_flight_bounds_ok(padding_len: usize, initial_payload_len: usize) -> (ok: bool)
        requires []
        ensures [
            ok <==> (SIP022_MIN_PADDING <= padding_len
                && padding_len <= SIP022_MAX_PADDING
                && initial_payload_len <= SIP022_MAX_INITIAL_PAYLOAD)
        ]
    {
        SIP022_MIN_PADDING <= padding_len
            && padding_len <= SIP022_MAX_PADDING
            && initial_payload_len <= SIP022_MAX_INITIAL_PAYLOAD
    }

    /// Validate SIP022 initial header timestamp skew (`|pkt_ts - now_secs| <= 300` s).
    #[inline]
    #[must_use]
    pub fn sip022_timestamp_skew_ok(pkt_ts: u64, now_secs: u64) -> (ok: bool)
        requires []
        ensures [
            ok <==> (
                (pkt_ts >= now_secs && pkt_ts - now_secs <= SIP022_MAX_TIMESTAMP_SKEW_SECS)
                || (now_secs > pkt_ts && now_secs - pkt_ts <= SIP022_MAX_TIMESTAMP_SKEW_SECS)
            )
        ]
    {
        if pkt_ts >= now_secs {
            (pkt_ts - now_secs) <= SIP022_MAX_TIMESTAMP_SKEW_SECS
        } else {
            (now_secs - pkt_ts) <= SIP022_MAX_TIMESTAMP_SKEW_SECS
        }
    }

    /// Compute the maximum allowable random padding (`0..=requested_max_pad`) for a
    /// stateless SIP022 PSK UDP datagram so total length never exceeds `MAX_OUTER_UDP_PAYLOAD`.
    #[inline]
    #[must_use]
    pub fn sip022_psk_udp_max_clamped_pad(
        inner_len: usize,
        requested_max_pad: u8,
    ) -> (res: Option<u8>)
        requires []
        ensures [
            match res {
                Some(pad) => pad <= requested_max_pad
                    && SIP022_PSK_UDP_MIN_OVERHEAD + (pad as usize) + inner_len <= MAX_OUTER_UDP_PAYLOAD,
                None => SIP022_PSK_UDP_MIN_OVERHEAD + (inner_len as nat) > (MAX_OUTER_UDP_PAYLOAD as nat),
            }
        ]
    {
        if inner_len > MAX_OUTER_UDP_PAYLOAD - SIP022_PSK_UDP_MIN_OVERHEAD {
            None
        } else {
            let room = MAX_OUTER_UDP_PAYLOAD - (SIP022_PSK_UDP_MIN_OVERHEAD + inner_len);
            let req = requested_max_pad as usize;
            let clamped = if room < req { room } else { req };
            Some(clamped as u8)
        }
    }

    /// Compute the maximum allowable AmneziaWG `S1..S4` random junk prefix length (`0..=15`)
    /// so total outer frame length never exceeds `MAX_OUTER_UDP_PAYLOAD`.
    #[inline]
    #[must_use]
    pub fn amnezia_max_clamped_junk_len(
        payload_len: usize,
        requested_max_junk: u8,
    ) -> (res: Option<u8>)
        requires []
        ensures [
            match res {
                Some(j) => j <= AMNEZIA_MAX_JUNK_PREFIX
                    && j <= requested_max_junk
                    && AMNEZIA_WIRE_MIN_OVERHEAD + (j as usize) + payload_len <= MAX_OUTER_UDP_PAYLOAD,
                None => AMNEZIA_WIRE_MIN_OVERHEAD + (payload_len as nat) > (MAX_OUTER_UDP_PAYLOAD as nat),
            }
        ]
    {
        if payload_len > MAX_OUTER_UDP_PAYLOAD - AMNEZIA_WIRE_MIN_OVERHEAD {
            None
        } else {
            let room = MAX_OUTER_UDP_PAYLOAD - (AMNEZIA_WIRE_MIN_OVERHEAD + payload_len);
            let cap = if requested_max_junk < AMNEZIA_MAX_JUNK_PREFIX {
                requested_max_junk as usize
            } else {
                AMNEZIA_MAX_JUNK_PREFIX as usize
            };
            let clamped = if room < cap { room } else { cap };
            Some(clamped as u8)
        }
    }

    /// Pack `(junk_prefix_len, msg_tag & 0x0F)` into the 1-byte AmneziaWG framing header.
    #[inline]
    #[must_use]
    pub fn amnezia_pack_header_byte(junk_prefix_len: u8, msg_tag: u8) -> (hdr: u8)
        requires [ junk_prefix_len <= AMNEZIA_MAX_JUNK_PREFIX, ]
        ensures [
            (hdr / 16u8) == junk_prefix_len,
            (hdr % 16u8) == (msg_tag % 16u8),
        ]
    {
        junk_prefix_len * 16u8 + (msg_tag % 16u8)
    }

    /// Unpack the 1-byte AmneziaWG framing header into `(junk_prefix_len, msg_tag)`.
    #[inline]
    #[must_use]
    pub fn amnezia_unpack_header_byte(hdr: u8) -> (res: (u8, u8))
        requires []
        ensures [
            res.0 == (hdr / 16u8),
            res.1 == (hdr % 16u8),
            res.0 <= AMNEZIA_MAX_JUNK_PREFIX,
            res.1 <= 15u8,
            hdr == res.0 * 16u8 + res.1,
        ]
    {
        (hdr / 16u8, hdr % 16u8)
    }

    /// Compute the bounded next read slice length (`<= buf_len`) for SIP022 decoy draining so
    /// total drained bytes never exceed `MAX_SIP022_DECOY_DRAIN_BYTES` (`16,384` B).
    #[inline]
    #[must_use]
    pub fn sip022_decoy_drain_next_read_len(drained: usize, buf_len: usize) -> (next_len: usize)
        requires []
        ensures [
            next_len <= buf_len,
            drained >= MAX_SIP022_DECOY_DRAIN_BYTES ==> next_len == 0,
            drained < MAX_SIP022_DECOY_DRAIN_BYTES ==> (
                drained + next_len <= MAX_SIP022_DECOY_DRAIN_BYTES
                && (buf_len > 0 ==> next_len > 0)
            ),
        ]
    {
        if drained >= MAX_SIP022_DECOY_DRAIN_BYTES {
            0
        } else {
            let remaining = MAX_SIP022_DECOY_DRAIN_BYTES - drained;
            if remaining < buf_len { remaining } else { buf_len }
        }
    }

    /// Advance the bounded SIP022 decoy drain state machine by one read/timeout observation,
    /// returning `(next_drained, should_continue)` with guaranteed cap and immediate termination
    /// on timeout, EOF (`read_bytes == 0`), or reaching `MAX_SIP022_DECOY_DRAIN_BYTES`.
    #[inline]
    #[must_use]
    pub fn sip022_decoy_drain_step(
        drained: usize,
        read_bytes: usize,
        timed_out: bool,
    ) -> (res: (usize, bool))
        requires []
        ensures [
            (res.0 as nat, res.1) == spec_sip022_decoy_drain_step(drained as nat, read_bytes as nat, timed_out),
            res.0 <= MAX_SIP022_DECOY_DRAIN_BYTES,
            timed_out ==> !res.1,
            read_bytes == 0 ==> !res.1,
            res.0 >= MAX_SIP022_DECOY_DRAIN_BYTES ==> !res.1,
            res.1 ==> (
                !timed_out
                && read_bytes > 0
                && res.0 < MAX_SIP022_DECOY_DRAIN_BYTES
                && (drained <= MAX_SIP022_DECOY_DRAIN_BYTES ==> res.0 > drained)
            ),
        ]
    {
        let clamped_drained = if drained > MAX_SIP022_DECOY_DRAIN_BYTES {
            MAX_SIP022_DECOY_DRAIN_BYTES
        } else {
            drained
        };
        if timed_out || read_bytes == 0 {
            (clamped_drained, false)
        } else {
            let remaining = MAX_SIP022_DECOY_DRAIN_BYTES - clamped_drained;
            if read_bytes >= remaining {
                (MAX_SIP022_DECOY_DRAIN_BYTES, false)
            } else {
                (clamped_drained + read_bytes, true)
            }
        }
    }

    /// Compute the quantum-aligned wire body length (`out >= raw_len && out <= max_body`),
    /// padding up to the next multiple of `block` or clamping to `max_body` without overflow.
    #[inline]
    #[must_use]
    pub fn compute_wire_quantum_padded_len_kernel(
        raw_len: usize,
        block: usize,
        max_body: usize,
    ) -> (out: usize)
        requires []
        ensures [
            (block > 0 && raw_len <= max_body) ==> (
                out >= raw_len
                && out <= max_body
                && (out % block == 0 || out == max_body)
            ),
        ]
    {
        if raw_len >= max_body {
            max_body
        } else if block == 0 {
            raw_len
        } else {
            let rem = raw_len % block;
            if rem == 0 {
                raw_len
            } else {
                let pad = block - rem;
                let room = max_body - raw_len;
                if pad >= room {
                    max_body
                } else {
                    let out = raw_len + pad;
                    ghost_quantum_padded_mod(raw_len, block, rem, out);
                    out
                }
            }
        }
    }
} // verus!
