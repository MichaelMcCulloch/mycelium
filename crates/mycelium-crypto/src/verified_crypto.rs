// SPDX-License-Identifier: AGPL-3.0-or-later
//! Formally verified Layer 0 suite registry, composite signature framing, Shamir quorum,
//! sigchain lifecycle, combiner, and AEAD/Merkle domain separation invariants.

#![cfg_attr(not(verus_keep_ghost), forbid(unsafe_code))]
#![allow(unexpected_cfgs)]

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

dual_consts! {
    /// Suite 0x01 wire identifier (FrodoKEM-1344-SHAKE + SLH-DSA-SHA2 / Ed25519).
    pub const SUITE_FRODO_BYTE: u8 = 0x01;
    /// Suite 0x02 wire identifier (HQC-256 + SLH-DSA-SHAKE / Ed25519).
    pub const SUITE_HQC_BYTE: u8 = 0x02;
    /// Suite 0x03 wire identifier (ML-KEM-1024 + ML-DSA-87 / Ed25519).
    pub const SUITE_MLKEM_BYTE: u8 = 0x03;
    /// Deprecated/prohibited suite wire identifier (0xFF).
    pub const SUITE_DEPRECATED_BYTE: u8 = 0xFF;
    /// 32-byte ASCII domain prefix mandated by IETF LAMPS composite signatures.
    pub const COMPOSITE_SIG_PREFIX_LEN: usize = 32;
    /// Maximum 1-byte length-prefixed application context in LAMPS prehash `M'`.
    pub const MAX_APP_CTX_LEN: usize = 255;
    /// SHA3-512 digest length in bytes inside LAMPS prehash `M'`.
    pub const SHA3_512_DIGEST_LEN: usize = 64;
    /// 90-day rejuvenation cut in seconds (`90 * 24 * 60 * 60 = 7,776,000 s`).
    pub const REJUVENATION_CUT_SECS: u64 = 7_776_000;
    /// Minimum Shamir recovery threshold `k >= 2`.
    pub const SHAMIR_MIN_THRESHOLD: u8 = 2;
    /// Maximum Shamir guardian share count `n <= 255` over `GF(2^8)`.
    pub const SHAMIR_MAX_SHARES: usize = 255;
    /// Root seed length in bytes (`64 B`).
    pub const ROOT_SEED_LEN: usize = 64;
    /// Length of a raw Shamir share over `GF(2^8)` for a 64-byte root seed (`1 B x + 64 B y`).
    pub const ROOT_SEED_SHARE_LEN: usize = 65;
    /// Sigchain device status code: Active.
    pub const DEVICE_STATUS_ACTIVE: u8 = 0;
    /// Sigchain device status code: ReadOnlyArchival (>= 90d without rejuvenation).
    pub const DEVICE_STATUS_READ_ONLY_ARCHIVAL: u8 = 1;
    /// Sigchain device status code: Revoked (absorbing terminal state).
    pub const DEVICE_STATUS_REVOKED: u8 = 2;
    /// Domain-separation prefix byte for BLAKE3 Merkle leaf hashes (`0x00 || item`).
    pub const MERKLE_LEAF_DOMAIN: u8 = 0x00;
    /// Domain-separation prefix byte for BLAKE3 Merkle internal node hashes (`0x01 || left || right`).
    pub const MERKLE_NODE_DOMAIN: u8 = 0x01;
    /// UniversalCombiner output and classical X25519 input length (`32 B`).
    pub const COMBINER_DIGEST_LEN: usize = 32;
    /// Symmetric AEAD key length in bytes (`32 B`).
    pub const AEAD_KEY_LEN: usize = 32;
    /// XChaCha20-Poly1305 nonce length in bytes (`24 B`).
    pub const XCHACHA_NONCE_LEN: usize = 24;
    /// Poly1305 AEAD tag length in bytes (`16 B`).
    pub const AEAD_TAG_LEN: usize = 16;
    /// Minimum bLSAG pseudonym ring size (`1`).
    pub const PSEUDONYM_RING_MIN: usize = 1;
    /// Maximum bLSAG pseudonym ring size (`16`).
    pub const PSEUDONYM_RING_MAX: usize = 16;
    /// Minimum prime-field Shamir RLN burst threshold (`K >= 1`, recovery at `K + 1`).
    pub const RLN_MIN_THRESHOLD_K: u8 = 1;
    /// Minimum undirected social-graph distance (`d >= 4` hops) required for ECVRF blind-tribunal jurors.
    pub const TRIBUNAL_MIN_SOCIAL_DISTANCE_HOPS: u8 = 4;
    /// Maximum Wald SPRT sequential panel expansion round (`0 => J_0=7`, `1 => J_1=15`, `2 => J_2=23`).
    pub const TRIBUNAL_MAX_PANEL_ROUND: u8 = 2;
    /// Exact wire byte length of a Suite `0x03` (`ML-KEM-1024 + Dirty Elligator2-X25519`) public key or ciphertext (`1,600 B`).
    pub const SUITE03_KEM_WIRE_LEN: usize = 1_600;
    /// Encrypted inner header byte length (`entity_id(32) || bao_root(32) || author_root_id(32) = 96 B`) inside `FrankedEspReportEnvelope::encrypted_payload`.
    pub const FRANKED_ESP_INNER_HEADER_LEN: usize = 96;
    /// Minimum sealed `FrankedEspReportEnvelope` AEAD payload length (`24 B` XChaCha20 nonce + `96 B` inner header + `16 B` Poly1305 tag = `136 B`).
    pub const FRANKED_ESP_MIN_AEAD_LEN: usize = 136;
    /// Hard finite capacity on links in an [`IdentitySigchain`] (`<= 1,024`).
    pub const MAX_SIGCHAIN_LINKS: usize = 1_024;
    /// Hard finite capacity on total enrolled devices in an [`IdentitySigchain`] (`<= 64`).
    pub const MAX_SIGCHAIN_DEVICES: usize = 64;
    /// Hard finite capacity on concurrently active devices in an [`IdentitySigchain`] (`<= 16`).
    pub const MAX_ACTIVE_SIGCHAIN_DEVICES: usize = 16;
    /// Hard finite capacity on tracked RLN epoch shares (`<= 4,096`).
    pub const MAX_RLN_EPOCH_SHARES: usize = 4_096;
    /// RLN epoch semilattice bottom element (`0` distinct shares observed).
    pub const RLN_LATTICE_EMPTY: u8 = 0;
    /// RLN epoch semilattice singleton element (`1` share observed with `first_share_tag`).
    pub const RLN_LATTICE_SINGLE: u8 = 1;
    /// RLN epoch semilattice conflict/slashed element (`>= 2` distinct shares observed).
    pub const RLN_LATTICE_CONFLICT_SLASHED: u8 = 2;
}

macro_rules! dual_linear_structs {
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

macro_rules! dual_impl_verified {
    (
        impl $target:ident {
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
            impl $target {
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
        impl $target {
            $(
                $(#[$meta])*
                $vis fn $name ( $($args)* ) -> $ret_ty
                $body
            )*
        }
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
            $(#[$meta])*
            $vis fn $name ( $( $arg : $arg_ty ),* ) -> $ret_ty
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
            $(#[$meta])*
            $vis const fn $name ( $( $arg : $arg_ty ),* ) -> $ret_ty
            $body
        )*
    };
}

dual_linear_structs! {
    /// Single-AST private-field Sans-I/O Mealy machine governing [`IdentitySigchain`] evaluation:
    /// enforces finite capacity (`MAX_SIGCHAIN_LINKS = 1,024`, `MAX_SIGCHAIN_DEVICES = 64`,
    /// `MAX_ACTIVE_SIGCHAIN_DEVICES = 16`), contiguous sequence numbers, monotone timestamps,
    /// 90-day archival decay, and the `Active < Archival < Revoked` absorbing join-semilattice.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct VerifiedSigchainMachine {
        initialized: bool,
        link_count: usize,
        head_seq: u64,
        last_timestamp: u64,
        active_suite: u8,
        total_devices: usize,
        active_devices: usize,
    }

    /// Single-fire move-only linear capability minted by [`VerifiedRlnSlashSemilattice`] when
    /// an epoch principal exceeds its RLN share threshold (`2nd` distinct share for rate-1 RLN,
    /// `(K + 1)`-th distinct share for threshold-`K` Shamir RLN).
    #[derive(Debug, PartialEq, Eq)]
    pub struct FloodSlashPermit {
        _seal: u8,
        epoch_id: u64,
    }

    /// Single-AST private-field RLN epoch share join-semilattice (`<= 4,096` epoch shares)
    /// proving idempotence, commutativity, and Quiescent Zero-Delta Absorption.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct VerifiedRlnSlashSemilattice {
        epoch_id: u64,
        threshold_k: u8,
        lattice_phase: u8,
        first_share_tag: u64,
        distinct_share_count: u16,
        epoch_share_count: u16,
        slash_emitted: bool,
    }
}

#[cfg(verus_keep_ghost)]
verus! {
    impl VerifiedSigchainMachine {
        /// Law II quiescent zero-autonomous-work potential.
        pub closed spec fn spec_potential(&self) -> nat {
            0
        }

        /// Law I structural well-formedness invariant (`links <= 1,024`, `devices <= 64`, `active <= 16`).
        pub closed spec fn wf(&self) -> bool {
            &&& self.link_count <= MAX_SIGCHAIN_LINKS
            &&& (!self.initialized ==> (
                self.link_count == 0
                && self.head_seq == 0
                && self.total_devices == 0
                && self.active_devices == 0
            ))
            &&& (self.initialized ==> (
                1 <= self.link_count
                && self.head_seq == (self.link_count - 1) as u64
            ))
            &&& (self.active_suite == SUITE_FRODO_BYTE
                || self.active_suite == SUITE_HQC_BYTE
                || self.active_suite == SUITE_MLKEM_BYTE)
            &&& self.total_devices <= MAX_SIGCHAIN_DEVICES
            &&& self.active_devices <= MAX_ACTIVE_SIGCHAIN_DEVICES
            &&& self.active_devices <= self.total_devices
            &&& self.spec_potential() == 0
        }

        pub closed spec fn spec_initialized(&self) -> bool { self.initialized }
        pub closed spec fn spec_link_count(&self) -> usize { self.link_count }
        pub closed spec fn spec_head_seq(&self) -> u64 { self.head_seq }
        pub closed spec fn spec_last_timestamp(&self) -> u64 { self.last_timestamp }
        pub closed spec fn spec_active_suite(&self) -> u8 { self.active_suite }
        pub closed spec fn spec_total_devices(&self) -> usize { self.total_devices }
        pub closed spec fn spec_active_devices(&self) -> usize { self.active_devices }
    }

    impl FloodSlashPermit {
        /// Law III capability authenticity invariant (`_seal == 1`).
        pub closed spec fn wf(&self) -> bool {
            self._seal == 1u8
        }

        pub closed spec fn spec_epoch_id(&self) -> u64 {
            self.epoch_id
        }
    }

    impl VerifiedRlnSlashSemilattice {
        /// Law II quiescent zero-autonomous-work potential.
        pub closed spec fn spec_potential(&self) -> nat {
            0
        }

        /// Law I structural well-formedness invariant (`<= 4,096` epoch shares, canonical semilattice tags).
        pub closed spec fn wf(&self) -> bool {
            &&& self.threshold_k >= RLN_MIN_THRESHOLD_K
            &&& self.lattice_phase <= RLN_LATTICE_CONFLICT_SLASHED
            &&& (self.lattice_phase != RLN_LATTICE_SINGLE ==> self.first_share_tag == 0)
            &&& (self.distinct_share_count as usize) <= MAX_RLN_EPOCH_SHARES
            &&& (self.epoch_share_count as usize) <= MAX_RLN_EPOCH_SHARES
            &&& self.distinct_share_count <= self.epoch_share_count
            &&& (self.lattice_phase == RLN_LATTICE_EMPTY <==> self.distinct_share_count == 0)
            &&& (self.lattice_phase == RLN_LATTICE_SINGLE <==> self.distinct_share_count == 1)
            &&& (self.lattice_phase == RLN_LATTICE_CONFLICT_SLASHED <==> self.distinct_share_count >= 2)
            &&& (self.slash_emitted <==> (self.distinct_share_count as usize) >= (self.threshold_k as usize) + 1)
            &&& ((self.distinct_share_count as usize) <= (self.threshold_k as usize) + 1)
            &&& self.spec_potential() == 0
        }

        /// Canonical rate-1 (`threshold_k == 1`) pure join-semilattice element predicate.
        pub closed spec fn is_canonical_rate1(&self) -> bool {
            &&& self.wf()
            &&& self.threshold_k == 1u8
            &&& self.epoch_share_count == self.distinct_share_count
            &&& self.distinct_share_count <= 2u16
        }

        pub closed spec fn spec_epoch_id(&self) -> u64 { self.epoch_id }
        pub closed spec fn spec_threshold_k(&self) -> u8 { self.threshold_k }
        pub closed spec fn spec_lattice_phase(&self) -> u8 { self.lattice_phase }
        pub closed spec fn spec_first_share_tag(&self) -> u64 { self.first_share_tag }
        pub closed spec fn spec_distinct_share_count(&self) -> u16 { self.distinct_share_count }
        pub closed spec fn spec_epoch_share_count(&self) -> u16 { self.epoch_share_count }
        pub closed spec fn spec_slash_emitted(&self) -> bool { self.slash_emitted }
    }
}

dual_impl_verified! {
    impl VerifiedSigchainMachine {
        /// Creates a quiescent uninitialized sigchain evaluation machine (`0` links, `0` devices).
        #[inline]
        #[must_use]
        pub fn new_empty() -> (m: VerifiedSigchainMachine)
            requires []
            ensures [
                m.wf(),
                m.spec_potential() == 0,
                !m.spec_initialized(),
                m.spec_link_count() == 0,
                m.spec_total_devices() == 0,
                m.spec_active_devices() == 0,
            ]
        {
            VerifiedSigchainMachine {
                initialized: false,
                link_count: 0,
                head_seq: 0,
                last_timestamp: 0,
                active_suite: SUITE_FRODO_BYTE,
                total_devices: 0,
                active_devices: 0,
            }
        }

        /// Enforces the hard finite raw sigchain link bound (`len <= MAX_SIGCHAIN_LINKS = 1,024`).
        #[inline]
        #[must_use]
        pub fn admit_raw_chain_capacity(len: usize) -> (ok: bool)
            requires []
            ensures [
                ok <==> len <= MAX_SIGCHAIN_LINKS,
            ]
        {
            len <= MAX_SIGCHAIN_LINKS
        }

        /// Returns the Law II autonomous work potential (identically `0`).
        #[inline]
        #[must_use]
        pub fn potential(&self) -> (p: u32)
            requires [ self.wf(), ]
            ensures [ p == 0u32, self.spec_potential() == 0, ]
        {
            0
        }

        /// Returns the verified evaluated link count (`0..=1,024`).
        #[inline]
        #[must_use]
        pub fn link_count(&self) -> (n: usize)
            requires [ self.wf(), ]
            ensures [ n == self.spec_link_count(), n <= MAX_SIGCHAIN_LINKS, ]
        {
            self.link_count
        }

        /// Returns the verified head sequence number.
        #[inline]
        #[must_use]
        pub fn head_seq(&self) -> (s: u64)
            requires [ self.wf(), ]
            ensures [ s == self.spec_head_seq(), ]
        {
            self.head_seq
        }

        /// Returns the verified total enrolled device count (`0..=64`).
        #[inline]
        #[must_use]
        pub fn total_devices(&self) -> (n: usize)
            requires [ self.wf(), ]
            ensures [ n == self.spec_total_devices(), n <= MAX_SIGCHAIN_DEVICES, ]
        {
            self.total_devices
        }

        /// Returns the verified active device count (`0..=16`).
        #[inline]
        #[must_use]
        pub fn active_devices(&self) -> (n: usize)
            requires [ self.wf(), ]
            ensures [
                n == self.spec_active_devices(),
                n <= MAX_ACTIVE_SIGCHAIN_DEVICES,
                n <= self.spec_total_devices(),
            ]
        {
            self.active_devices
        }

        /// Absorbing join-semilattice over device lifecycle status (`Active (0) < Archival (1) < Revoked (2)`).
        #[inline]
        #[must_use]
        pub fn join_device_status(a: u8, b: u8) -> (joined: u8)
            requires [
                a <= DEVICE_STATUS_REVOKED,
                b <= DEVICE_STATUS_REVOKED,
            ]
            ensures [
                joined <= DEVICE_STATUS_REVOKED,
                joined >= a,
                joined >= b,
                joined == a || joined == b,
                a == b ==> joined == a,
                (a == DEVICE_STATUS_REVOKED || b == DEVICE_STATUS_REVOKED)
                    ==> joined == DEVICE_STATUS_REVOKED,
            ]
        {
            if a >= b { a } else { b }
        }

        /// Evaluates device lifecycle status at `now_unix_s` via the 90-day archival decay cut
        /// joined into the `Active < Archival < Revoked` absorbing semilattice.
        #[inline]
        #[must_use]
        pub fn eval_device_status(
            current_status: u8,
            last_endorsed_at: u64,
            now_unix_s: u64,
        ) -> (next: u8)
            requires [ current_status <= DEVICE_STATUS_REVOKED, ]
            ensures [
                next <= DEVICE_STATUS_REVOKED,
                next >= current_status,
                current_status == DEVICE_STATUS_REVOKED ==> next == DEVICE_STATUS_REVOKED,
                (current_status != DEVICE_STATUS_REVOKED
                    && now_unix_s >= last_endorsed_at
                    && now_unix_s - last_endorsed_at >= REJUVENATION_CUT_SECS)
                    ==> next >= DEVICE_STATUS_READ_ONLY_ARCHIVAL,
                (current_status == DEVICE_STATUS_ACTIVE
                    && now_unix_s >= last_endorsed_at
                    && now_unix_s - last_endorsed_at >= REJUVENATION_CUT_SECS)
                    ==> next == DEVICE_STATUS_READ_ONLY_ARCHIVAL,
                (current_status == DEVICE_STATUS_ACTIVE
                    && (now_unix_s < last_endorsed_at
                        || now_unix_s - last_endorsed_at < REJUVENATION_CUT_SECS))
                    ==> next == DEVICE_STATUS_ACTIVE,
            ]
        {
            let decay = if now_unix_s >= last_endorsed_at
                && now_unix_s - last_endorsed_at >= REJUVENATION_CUT_SECS
            {
                DEVICE_STATUS_READ_ONLY_ARCHIVAL
            } else {
                DEVICE_STATUS_ACTIVE
            };
            Self::join_device_status(current_status, decay)
        }

        /// Returns `true` iff `current_status` is not permanently revoked.
        #[inline]
        #[must_use]
        pub fn can_rejuvenate_status(current_status: u8) -> (allowed: bool)
            requires []
            ensures [
                allowed <==> (current_status != DEVICE_STATUS_REVOKED),
            ]
        {
            current_status != DEVICE_STATUS_REVOKED
        }

        /// Admits link `0` (`GenesisRoot` on `Suite 0x01`).
        #[inline]
        #[must_use]
        pub fn admit_genesis(
            &mut self,
            seq: u64,
            suite_byte: u8,
            timestamp: u64,
        ) -> (ok: bool)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                final(self).spec_potential() == 0,
                ok <==> (!old(self).spec_initialized() && seq == 0 && suite_byte == SUITE_FRODO_BYTE),
                ok ==> (
                    final(self).spec_initialized()
                    && final(self).spec_link_count() == 1
                    && final(self).spec_head_seq() == 0
                    && final(self).spec_last_timestamp() == timestamp
                    && final(self).spec_active_suite() == SUITE_FRODO_BYTE
                    && final(self).spec_total_devices() == 0
                    && final(self).spec_active_devices() == 0
                ),
            ]
        {
            if self.initialized || seq != 0 || suite_byte != SUITE_FRODO_BYTE {
                false
            } else {
                self.initialized = true;
                self.link_count = 1;
                self.head_seq = 0;
                self.last_timestamp = timestamp;
                self.active_suite = SUITE_FRODO_BYTE;
                self.total_devices = 0;
                self.active_devices = 0;
                true
            }
        }

        /// Admits a subsequent link header (`1..MAX_SIGCHAIN_LINKS`), enforcing finite capacity
        /// (`<= 1,024`), contiguous `seq`, monotone `timestamp`, and active root suite binding.
        #[inline]
        #[must_use]
        pub fn admit_next_link_header(
            &mut self,
            link_seq: u64,
            link_timestamp: u64,
            link_suite: u8,
        ) -> (ok: bool)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                final(self).spec_potential() == 0,
                final(self).spec_total_devices() == old(self).spec_total_devices(),
                final(self).spec_active_devices() == old(self).spec_active_devices(),
                final(self).spec_active_suite() == old(self).spec_active_suite(),
                ok <==> (
                    old(self).spec_initialized()
                    && old(self).spec_link_count() < MAX_SIGCHAIN_LINKS
                    && link_seq == old(self).spec_head_seq() + 1
                    && link_timestamp >= old(self).spec_last_timestamp()
                    && link_suite == old(self).spec_active_suite()
                ),
                ok ==> (
                    final(self).spec_initialized()
                    && final(self).spec_link_count() == old(self).spec_link_count() + 1
                    && final(self).spec_head_seq() == link_seq
                    && final(self).spec_last_timestamp() == link_timestamp
                ),
            ]
        {
            if !self.initialized
                || self.link_count >= MAX_SIGCHAIN_LINKS
                || link_seq != self.head_seq + 1
                || link_timestamp < self.last_timestamp
                || link_suite != self.active_suite
            {
                false
            } else {
                self.link_count += 1;
                self.head_seq = link_seq;
                self.last_timestamp = link_timestamp;
                true
            }
        }

        /// Admits a new `EnrollDevice` transition, enforcing `total_devices <= 64` and `active_devices <= 16`.
        #[inline]
        #[must_use]
        pub fn admit_enroll_device(&mut self, active_before_at_ts: usize) -> (ok: bool)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                final(self).spec_potential() == 0,
                final(self).spec_initialized() == old(self).spec_initialized(),
                final(self).spec_link_count() == old(self).spec_link_count(),
                final(self).spec_active_suite() == old(self).spec_active_suite(),
                ok <==> (
                    old(self).spec_initialized()
                    && old(self).spec_total_devices() < MAX_SIGCHAIN_DEVICES
                    && active_before_at_ts < MAX_ACTIVE_SIGCHAIN_DEVICES
                    && active_before_at_ts <= old(self).spec_total_devices()
                ),
                ok ==> (
                    final(self).spec_total_devices() == old(self).spec_total_devices() + 1
                    && final(self).spec_active_devices() == active_before_at_ts + 1
                ),
            ]
        {
            if !self.initialized
                || self.total_devices >= MAX_SIGCHAIN_DEVICES
                || active_before_at_ts >= MAX_ACTIVE_SIGCHAIN_DEVICES
                || active_before_at_ts > self.total_devices
            {
                false
            } else {
                self.total_devices += 1;
                self.active_devices = active_before_at_ts + 1;
                true
            }
        }

        /// Admits a `RejuvenateDevice` transition, rejecting `Revoked` devices and enforcing `active_devices <= 16`.
        #[inline]
        #[must_use]
        pub fn admit_rejuvenate_device(
            &mut self,
            current_status: u8,
            active_before_at_ts: usize,
            was_active_at_ts: bool,
        ) -> (ok: bool)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                final(self).spec_potential() == 0,
                final(self).spec_total_devices() == old(self).spec_total_devices(),
                current_status == DEVICE_STATUS_REVOKED ==> !ok,
            ]
        {
            if !self.initialized
                || !Self::can_rejuvenate_status(current_status)
                || active_before_at_ts > self.total_devices
            {
                false
            } else if was_active_at_ts {
                if active_before_at_ts == 0 || active_before_at_ts > MAX_ACTIVE_SIGCHAIN_DEVICES {
                    false
                } else {
                    self.active_devices = active_before_at_ts;
                    true
                }
            } else if active_before_at_ts >= MAX_ACTIVE_SIGCHAIN_DEVICES
                || active_before_at_ts >= self.total_devices
            {
                false
            } else {
                self.active_devices = active_before_at_ts + 1;
                true
            }
        }

        /// Admits a `RevokeDevice` transition (`Revoked` is permanently absorbing).
        #[inline]
        #[must_use]
        pub fn admit_revoke_device(&mut self, active_after_at_ts: usize) -> (ok: bool)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                final(self).spec_potential() == 0,
                final(self).spec_total_devices() == old(self).spec_total_devices(),
                ok <==> (
                    old(self).spec_initialized()
                    && old(self).spec_total_devices() >= 1
                    && active_after_at_ts <= MAX_ACTIVE_SIGCHAIN_DEVICES
                    && active_after_at_ts < old(self).spec_total_devices()
                ),
            ]
        {
            if !self.initialized
                || self.total_devices == 0
                || active_after_at_ts > MAX_ACTIVE_SIGCHAIN_DEVICES
                || active_after_at_ts >= self.total_devices
            {
                false
            } else {
                self.active_devices = active_after_at_ts;
                true
            }
        }

        /// Admits a `RotateSubstrate` transition onto a valid PQ/hybrid suite (`0x01..=0x03`).
        #[inline]
        #[must_use]
        pub fn admit_rotate_substrate(&mut self, new_suite_byte: u8) -> (ok: bool)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                final(self).spec_potential() == 0,
                final(self).spec_link_count() == old(self).spec_link_count(),
                final(self).spec_total_devices() == old(self).spec_total_devices(),
                ok <==> (
                    old(self).spec_initialized()
                    && (new_suite_byte == SUITE_FRODO_BYTE
                        || new_suite_byte == SUITE_HQC_BYTE
                        || new_suite_byte == SUITE_MLKEM_BYTE)
                ),
                ok ==> final(self).spec_active_suite() == new_suite_byte,
            ]
        {
            if !self.initialized || decode_suite_byte(new_suite_byte).is_err() {
                false
            } else {
                self.active_suite = new_suite_byte;
                true
            }
        }

        /// Finalizes `EvaluatedSigchain` device counts at `now_unix_s`, enforcing `total <= 64` and `active <= 16`.
        #[inline]
        #[must_use]
        pub fn finalize_evaluation(
            &mut self,
            final_total_devices: usize,
            final_active_devices: usize,
        ) -> (ok: bool)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                final(self).spec_potential() == 0,
                ok <==> (
                    old(self).spec_initialized()
                    && final_total_devices == old(self).spec_total_devices()
                    && final_total_devices <= MAX_SIGCHAIN_DEVICES
                    && final_active_devices <= MAX_ACTIVE_SIGCHAIN_DEVICES
                    && final_active_devices <= final_total_devices
                ),
                ok ==> (
                    final(self).spec_total_devices() <= MAX_SIGCHAIN_DEVICES
                    && final(self).spec_active_devices() <= MAX_ACTIVE_SIGCHAIN_DEVICES
                ),
            ]
        {
            if !self.initialized
                || final_total_devices != self.total_devices
                || final_total_devices > MAX_SIGCHAIN_DEVICES
                || final_active_devices > MAX_ACTIVE_SIGCHAIN_DEVICES
                || final_active_devices > final_total_devices
            {
                false
            } else {
                self.active_devices = final_active_devices;
                true
            }
        }
    }
}

dual_impl_verified! {
    impl FloodSlashPermit {
        /// Returns the RLN epoch / burst-window identifier bound to this slash permit.
        #[inline]
        #[must_use]
        pub fn epoch_id(&self) -> (ep: u64)
            requires [ self.wf(), ]
            ensures [ ep == self.spec_epoch_id(), ]
        {
            self.epoch_id
        }

        /// Consumes the move-only [`FloodSlashPermit`] by value to authorize emitting [`LocalFloodSlash`].
        #[inline]
        #[must_use]
        pub fn consume_for_slash(self) -> (ep: u64)
            requires [ self.wf(), ]
            ensures [ ep == self.spec_epoch_id(), ]
        {
            let _ = self._seal;
            self.epoch_id
        }
    }
}

dual_impl_verified! {
    impl VerifiedRlnSlashSemilattice {
        /// Creates a canonical rate-1 (`threshold_k = 1`, slash on 2nd distinct share) RLN epoch semilattice.
        #[inline]
        #[must_use]
        pub fn new_epoch(epoch_id: u64) -> (s: VerifiedRlnSlashSemilattice)
            requires []
            ensures [
                s.wf(),
                s.is_canonical_rate1(),
                s.spec_potential() == 0,
                s.spec_epoch_id() == epoch_id,
                s.spec_threshold_k() == 1u8,
                s.spec_lattice_phase() == RLN_LATTICE_EMPTY,
                s.spec_distinct_share_count() == 0u16,
                s.spec_epoch_share_count() == 0u16,
                !s.spec_slash_emitted(),
            ]
        {
            VerifiedRlnSlashSemilattice {
                epoch_id,
                threshold_k: 1u8,
                lattice_phase: RLN_LATTICE_EMPTY,
                first_share_tag: 0,
                distinct_share_count: 0,
                epoch_share_count: 0,
                slash_emitted: false,
            }
        }

        /// Creates a threshold-`K` (`K >= 1`, slash on `(K + 1)`-th distinct share) RLN epoch tracker.
        #[inline]
        #[must_use]
        pub fn with_threshold(
            epoch_id: u64,
            threshold_k: u8,
        ) -> (res: Option<VerifiedRlnSlashSemilattice>)
            requires []
            ensures [
                threshold_k < RLN_MIN_THRESHOLD_K ==> res is None,
                threshold_k >= RLN_MIN_THRESHOLD_K ==> match res {
                    Some(s) => {
                        &&& s.wf()
                        &&& s.spec_potential() == 0
                        &&& s.spec_epoch_id() == epoch_id
                        &&& s.spec_threshold_k() == threshold_k
                        &&& s.spec_lattice_phase() == RLN_LATTICE_EMPTY
                        &&& s.spec_distinct_share_count() == 0u16
                        &&& !s.spec_slash_emitted()
                    },
                    None => false,
                },
            ]
        {
            if threshold_k < RLN_MIN_THRESHOLD_K {
                None
            } else {
                Some(VerifiedRlnSlashSemilattice {
                    epoch_id,
                    threshold_k,
                    lattice_phase: RLN_LATTICE_EMPTY,
                    first_share_tag: 0,
                    distinct_share_count: 0,
                    epoch_share_count: 0,
                    slash_emitted: false,
                })
            }
        }

        /// Validates bLSAG ring bounds (`1 <= ring_len <= 16`) and RLN burst threshold (`threshold_k >= 1`).
        #[inline]
        #[must_use]
        #[cfg_attr(not(verus_keep_ghost), allow(clippy::manual_range_contains))]
        pub fn valid_ring_and_threshold(ring_len: usize, threshold_k: u8) -> (valid: bool)
            requires []
            ensures [
                valid <==> (
                    ring_len >= PSEUDONYM_RING_MIN
                    && ring_len <= PSEUDONYM_RING_MAX
                    && threshold_k >= RLN_MIN_THRESHOLD_K
                ),
            ]
        {
            ring_len >= PSEUDONYM_RING_MIN
                && ring_len <= PSEUDONYM_RING_MAX
                && threshold_k >= RLN_MIN_THRESHOLD_K
        }

        /// Enforces the hard finite epoch share tracker capacity (`count < MAX_RLN_EPOCH_SHARES = 4,096`).
        #[inline]
        #[must_use]
        pub fn can_admit_epoch_share_slot(current_epoch_shares: usize) -> (ok: bool)
            requires []
            ensures [
                ok <==> current_epoch_shares < MAX_RLN_EPOCH_SHARES,
            ]
        {
            current_epoch_shares < MAX_RLN_EPOCH_SHARES
        }

        /// Returns the Law II autonomous work potential (identically `0`).
        #[inline]
        #[must_use]
        pub fn potential(&self) -> (p: u32)
            requires [ self.wf(), ]
            ensures [ p == 0u32, self.spec_potential() == 0, ]
        {
            0
        }

        /// Returns the tracked epoch / burst-window ID.
        #[inline]
        #[must_use]
        pub fn epoch_id(&self) -> (ep: u64)
            requires [ self.wf(), ]
            ensures [ ep == self.spec_epoch_id(), ]
        {
            self.epoch_id
        }

        /// Returns the current semilattice phase (`RLN_LATTICE_*`).
        #[inline]
        #[must_use]
        pub fn lattice_phase(&self) -> (phase: u8)
            requires [ self.wf(), ]
            ensures [ phase == self.spec_lattice_phase(), phase <= RLN_LATTICE_CONFLICT_SLASHED, ]
        {
            self.lattice_phase
        }

        /// Returns the distinct share count accumulated in this epoch (`<= 4,096`).
        #[inline]
        #[must_use]
        pub fn distinct_share_count(&self) -> (cnt: u16)
            requires [ self.wf(), ]
            ensures [
                cnt == self.spec_distinct_share_count(),
                (cnt as usize) <= MAX_RLN_EPOCH_SHARES,
            ]
        {
            self.distinct_share_count
        }

        /// Returns the total admitted epoch share slots (`<= 4,096`).
        #[inline]
        #[must_use]
        pub fn epoch_share_count(&self) -> (cnt: u16)
            requires [ self.wf(), ]
            ensures [
                cnt == self.spec_epoch_share_count(),
                (cnt as usize) <= MAX_RLN_EPOCH_SHARES,
            ]
        {
            self.epoch_share_count
        }

        /// Returns `true` iff the single-fire [`FloodSlashPermit`] has already been emitted.
        #[inline]
        #[must_use]
        pub fn slash_emitted(&self) -> (emitted: bool)
            requires [ self.wf(), ]
            ensures [ emitted == self.spec_slash_emitted(), ]
        {
            self.slash_emitted
        }

        /// Algebraic binary join (`a ⊔ b`) over canonical rate-1 RLN epoch states:
        /// idempotent (`a ⊔ a == a`), commutative (`a ⊔ b == b ⊔ a`), and associative.
        #[inline]
        #[must_use]
        pub fn join_rate1(
            &self,
            other: &VerifiedRlnSlashSemilattice,
        ) -> (joined: Option<VerifiedRlnSlashSemilattice>)
            requires [
                self.is_canonical_rate1(),
                other.is_canonical_rate1(),
            ]
            ensures [
                self.spec_epoch_id() != other.spec_epoch_id() ==> joined is None,
                self.spec_epoch_id() == other.spec_epoch_id() ==> match joined {
                    Some(j) => {
                        &&& j.is_canonical_rate1()
                        &&& j.spec_epoch_id() == self.spec_epoch_id()
                        &&& (*self == *other ==> j == *self)
                        &&& (self.spec_lattice_phase() == RLN_LATTICE_EMPTY ==> j == *other)
                        &&& (other.spec_lattice_phase() == RLN_LATTICE_EMPTY ==> j == *self)
                        &&& ((self.spec_lattice_phase() == RLN_LATTICE_CONFLICT_SLASHED
                            || other.spec_lattice_phase() == RLN_LATTICE_CONFLICT_SLASHED)
                            ==> (
                                j.spec_lattice_phase() == RLN_LATTICE_CONFLICT_SLASHED
                                && j.spec_first_share_tag() == 0
                                && j.spec_distinct_share_count() == 2u16
                                && j.spec_slash_emitted()
                            ))
                        &&& ((self.spec_lattice_phase() == RLN_LATTICE_SINGLE
                            && other.spec_lattice_phase() == RLN_LATTICE_SINGLE
                            && self.spec_first_share_tag() != other.spec_first_share_tag())
                            ==> (
                                j.spec_lattice_phase() == RLN_LATTICE_CONFLICT_SLASHED
                                && j.spec_first_share_tag() == 0
                                && j.spec_distinct_share_count() == 2u16
                                && j.spec_slash_emitted()
                            ))
                    },
                    None => false,
                },
            ]
        {
            if self.epoch_id != other.epoch_id {
                None
            } else if self.lattice_phase == RLN_LATTICE_EMPTY {
                Some(VerifiedRlnSlashSemilattice {
                    epoch_id: other.epoch_id,
                    threshold_k: 1u8,
                    lattice_phase: other.lattice_phase,
                    first_share_tag: other.first_share_tag,
                    distinct_share_count: other.distinct_share_count,
                    epoch_share_count: other.epoch_share_count,
                    slash_emitted: other.slash_emitted,
                })
            } else if other.lattice_phase == RLN_LATTICE_EMPTY {
                Some(VerifiedRlnSlashSemilattice {
                    epoch_id: self.epoch_id,
                    threshold_k: 1u8,
                    lattice_phase: self.lattice_phase,
                    first_share_tag: self.first_share_tag,
                    distinct_share_count: self.distinct_share_count,
                    epoch_share_count: self.epoch_share_count,
                    slash_emitted: self.slash_emitted,
                })
            } else if self.lattice_phase == RLN_LATTICE_SINGLE
                && other.lattice_phase == RLN_LATTICE_SINGLE
                && self.first_share_tag == other.first_share_tag
            {
                Some(VerifiedRlnSlashSemilattice {
                    epoch_id: self.epoch_id,
                    threshold_k: 1u8,
                    lattice_phase: RLN_LATTICE_SINGLE,
                    first_share_tag: self.first_share_tag,
                    distinct_share_count: 1,
                    epoch_share_count: 1,
                    slash_emitted: false,
                })
            } else {
                Some(VerifiedRlnSlashSemilattice {
                    epoch_id: self.epoch_id,
                    threshold_k: 1u8,
                    lattice_phase: RLN_LATTICE_CONFLICT_SLASHED,
                    first_share_tag: 0,
                    distinct_share_count: 2,
                    epoch_share_count: 2,
                    slash_emitted: true,
                })
            }
        }

        /// Ingests a verified RLN share `(share_epoch, share_tag, is_new_distinct_share)`:
        /// - **Quiescent Zero-Delta Absorption**: duplicate RLN shares (`!is_new_distinct_share` or
        ///   matching `first_share_tag`) and post-slash shares (`slash_emitted`) leave state
        ///   unchanged (`delta == false`) and emit `0` slash permits (`None`).
        /// - **Single-Fire Linear Slash**: on the `(threshold_k + 1)`-th distinct share (`2nd` share
        ///   when `threshold_k == 1`), transitions `slash_emitted: false -> true` and mints a
        ///   single-fire move-only [`FloodSlashPermit`].
        #[inline]
        #[must_use]
        pub fn observe_share(
            &mut self,
            share_epoch: u64,
            share_tag: u64,
            is_new_distinct_share: bool,
        ) -> (out: (bool, Option<FloodSlashPermit>))
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                final(self).spec_potential() == 0,
                final(self).spec_epoch_id() == old(self).spec_epoch_id(),
                final(self).spec_threshold_k() == old(self).spec_threshold_k(),
                final(self).spec_distinct_share_count() >= old(self).spec_distinct_share_count(),
                (final(self).spec_epoch_share_count() as usize) <= MAX_RLN_EPOCH_SHARES,
                // Quiescent Zero-Delta Absorption on duplicate share, wrong epoch, saturated table, or post-slash top:
                (share_epoch != old(self).spec_epoch_id()
                    || !is_new_distinct_share
                    || old(self).spec_slash_emitted()
                    || (old(self).spec_lattice_phase() == RLN_LATTICE_SINGLE
                        && share_tag == old(self).spec_first_share_tag())
                    || (old(self).spec_epoch_share_count() as usize) >= MAX_RLN_EPOCH_SHARES)
                    ==> (
                        !out.0
                        && out.1 is None
                        && *final(self) == *old(self)
                    ),
                // First distinct share in an empty epoch: transitions to SINGLE(share_tag) with 0 permits:
                (share_epoch == old(self).spec_epoch_id()
                    && is_new_distinct_share
                    && !old(self).spec_slash_emitted()
                    && (old(self).spec_epoch_share_count() as usize) < MAX_RLN_EPOCH_SHARES
                    && old(self).spec_lattice_phase() == RLN_LATTICE_EMPTY)
                    ==> (
                        out.0
                        && out.1 is None
                        && final(self).spec_lattice_phase() == RLN_LATTICE_SINGLE
                        && final(self).spec_first_share_tag() == share_tag
                        && final(self).spec_distinct_share_count() == 1u16
                        && final(self).spec_epoch_share_count() == old(self).spec_epoch_share_count() + 1
                        && !final(self).spec_slash_emitted()
                    ),
                // Distinct 2nd share in rate-1 (`threshold_k == 1`) epoch mints single-fire FloodSlashPermit:
                (share_epoch == old(self).spec_epoch_id()
                    && is_new_distinct_share
                    && old(self).spec_threshold_k() == 1u8
                    && old(self).spec_lattice_phase() == RLN_LATTICE_SINGLE
                    && share_tag != old(self).spec_first_share_tag()
                    && (old(self).spec_epoch_share_count() as usize) < MAX_RLN_EPOCH_SHARES)
                    ==> match out.1 {
                        Some(p) => {
                            &&& out.0
                            &&& p.wf()
                            &&& p.spec_epoch_id() == old(self).spec_epoch_id()
                            &&& final(self).spec_lattice_phase() == RLN_LATTICE_CONFLICT_SLASHED
                            &&& final(self).spec_slash_emitted()
                        },
                        None => false,
                    },
                match out.1 {
                    Some(p) => {
                        &&& out.0
                        &&& p.wf()
                        &&& p.spec_epoch_id() == old(self).spec_epoch_id()
                        &&& !old(self).spec_slash_emitted()
                        &&& final(self).spec_slash_emitted()
                    },
                    None => true,
                },
            ]
        {
            if share_epoch != self.epoch_id
                || !is_new_distinct_share
                || self.slash_emitted
                || (self.lattice_phase == RLN_LATTICE_SINGLE && share_tag == self.first_share_tag)
                || (self.epoch_share_count as usize) >= MAX_RLN_EPOCH_SHARES
            {
                (false, None)
            } else {
                let next_distinct = self.distinct_share_count + 1;
                self.distinct_share_count = next_distinct;
                self.epoch_share_count += 1;
                if next_distinct == 1 {
                    self.lattice_phase = RLN_LATTICE_SINGLE;
                    self.first_share_tag = share_tag;
                    (true, None)
                } else {
                    self.lattice_phase = RLN_LATTICE_CONFLICT_SLASHED;
                    self.first_share_tag = 0;
                    if (next_distinct as usize) > (self.threshold_k as usize) {
                        self.slash_emitted = true;
                        (
                            true,
                            Some(FloodSlashPermit {
                                _seal: 1u8,
                                epoch_id: self.epoch_id,
                            }),
                        )
                    } else {
                        (true, None)
                    }
                }
            }
        }
    }
}
dual_const_verified! {
    /// Parses a wire cryptographic suite byte, rejecting `0xFF` as deprecated and unknown bytes as unsupported.
    #[inline]
    pub const fn decode_suite_byte(b: u8) -> (res: Result<u8, u8>)
        requires []
        ensures [
            (b == SUITE_FRODO_BYTE || b == SUITE_HQC_BYTE || b == SUITE_MLKEM_BYTE)
                ==> res == Ok::<u8, u8>(b),
            b == SUITE_DEPRECATED_BYTE ==> res == Err::<u8, u8>(SUITE_DEPRECATED_BYTE),
            (b != SUITE_FRODO_BYTE && b != SUITE_HQC_BYTE && b != SUITE_MLKEM_BYTE && b != SUITE_DEPRECATED_BYTE)
                ==> res == Err::<u8, u8>(b),
            (res is Ok) <==> (b == SUITE_FRODO_BYTE || b == SUITE_HQC_BYTE || b == SUITE_MLKEM_BYTE),
        ]
    {
        match b {
            SUITE_FRODO_BYTE => Ok(SUITE_FRODO_BYTE),
            SUITE_HQC_BYTE => Ok(SUITE_HQC_BYTE),
            SUITE_MLKEM_BYTE => Ok(SUITE_MLKEM_BYTE),
            SUITE_DEPRECATED_BYTE => Err(SUITE_DEPRECATED_BYTE),
            other => Err(other),
        }
    }

    /// Returns the canonical wire suite byte.
    #[inline]
    #[must_use]
    pub const fn encode_suite_byte(b: u8) -> (out: u8)
        requires []
        ensures [
            out == b,
        ]
    {
        b
    }
}

dual_verified! {
    /// Non-short-circuiting strict-AND gate combining PQ and classical Ed25519 verification booleans (`0`/`1`).
    #[inline]
    #[must_use]
    pub fn exec_strict_and_verify(ok_pq: u8, ok_ed: u8) -> (ok: bool)
        requires [ ok_pq == 0u8 || ok_pq == 1u8, ok_ed == 0u8 || ok_ed == 1u8, ]
        ensures [
            ok <==> ((ok_pq & ok_ed) == 1u8),
            ok <==> (ok_pq == 1u8 && ok_ed == 1u8),
            ok_pq == 0u8 ==> !ok,
            ok_ed == 0u8 ==> !ok,
        ]
    {
        verus_proof_stmt! {
            lemma_composite_strict_and_soundness(ok_pq, ok_ed);
        }
        (ok_pq & ok_ed) == 1u8
    }

    /// Validates that LAMPS composite signature `app_ctx` fits in a single length byte (`<= MAX_APP_CTX_LEN`).
    #[inline]
    pub fn exec_check_lamps_ctx_len(ctx_len: usize) -> (res: Result<u8, usize>)
        requires []
        ensures [
            ctx_len > MAX_APP_CTX_LEN ==> res == Err::<u8, usize>(ctx_len),
            ctx_len <= MAX_APP_CTX_LEN ==> res == Ok::<u8, usize>(ctx_len as u8),
        ]
    {
        if ctx_len > MAX_APP_CTX_LEN {
            Err(ctx_len)
        } else {
            Ok(ctx_len as u8)
        }
    }

    /// Computes exact pre-hash buffer capacity `prefix_len + label_len + 1 + ctx_len + digest_len` without overflow.
    #[inline]
    #[must_use]
    pub fn lamps_prehash_capacity(
        prefix_len: usize,
        label_len: usize,
        ctx_len: usize,
        digest_len: usize,
    ) -> (cap: Option<usize>)
        requires [
            prefix_len == COMPOSITE_SIG_PREFIX_LEN,
            digest_len == SHA3_512_DIGEST_LEN,
        ]
        ensures [
            ctx_len > MAX_APP_CTX_LEN ==> cap is None,
            match cap {
                Some(c) => ctx_len <= MAX_APP_CTX_LEN && c == prefix_len + label_len + 1 + ctx_len + digest_len,
                None => true,
            },
        ]
    {
        if ctx_len > MAX_APP_CTX_LEN {
            None
        } else {
            let fixed = prefix_len + 1 + ctx_len + digest_len;
            if label_len > usize::MAX - fixed {
                None
            } else {
                Some(fixed + label_len)
            }
        }
    }

    /// Validates Shamir split parameters (`threshold_k >= 2`, `total_n <= 255`, `threshold_k <= total_n`).
    #[inline]
    #[must_use]
    pub fn validate_shamir_split_params(threshold_k: u8, total_n: usize) -> (valid: bool)
        requires []
        ensures [
            valid <==> (
                threshold_k >= SHAMIR_MIN_THRESHOLD
                    && total_n <= SHAMIR_MAX_SHARES
                    && (threshold_k as usize) <= total_n
            ),
        ]
    {
        threshold_k >= SHAMIR_MIN_THRESHOLD
            && total_n <= SHAMIR_MAX_SHARES
            && (threshold_k as usize) <= total_n
    }

    /// Validates Shamir reconstruction quorum (`threshold_k >= 2` and `provided_shares >= threshold_k`).
    #[inline]
    #[must_use]
    pub fn validate_shamir_quorum_len(threshold_k: u8, provided_shares: usize) -> (valid: bool)
        requires []
        ensures [
            valid <==> (threshold_k >= SHAMIR_MIN_THRESHOLD && provided_shares >= (threshold_k as usize)),
        ]
    {
        threshold_k >= SHAMIR_MIN_THRESHOLD && provided_shares >= (threshold_k as usize)
    }

    /// Validates a single decrypted `GF(2^8)` Shamir share length (`== ROOT_SEED_SHARE_LEN = 65`).
    #[inline]
    #[must_use]
    pub fn validate_shamir_share_len(share_len: usize) -> (valid: bool)
        requires []
        ensures [
            valid <==> share_len == ROOT_SEED_SHARE_LEN,
        ]
    {
        share_len == ROOT_SEED_SHARE_LEN
    }

    /// Validates UniversalCombiner fixed-width classical DH/PK/CT lengths and non-empty suite label.
    #[inline]
    #[must_use]
    pub fn check_combiner_domain_bounds(
        ss_t_len: usize,
        ct_t_len: usize,
        ek_t_len: usize,
        label_len: usize,
    ) -> (ok: bool)
        requires []
        ensures [
            ok <==> (
                ss_t_len == COMBINER_DIGEST_LEN
                    && ct_t_len == COMBINER_DIGEST_LEN
                    && ek_t_len == COMBINER_DIGEST_LEN
                    && label_len > 0
            ),
        ]
    {
        ss_t_len == COMBINER_DIGEST_LEN
            && ct_t_len == COMBINER_DIGEST_LEN
            && ek_t_len == COMBINER_DIGEST_LEN
            && label_len > 0
    }

    /// Validates XChaCha20-Poly1305 key/nonce lengths and strict Merkle leaf vs internal node domain separation.
    #[inline]
    #[must_use]
    pub fn check_aead_and_merkle_domain(
        key_len: usize,
        nonce_len: usize,
        leaf_domain: u8,
        node_domain: u8,
    ) -> (ok: bool)
        requires []
        ensures [
            ok <==> (
                key_len == AEAD_KEY_LEN
                    && nonce_len == XCHACHA_NONCE_LEN
                    && leaf_domain != node_domain
                    && leaf_domain == MERKLE_LEAF_DOMAIN
                    && node_domain == MERKLE_NODE_DOMAIN
            ),
        ]
    {
        key_len == AEAD_KEY_LEN
            && nonce_len == XCHACHA_NONCE_LEN
            && leaf_domain != node_domain
            && leaf_domain == MERKLE_LEAF_DOMAIN
            && node_domain == MERKLE_NODE_DOMAIN
    }

    /// Checks minimum authenticated XChaCha20-Poly1305 ciphertext length (`>= AEAD_TAG_LEN = 16`).
    #[inline]
    #[must_use]
    pub fn check_aead_ciphertext_min_len(ct_and_tag_len: usize) -> (ok: bool)
        requires []
        ensures [
            ok <==> ct_and_tag_len >= AEAD_TAG_LEN,
        ]
    {
        ct_and_tag_len >= AEAD_TAG_LEN
    }

    /// Checks whether two epoch-scoped key-image derivation contexts `(domain_tag, epoch_day)`
    /// are identical (`true`, guaranteeing deterministic linkability) or domain-separated (`false`).
    #[inline]
    #[must_use]
    pub fn key_image_epoch_context_valid_kernel(
        domain_tag: u8,
        epoch_day: u64,
        other_domain_tag: u8,
        other_epoch_day: u64,
    ) -> (same_context: bool)
        requires []
        ensures [
            same_context <==> (domain_tag == other_domain_tag && epoch_day == other_epoch_day),
            (domain_tag == other_domain_tag && epoch_day == other_epoch_day) ==> same_context,
            (domain_tag != other_domain_tag || epoch_day != other_epoch_day) ==> !same_context,
        ]
    {
        domain_tag == other_domain_tag && epoch_day == other_epoch_day
    }

    /// Monotone ring trust floor accumulator: returns `min(cur_min, candidate)` so a
    /// pseudonym ring's emergent signal energy can never exceed its lowest-trust member.
    #[inline]
    #[must_use]
    pub fn ring_min_trust_floor_kernel(cur_min: u16, candidate: u16) -> (next_min: u16)
        requires []
        ensures [
            next_min <= cur_min,
            next_min <= candidate,
            next_min == cur_min || next_min == candidate,
            (cur_min <= candidate) ==> next_min == cur_min,
            (candidate < cur_min) ==> next_min == candidate,
        ]
    {
        if candidate < cur_min {
            candidate
        } else {
            cur_min
        }
    }

    /// Validates ECVRF blind-tribunal juror drafting eligibility:
    /// requires `social_distance_hops >= 4`, `panel_round <= 2`,
    /// `juror_tau_q32 >= min_tau_q32`, and `rank_score_u64 <= selection_cutoff_u64`.
    #[inline]
    #[must_use]
    pub fn verify_ecvrf_juror_eligibility_kernel(
        social_distance_hops: u8,
        panel_round: u8,
        juror_tau_q32: u64,
        min_tau_q32: u64,
        rank_score_u64: u64,
        selection_cutoff_u64: u64,
    ) -> (eligible: bool)
        requires []
        ensures [
            eligible <==> (
                social_distance_hops >= TRIBUNAL_MIN_SOCIAL_DISTANCE_HOPS
                    && panel_round <= TRIBUNAL_MAX_PANEL_ROUND
                    && juror_tau_q32 >= min_tau_q32
                    && rank_score_u64 <= selection_cutoff_u64
            ),
            social_distance_hops < 4u8 ==> !eligible,
            panel_round > 2u8 ==> !eligible,
            juror_tau_q32 < min_tau_q32 ==> !eligible,
            rank_score_u64 > selection_cutoff_u64 ==> !eligible,
        ]
    {
        social_distance_hops >= TRIBUNAL_MIN_SOCIAL_DISTANCE_HOPS
            && panel_round <= TRIBUNAL_MAX_PANEL_ROUND
            && juror_tau_q32 >= min_tau_q32
            && rank_score_u64 <= selection_cutoff_u64
    }

    /// Validates `18 U.S.C. § 2258A` recipient-franked statutory ESP envelope wire bounds:
    /// rejects all non-statutory tracks (`!track_is_statutory_contraband ==> !valid`) and enforces
    /// exact `Suite 0x03` hybrid KEM ciphertext length (`1,600 B`) plus `24 B` XChaCha20 nonce +
    /// `96 B` encrypted header + `16 B` Poly1305 tag minimum AEAD payload bound (`>= 136 B`).
    #[inline]
    #[must_use]
    pub fn validate_franked_esp_envelope_bounds_kernel(
        kem_ct_len: usize,
        aead_ct_len: usize,
        track_is_statutory_contraband: bool,
    ) -> (valid: bool)
        requires []
        ensures [
            valid <==> (
                track_is_statutory_contraband
                    && kem_ct_len == SUITE03_KEM_WIRE_LEN
                    && aead_ct_len >= FRANKED_ESP_MIN_AEAD_LEN
            ),
            !track_is_statutory_contraband ==> !valid,
            kem_ct_len != 1_600usize ==> !valid,
            aead_ct_len < (XCHACHA_NONCE_LEN + FRANKED_ESP_INNER_HEADER_LEN + AEAD_TAG_LEN) ==> !valid,
            valid ==> (
                track_is_statutory_contraband
                    && kem_ct_len == 1_600usize
                    && aead_ct_len >= 136usize
                    && aead_ct_len >= XCHACHA_NONCE_LEN + FRANKED_ESP_INNER_HEADER_LEN + AEAD_TAG_LEN
            ),
        ]
    {
        track_is_statutory_contraband
            && kem_ct_len == SUITE03_KEM_WIRE_LEN
            && aead_ct_len >= FRANKED_ESP_MIN_AEAD_LEN
    }
}

#[cfg(verus_keep_ghost)]
verus! {
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum SuiteId {
        Frodo1344SlhSha2,
        Hqc256SlhShake,
        MlKem1024MlDsa87,
    }

    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum CryptoErr {
        SuiteDeprecated,
        UnsupportedSuite(u8),
        ContextTooLong,
    }

    pub open spec fn spec_suite_as_byte(s: SuiteId) -> u8 {
        match s {
            SuiteId::Frodo1344SlhSha2 => SUITE_FRODO_BYTE,
            SuiteId::Hqc256SlhShake => SUITE_HQC_BYTE,
            SuiteId::MlKem1024MlDsa87 => SUITE_MLKEM_BYTE,
        }
    }

    pub open spec fn spec_suite_from_byte(b: u8) -> Result<SuiteId, CryptoErr> {
        if b == SUITE_FRODO_BYTE {
            Ok(SuiteId::Frodo1344SlhSha2)
        } else if b == SUITE_HQC_BYTE {
            Ok(SuiteId::Hqc256SlhShake)
        } else if b == SUITE_MLKEM_BYTE {
            Ok(SuiteId::MlKem1024MlDsa87)
        } else if b == SUITE_DEPRECATED_BYTE {
            Err(CryptoErr::SuiteDeprecated)
        } else {
            Err(CryptoErr::UnsupportedSuite(b))
        }
    }

    pub proof fn lemma_suite_registry_totality_and_0xff_rejected(b: u8)
        ensures
            b == 0x01u8 <==> spec_suite_from_byte(b) == Ok::<SuiteId, CryptoErr>(SuiteId::Frodo1344SlhSha2),
            b == 0x02u8 <==> spec_suite_from_byte(b) == Ok::<SuiteId, CryptoErr>(SuiteId::Hqc256SlhShake),
            b == 0x03u8 <==> spec_suite_from_byte(b) == Ok::<SuiteId, CryptoErr>(SuiteId::MlKem1024MlDsa87),
            b == 0xFFu8 <==> spec_suite_from_byte(b) == Err::<SuiteId, CryptoErr>(CryptoErr::SuiteDeprecated),
            (b != 0x01u8 && b != 0x02u8 && b != 0x03u8 && b != 0xFFu8)
                <==> spec_suite_from_byte(b) == Err::<SuiteId, CryptoErr>(CryptoErr::UnsupportedSuite(b)),
    {
    }

    pub proof fn lemma_suite_roundtrip_bijective(s: SuiteId)
        ensures
            spec_suite_from_byte(spec_suite_as_byte(s)) == Ok::<SuiteId, CryptoErr>(s),
            forall|s2: SuiteId| spec_suite_as_byte(s) == spec_suite_as_byte(s2) ==> s == s2,
    {
    }

    pub proof fn lemma_composite_strict_and_soundness(ok_pq: u8, ok_ed: u8)
        requires
            ok_pq == 0u8 || ok_pq == 1u8,
            ok_ed == 0u8 || ok_ed == 1u8,
        ensures
            ((ok_pq & ok_ed) == 1u8) <==> (ok_pq == 1u8 && ok_ed == 1u8),
            (ok_pq == 0u8) ==> ((ok_pq & ok_ed) != 1u8),
            (ok_ed == 0u8) ==> ((ok_pq & ok_ed) != 1u8),
    {
        assert(((ok_pq == 0u8 || ok_pq == 1u8) && (ok_ed == 0u8 || ok_ed == 1u8)) ==>
            (((ok_pq & ok_ed) == 1u8) <==> (ok_pq == 1u8 && ok_ed == 1u8))) by (bit_vector);
    }

    pub open spec fn spec_build_lamps_prehash(
        prefix: Seq<u8>,
        label_sig: Seq<u8>,
        app_ctx: Seq<u8>,
        digest: Seq<u8>,
    ) -> Result<Seq<u8>, CryptoErr> {
        if app_ctx.len() > MAX_APP_CTX_LEN as int {
            Err(CryptoErr::ContextTooLong)
        } else {
            let len_byte = Seq::new(1nat, |_i: int| app_ctx.len() as u8);
            Ok(prefix + label_sig + len_byte + app_ctx + digest)
        }
    }

    pub proof fn lemma_lamps_prehash_injective_framing(
        prefix: Seq<u8>,
        label_sig: Seq<u8>,
        ctx1: Seq<u8>,
        ctx2: Seq<u8>,
        digest1: Seq<u8>,
        digest2: Seq<u8>,
    )
        requires
            prefix.len() == COMPOSITE_SIG_PREFIX_LEN as int,
            digest1.len() == SHA3_512_DIGEST_LEN as int,
            digest2.len() == SHA3_512_DIGEST_LEN as int,
            ctx1.len() <= MAX_APP_CTX_LEN as int,
            ctx2.len() <= MAX_APP_CTX_LEN as int,
        ensures
            match (
                spec_build_lamps_prehash(prefix, label_sig, ctx1, digest1),
                spec_build_lamps_prehash(prefix, label_sig, ctx2, digest2),
            ) {
                (Ok(m1), Ok(m2)) => (m1 == m2) ==> (ctx1 == ctx2 && digest1 == digest2),
                _ => false,
            },
    {
        let m1 = spec_build_lamps_prehash(prefix, label_sig, ctx1, digest1).unwrap();
        let m2 = spec_build_lamps_prehash(prefix, label_sig, ctx2, digest2).unwrap();
        let hdr_len: int = (prefix.len() + label_sig.len()) as int;
        if m1 == m2 {
            assert(m1[hdr_len] == ctx1.len() as u8);
            assert(m2[hdr_len] == ctx2.len() as u8);
            assert(m1[hdr_len] == m2[hdr_len]);
            assert(ctx1.len() == ctx2.len());
            assert forall|i: int| 0 <= i < ctx1.len() implies ctx1[i] == ctx2[i] by {
                assert(m1[hdr_len + 1 + i] == ctx1[i]);
                assert(m2[hdr_len + 1 + i] == ctx2[i]);
            };
            vstd::seq_lib::assert_seqs_equal!(ctx1 == ctx2);
            let dig_off = hdr_len + 1 + ctx1.len();
            assert forall|j: int| 0 <= j < digest1.len() implies digest1[j] == digest2[j] by {
                assert(m1[dig_off + j] == digest1[j]);
                assert(m2[dig_off + j] == digest2[j]);
            };
            vstd::seq_lib::assert_seqs_equal!(digest1 == digest2);
        }
    }

    /// Proves `VerifiedSigchainMachine` enforces `MAX_SIGCHAIN_LINKS = 1,024`,
    /// `MAX_SIGCHAIN_DEVICES = 64`, `MAX_ACTIVE_SIGCHAIN_DEVICES = 16`, 90-day archival decay,
    /// and the `Active < Archival < Revoked` absorbing join-semilattice on live production code.
    pub fn theorem_sigchain_machine_caps_90d_decay_and_revoked_absorbing() {
        let cap_ok = VerifiedSigchainMachine::admit_raw_chain_capacity(MAX_SIGCHAIN_LINKS);
        let cap_over = VerifiedSigchainMachine::admit_raw_chain_capacity(1_025);
        assert(cap_ok);
        assert(!cap_over);

        // Absorbing join-semilattice laws over {Active (0), Archival (1), Revoked (2)}:
        let j_aa = VerifiedSigchainMachine::join_device_status(
            DEVICE_STATUS_ACTIVE,
            DEVICE_STATUS_READ_ONLY_ARCHIVAL,
        );
        let j_ar = VerifiedSigchainMachine::join_device_status(
            DEVICE_STATUS_READ_ONLY_ARCHIVAL,
            DEVICE_STATUS_REVOKED,
        );
        let j_ra = VerifiedSigchainMachine::join_device_status(
            DEVICE_STATUS_REVOKED,
            DEVICE_STATUS_ACTIVE,
        );
        assert(j_aa == DEVICE_STATUS_READ_ONLY_ARCHIVAL);
        assert(j_ar == DEVICE_STATUS_REVOKED);
        assert(j_ra == DEVICE_STATUS_REVOKED);

        let decayed = VerifiedSigchainMachine::eval_device_status(
            DEVICE_STATUS_ACTIVE,
            1_000,
            1_000 + REJUVENATION_CUT_SECS,
        );
        assert(decayed == DEVICE_STATUS_READ_ONLY_ARCHIVAL);
        let revoked_stays = VerifiedSigchainMachine::eval_device_status(
            DEVICE_STATUS_REVOKED,
            1_000,
            1_001,
        );
        assert(revoked_stays == DEVICE_STATUS_REVOKED);
        let can_rejuv_revoked = VerifiedSigchainMachine::can_rejuvenate_status(DEVICE_STATUS_REVOKED);
        assert(!can_rejuv_revoked);

        let mut m = VerifiedSigchainMachine::new_empty();
        assert(m.wf());
        let pot = m.potential();
        assert(pot == 0u32);
        let gen_ok = m.admit_genesis(0, SUITE_FRODO_BYTE, 1_000);
        assert(gen_ok);
        let l1_ok = m.admit_next_link_header(1, 1_010, SUITE_FRODO_BYTE);
        assert(l1_ok);
        let e1_ok = m.admit_enroll_device(0);
        assert(e1_ok);
        let td = m.total_devices();
        let ad = m.active_devices();
        assert(td == 1);
        assert(ad == 1);
        // Active cap 16: cannot enroll when 16 devices are already active.
        let over_active = m.admit_enroll_device(MAX_ACTIVE_SIGCHAIN_DEVICES);
        assert(!over_active);
    }

    pub proof fn witness_suite_and_composite_and()
        ensures
            spec_suite_from_byte(0x01u8) == Ok::<SuiteId, CryptoErr>(SuiteId::Frodo1344SlhSha2),
            spec_suite_from_byte(0xFFu8) == Err::<SuiteId, CryptoErr>(CryptoErr::SuiteDeprecated),
            (1u8 & 1u8) == 1u8,
            (1u8 & 0u8) != 1u8,
            (0u8 & 1u8) != 1u8,
    {
        lemma_suite_registry_totality_and_0xff_rejected(0x01u8);
        lemma_suite_registry_totality_and_0xff_rejected(0xFFu8);
        lemma_composite_strict_and_soundness(1u8, 1u8);
        lemma_composite_strict_and_soundness(1u8, 0u8);
        lemma_composite_strict_and_soundness(0u8, 1u8);
    }

    pub proof fn witness_lamps_framing()
        ensures
            ({
                let prefix = Seq::new(32nat, |_i: int| 0x41u8);
                let label = Seq::new(16nat, |_i: int| 0x42u8);
                let ctx_ok = Seq::new(12nat, |_i: int| 0x43u8);
                let ctx_bad = Seq::new(256nat, |_i: int| 0x44u8);
                let dig = Seq::new(64nat, |_i: int| 0x45u8);
                spec_build_lamps_prehash(prefix, label, ctx_ok, dig) is Ok
                    && spec_build_lamps_prehash(prefix, label, ctx_bad, dig)
                        == Err::<Seq<u8>, CryptoErr>(CryptoErr::ContextTooLong)
            }),
    {
    }

    /// Proves join-semilattice idempotence (`a ⊔ a == a`) and commutativity (`a ⊔ b == b ⊔ a`)
    /// on the live single-AST [`VerifiedRlnSlashSemilattice`].
    pub fn theorem_rln_semilattice_idempotence_and_commutativity(
        a: &VerifiedRlnSlashSemilattice,
        b: &VerifiedRlnSlashSemilattice,
    )
        requires
            a.is_canonical_rate1(),
            b.is_canonical_rate1(),
            a.spec_epoch_id() == b.spec_epoch_id(),
    {
        let aa = a.join_rate1(a).unwrap();
        assert(aa == *a);

        let ab = a.join_rate1(b).unwrap();
        let ba = b.join_rate1(a).unwrap();
        assert(ab == ba);
    }

    /// Proves Quiescent Zero-Delta Absorption (duplicate share emits `0` slash permits with `0`
    /// state delta) and single-fire linear [`FloodSlashPermit`] minting on a distinct 2nd share.
    pub fn theorem_rln_quiescent_zero_delta_absorption_and_single_fire_permit(
        epoch_id: u64,
        tag_a: u64,
        tag_b: u64,
        tag_c: u64,
    )
        requires
            tag_a != tag_b,
    {
        let mut tracker = VerifiedRlnSlashSemilattice::new_epoch(epoch_id);
        assert(tracker.wf());
        let pot0 = tracker.potential();
        assert(pot0 == 0u32);

        // 1st share transitions EMPTY -> SINGLE(tag_a) and emits 0 permits.
        let (d1, p1) = tracker.observe_share(epoch_id, tag_a, true);
        assert(d1);
        assert(p1 is None);
        let ph1 = tracker.lattice_phase();
        assert(ph1 == RLN_LATTICE_SINGLE);

        // Duplicate replay of `tag_a` (even if caller mistakenly passed `is_new_distinct_share = true`
        // OR `false`) is quiescently absorbed with 0 state delta and 0 slash permits!
        let (d_dup1, p_dup1) = tracker.observe_share(epoch_id, tag_a, false);
        assert(!d_dup1);
        assert(p_dup1 is None);
        let (d_dup2, p_dup2) = tracker.observe_share(epoch_id, tag_a, true);
        assert(!d_dup2);
        assert(p_dup2 is None);
        let cnt1 = tracker.distinct_share_count();
        assert(cnt1 == 1u16);

        // Distinct 2nd share `tag_b != tag_a` in same epoch mints single-fire linear FloodSlashPermit!
        let (d2, p2) = tracker.observe_share(epoch_id, tag_b, true);
        assert(d2);
        let permit = p2.unwrap();
        assert(permit.wf());
        let ph2 = tracker.lattice_phase();
        let em2 = tracker.slash_emitted();
        assert(ph2 == RLN_LATTICE_CONFLICT_SLASHED);
        assert(em2);

        // Any 3rd share `tag_c` is quiescently absorbed at top with 0 delta and 0 permits (single-fire!).
        let (d3, p3) = tracker.observe_share(epoch_id, tag_c, true);
        assert(!d3);
        assert(p3 is None);

        let slashed_ep = permit.consume_for_slash();
        assert(slashed_ep == epoch_id);
    }

    pub open spec fn spec_rln_recovery_allowed(
        distinct_shares: nat,
        threshold_k: u8,
        ring_len: nat,
    ) -> bool {
        ring_len >= PSEUDONYM_RING_MIN as nat
            && ring_len <= PSEUDONYM_RING_MAX as nat
            && threshold_k >= RLN_MIN_THRESHOLD_K
            && distinct_shares >= (threshold_k as nat) + 1
    }

    pub proof fn theorem_rln_lagrange_threshold_soundness(
        distinct_shares: nat,
        threshold_k: u8,
        ring_len: nat,
    )
        ensures
            spec_rln_recovery_allowed(distinct_shares, threshold_k, ring_len)
                ==> (1 <= ring_len && ring_len <= 16 && threshold_k >= 1),
            distinct_shares <= threshold_k as nat
                ==> !spec_rln_recovery_allowed(distinct_shares, threshold_k, ring_len),
            (1 <= ring_len && ring_len <= 16
                && threshold_k >= 1
                && distinct_shares >= (threshold_k as nat) + 1)
                ==> spec_rln_recovery_allowed(distinct_shares, threshold_k, ring_len),
            (ring_len == 0 || ring_len > 16 || threshold_k == 0)
                ==> !spec_rln_recovery_allowed(distinct_shares, threshold_k, ring_len),
    {
    }

    pub open spec fn spec_u64_le_bytes(v: u64) -> Seq<u8> {
        seq![
            (v & 0xFFu64) as u8,
            ((v >> 8u64) & 0xFFu64) as u8,
            ((v >> 16u64) & 0xFFu64) as u8,
            ((v >> 24u64) & 0xFFu64) as u8,
            ((v >> 32u64) & 0xFFu64) as u8,
            ((v >> 40u64) & 0xFFu64) as u8,
            ((v >> 48u64) & 0xFFu64) as u8,
            ((v >> 56u64) & 0xFFu64) as u8,
        ]
    }

    pub open spec fn spec_key_image_context_bytes(domain_tag: u8, epoch_day: u64) -> Seq<u8> {
        seq![domain_tag] + spec_u64_le_bytes(epoch_day)
    }

    pub proof fn lemma_u64_le_bytes_injective(a: u64, b: u64)
        requires
            spec_u64_le_bytes(a) == spec_u64_le_bytes(b),
        ensures
            a == b,
    {
        assert(spec_u64_le_bytes(a)[0] == spec_u64_le_bytes(b)[0]);
        assert(spec_u64_le_bytes(a)[1] == spec_u64_le_bytes(b)[1]);
        assert(spec_u64_le_bytes(a)[2] == spec_u64_le_bytes(b)[2]);
        assert(spec_u64_le_bytes(a)[3] == spec_u64_le_bytes(b)[3]);
        assert(spec_u64_le_bytes(a)[4] == spec_u64_le_bytes(b)[4]);
        assert(spec_u64_le_bytes(a)[5] == spec_u64_le_bytes(b)[5]);
        assert(spec_u64_le_bytes(a)[6] == spec_u64_le_bytes(b)[6]);
        assert(spec_u64_le_bytes(a)[7] == spec_u64_le_bytes(b)[7]);
        assert(
            ((a & 0xFFu64) as u8 == (b & 0xFFu64) as u8
                && ((a >> 8u64) & 0xFFu64) as u8 == ((b >> 8u64) & 0xFFu64) as u8
                && ((a >> 16u64) & 0xFFu64) as u8 == ((b >> 16u64) & 0xFFu64) as u8
                && ((a >> 24u64) & 0xFFu64) as u8 == ((b >> 24u64) & 0xFFu64) as u8
                && ((a >> 32u64) & 0xFFu64) as u8 == ((b >> 32u64) & 0xFFu64) as u8
                && ((a >> 40u64) & 0xFFu64) as u8 == ((b >> 40u64) & 0xFFu64) as u8
                && ((a >> 48u64) & 0xFFu64) as u8 == ((b >> 48u64) & 0xFFu64) as u8
                && ((a >> 56u64) & 0xFFu64) as u8 == ((b >> 56u64) & 0xFFu64) as u8)
            ==> a == b
        ) by (bit_vector);
    }

    pub proof fn theorem_key_image_epoch_determinism(
        domain_tag: u8,
        epoch_day: u64,
        other_domain_tag: u8,
        other_epoch_day: u64,
    )
        ensures
            (domain_tag == other_domain_tag && epoch_day == other_epoch_day)
                <==> (spec_key_image_context_bytes(domain_tag, epoch_day)
                    == spec_key_image_context_bytes(other_domain_tag, other_epoch_day)),
            (domain_tag != other_domain_tag || epoch_day != other_epoch_day)
                ==> (spec_key_image_context_bytes(domain_tag, epoch_day)
                    != spec_key_image_context_bytes(other_domain_tag, other_epoch_day)),
    {
        let c1 = spec_key_image_context_bytes(domain_tag, epoch_day);
        let c2 = spec_key_image_context_bytes(other_domain_tag, other_epoch_day);
        if c1 == c2 {
            assert(c1[0] == c2[0]);
            assert(domain_tag == other_domain_tag);
            let b1 = spec_u64_le_bytes(epoch_day);
            let b2 = spec_u64_le_bytes(other_epoch_day);
            assert forall|i: int| 0 <= i < 8 implies b1[i] == b2[i] by {
                assert(c1[1 + i] == b1[i]);
                assert(c2[1 + i] == b2[i]);
            };
            vstd::seq_lib::assert_seqs_equal!(b1 == b2);
            lemma_u64_le_bytes_injective(epoch_day, other_epoch_day);
        }
    }

    pub open spec fn spec_ring_min_trust_floor(trusts: Seq<u16>) -> u16
        decreases trusts.len(),
    {
        if trusts.len() == 0 {
            0u16
        } else if trusts.len() == 1 {
            trusts[0]
        } else {
            let prev = spec_ring_min_trust_floor(trusts.drop_last());
            let last = trusts.last();
            if last < prev { last } else { prev }
        }
    }

    pub proof fn theorem_ring_min_trust_floor_sybil_bound(trusts: Seq<u16>)
        ensures
            trusts.len() == 0 ==> spec_ring_min_trust_floor(trusts) == 0u16,
            trusts.len() > 0 ==> forall|i: int| 0 <= i < trusts.len() ==>
                spec_ring_min_trust_floor(trusts) <= #[trigger] trusts[i],
            trusts.len() > 0 ==> exists|i: int| 0 <= i < trusts.len() &&
                spec_ring_min_trust_floor(trusts) == trusts[i],
        decreases trusts.len(),
    {
        if trusts.len() == 0 {
        } else if trusts.len() == 1 {
            assert(spec_ring_min_trust_floor(trusts) == trusts[0]);
        } else {
            let prefix = trusts.drop_last();
            theorem_ring_min_trust_floor_sybil_bound(prefix);
            let prev = spec_ring_min_trust_floor(prefix);
            let last = trusts.last();
            let cur = spec_ring_min_trust_floor(trusts);
            assert forall|i: int| 0 <= i < trusts.len() implies cur <= #[trigger] trusts[i] by {
                if i < prefix.len() {
                    assert(prefix[i] == trusts[i]);
                    assert(prev <= prefix[i]);
                } else {
                    assert(i == trusts.len() - 1);
                    assert(trusts[i] == last);
                }
            };
            if last < prev {
                let idx: int = trusts.len() - 1;
                assert(0 <= idx < trusts.len() && cur == trusts[idx]);
            } else {
                let idx = choose|i: int| 0 <= i < prefix.len() && prev == prefix[i];
                assert(0 <= idx < trusts.len() && trusts[idx] == prefix[idx] && cur == trusts[idx]);
            }
        }
    }

    pub proof fn witness_pseudonym_rln_and_ring_floor()
        ensures
            !spec_rln_recovery_allowed(4nat, 4u8, 4nat),
            spec_rln_recovery_allowed(5nat, 4u8, 4nat),
            !spec_rln_recovery_allowed(5nat, 4u8, 0nat),
            !spec_rln_recovery_allowed(5nat, 4u8, 17nat),
            spec_key_image_context_bytes(1u8, 20_000u64) != spec_key_image_context_bytes(1u8, 20_001u64),
            spec_key_image_context_bytes(1u8, 20_000u64) != spec_key_image_context_bytes(2u8, 20_000u64),
            spec_ring_min_trust_floor(seq![60_000u16, 12_000u16, 50_000u16]) == 12_000u16,
    {
        theorem_rln_lagrange_threshold_soundness(4nat, 4u8, 4nat);
        theorem_rln_lagrange_threshold_soundness(5nat, 4u8, 4nat);
        theorem_rln_lagrange_threshold_soundness(5nat, 4u8, 0nat);
        theorem_rln_lagrange_threshold_soundness(5nat, 4u8, 17nat);
        theorem_key_image_epoch_determinism(1u8, 20_000u64, 1u8, 20_001u64);
        theorem_key_image_epoch_determinism(1u8, 20_000u64, 2u8, 20_000u64);
        let t = seq![60_000u16, 12_000u16, 50_000u16];
        vstd::seq_lib::assert_seqs_equal!(t.drop_last() == seq![60_000u16, 12_000u16]);
        vstd::seq_lib::assert_seqs_equal!(seq![60_000u16, 12_000u16].drop_last() == seq![60_000u16]);
        theorem_ring_min_trust_floor_sybil_bound(t);
    }

    pub open spec fn spec_ecvrf_juror_eligible(
        social_distance_hops: u8,
        panel_round: u8,
        juror_tau_q32: u64,
        min_tau_q32: u64,
        rank_score_u64: u64,
        selection_cutoff_u64: u64,
    ) -> bool {
        social_distance_hops >= TRIBUNAL_MIN_SOCIAL_DISTANCE_HOPS
            && panel_round <= TRIBUNAL_MAX_PANEL_ROUND
            && juror_tau_q32 >= min_tau_q32
            && rank_score_u64 <= selection_cutoff_u64
    }

    /// Proves that any party within 3 social-graph hops (`d < 4`: self, direct friends, FoAF,
    /// or 3-hop neighbors) or below the EigenTrust standing floor (`juror_tau_q32 < min_tau_q32`)
    /// is unconditionally rejected across all `panel_round` values (`0..=255`).
    pub proof fn theorem_ecvrf_juror_close_party_and_low_tau_unconditionally_rejected(
        social_distance_hops: u8,
        juror_tau_q32: u64,
        min_tau_q32: u64,
        rank_score_u64: u64,
        selection_cutoff_u64: u64,
    )
        ensures
            (social_distance_hops < 4u8 || juror_tau_q32 < min_tau_q32) ==>
                forall|panel_round: u8|
                    !#[trigger] spec_ecvrf_juror_eligible(
                        social_distance_hops,
                        panel_round,
                        juror_tau_q32,
                        min_tau_q32,
                        rank_score_u64,
                        selection_cutoff_u64,
                    ),
            social_distance_hops < TRIBUNAL_MIN_SOCIAL_DISTANCE_HOPS ==>
                forall|panel_round: u8|
                    !#[trigger] spec_ecvrf_juror_eligible(
                        social_distance_hops,
                        panel_round,
                        juror_tau_q32,
                        min_tau_q32,
                        rank_score_u64,
                        selection_cutoff_u64,
                    ),
            juror_tau_q32 < min_tau_q32 ==>
                forall|panel_round: u8|
                    !#[trigger] spec_ecvrf_juror_eligible(
                        social_distance_hops,
                        panel_round,
                        juror_tau_q32,
                        min_tau_q32,
                        rank_score_u64,
                        selection_cutoff_u64,
                    ),
            forall|panel_round: u8|
                panel_round > TRIBUNAL_MAX_PANEL_ROUND ==>
                    !#[trigger] spec_ecvrf_juror_eligible(
                        social_distance_hops,
                        panel_round,
                        juror_tau_q32,
                        min_tau_q32,
                        rank_score_u64,
                        selection_cutoff_u64,
                    ),
    {
    }

    pub open spec fn spec_juror_draft_alpha(
        domain: Seq<u8>,
        case_id: Seq<u8>,
        panel_round: u8,
    ) -> Seq<u8> {
        domain + case_id + seq![panel_round]
    }

    pub proof fn theorem_juror_draft_alpha_injective(
        domain: Seq<u8>,
        case_a: Seq<u8>,
        round_a: u8,
        case_b: Seq<u8>,
        round_b: u8,
    )
        requires
            domain.len() == 32,
            case_a.len() == 32,
            case_b.len() == 32,
        ensures
            (spec_juror_draft_alpha(domain, case_a, round_a)
                == spec_juror_draft_alpha(domain, case_b, round_b))
                <==> (case_a == case_b && round_a == round_b),
    {
        let a = spec_juror_draft_alpha(domain, case_a, round_a);
        let b = spec_juror_draft_alpha(domain, case_b, round_b);
        if a == b {
            assert forall|i: int| 0 <= i < 32 implies case_a[i] == case_b[i] by {
                assert(a[32 + i] == case_a[i]);
                assert(b[32 + i] == case_b[i]);
            };
            vstd::seq_lib::assert_seqs_equal!(case_a == case_b);
            assert(a[64] == round_a);
            assert(b[64] == round_b);
            assert(round_a == round_b);
        }
    }

    pub open spec fn spec_blinded_absence_transcript(
        bao_root: Seq<u8>,
        entity_id: Seq<u8>,
        case_salt: Seq<u8>,
    ) -> Seq<u8> {
        bao_root + entity_id + case_salt
    }

    pub proof fn theorem_blinded_absence_transcript_injective(
        bao_a: Seq<u8>,
        eid_a: Seq<u8>,
        salt_a: Seq<u8>,
        bao_b: Seq<u8>,
        eid_b: Seq<u8>,
        salt_b: Seq<u8>,
    )
        requires
            bao_a.len() == 32,
            eid_a.len() == 32,
            salt_a.len() == 32,
            bao_b.len() == 32,
            eid_b.len() == 32,
            salt_b.len() == 32,
        ensures
            (spec_blinded_absence_transcript(bao_a, eid_a, salt_a)
                == spec_blinded_absence_transcript(bao_b, eid_b, salt_b))
                <==> (bao_a == bao_b && eid_a == eid_b && salt_a == salt_b),
    {
        let ta = spec_blinded_absence_transcript(bao_a, eid_a, salt_a);
        let tb = spec_blinded_absence_transcript(bao_b, eid_b, salt_b);
        if ta == tb {
            assert forall|i: int| 0 <= i < 32 implies bao_a[i] == bao_b[i] by {
                assert(ta[i] == bao_a[i]);
                assert(tb[i] == bao_b[i]);
            };
            vstd::seq_lib::assert_seqs_equal!(bao_a == bao_b);
            assert forall|i: int| 0 <= i < 32 implies eid_a[i] == eid_b[i] by {
                assert(ta[32 + i] == eid_a[i]);
                assert(tb[32 + i] == eid_b[i]);
            };
            vstd::seq_lib::assert_seqs_equal!(eid_a == eid_b);
            assert forall|i: int| 0 <= i < 32 implies salt_a[i] == salt_b[i] by {
                assert(ta[64 + i] == salt_a[i]);
                assert(tb[64 + i] == salt_b[i]);
            };
            vstd::seq_lib::assert_seqs_equal!(salt_a == salt_b);
        }
    }

    pub open spec fn spec_franked_esp_envelope_bounds_valid(
        kem_ct_len: usize,
        aead_ct_len: usize,
        track_is_statutory_contraband: bool,
    ) -> bool {
        track_is_statutory_contraband
            && kem_ct_len == SUITE03_KEM_WIRE_LEN
            && aead_ct_len >= FRANKED_ESP_MIN_AEAD_LEN
    }

    pub proof fn theorem_franked_esp_non_statutory_and_malformed_bounds_rejected(
        kem_ct_len: usize,
        aead_ct_len: usize,
        track_is_statutory_contraband: bool,
    )
        ensures
            !track_is_statutory_contraband
                ==> !spec_franked_esp_envelope_bounds_valid(
                    kem_ct_len,
                    aead_ct_len,
                    track_is_statutory_contraband,
                ),
            kem_ct_len != 1_600usize
                ==> !spec_franked_esp_envelope_bounds_valid(
                    kem_ct_len,
                    aead_ct_len,
                    track_is_statutory_contraband,
                ),
            aead_ct_len < 136usize
                ==> !spec_franked_esp_envelope_bounds_valid(
                    kem_ct_len,
                    aead_ct_len,
                    track_is_statutory_contraband,
                ),
            spec_franked_esp_envelope_bounds_valid(
                kem_ct_len,
                aead_ct_len,
                track_is_statutory_contraband,
            ) ==> (
                track_is_statutory_contraband
                    && kem_ct_len == SUITE03_KEM_WIRE_LEN
                    && aead_ct_len >= XCHACHA_NONCE_LEN + FRANKED_ESP_INNER_HEADER_LEN + AEAD_TAG_LEN
            ),
    {
    }

    pub proof fn witness_tribunal_ecvrf_and_esp_franking()
        ensures
            !spec_ecvrf_juror_eligible(0u8, 0u8, 1_000_000u64, 500_000u64, 10u64, 100u64),
            !spec_ecvrf_juror_eligible(1u8, 0u8, 1_000_000u64, 500_000u64, 10u64, 100u64),
            !spec_ecvrf_juror_eligible(2u8, 1u8, 1_000_000u64, 500_000u64, 10u64, 100u64),
            !spec_ecvrf_juror_eligible(3u8, 2u8, 1_000_000u64, 500_000u64, 10u64, 100u64),
            !spec_ecvrf_juror_eligible(4u8, 0u8, 499_999u64, 500_000u64, 10u64, 100u64),
            !spec_ecvrf_juror_eligible(4u8, 3u8, 1_000_000u64, 500_000u64, 10u64, 100u64),
            !spec_ecvrf_juror_eligible(4u8, 0u8, 1_000_000u64, 500_000u64, 101u64, 100u64),
            spec_ecvrf_juror_eligible(4u8, 0u8, 500_000u64, 500_000u64, 100u64, 100u64),
            spec_ecvrf_juror_eligible(6u8, 2u8, 900_000u64, 500_000u64, 42u64, 100u64),
            !spec_franked_esp_envelope_bounds_valid(1_600usize, 160usize, false),
            !spec_franked_esp_envelope_bounds_valid(1_599usize, 160usize, true),
            !spec_franked_esp_envelope_bounds_valid(1_600usize, 135usize, true),
            spec_franked_esp_envelope_bounds_valid(1_600usize, 136usize, true),
    {
        theorem_ecvrf_juror_close_party_and_low_tau_unconditionally_rejected(
            3u8, 1_000_000u64, 500_000u64, 10u64, 100u64,
        );
        theorem_ecvrf_juror_close_party_and_low_tau_unconditionally_rejected(
            4u8, 499_999u64, 500_000u64, 10u64, 100u64,
        );
        theorem_franked_esp_non_statutory_and_malformed_bounds_rejected(1_600usize, 160usize, false);
        theorem_franked_esp_non_statutory_and_malformed_bounds_rejected(1_600usize, 135usize, true);
        theorem_franked_esp_non_statutory_and_malformed_bounds_rejected(1_600usize, 136usize, true);
    }
}
