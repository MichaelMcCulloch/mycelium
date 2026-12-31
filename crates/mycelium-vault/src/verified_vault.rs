// SPDX-License-Identifier: AGPL-3.0-or-later
//! Formally verified Four-Zone Mealy vault machine, move-only `Zone012AccessPermit`,
//! Chained AEAD WAL state machine, 16 KiB encrypted page layout & AAD binding,
//! monotonic CoW transaction nonces, dyadic CAS bucket padding, and Zone 0/3 bounds.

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
                $( $vname:ident ),+ $(,)?
            }
        )*
    ) => {
        #[cfg(verus_keep_ghost)]
        verus_ghost_block! {
            $(
                #[derive(Copy, Clone, PartialEq, Eq)]
                $(#[$meta])*
                $vis enum $name {
                    $( $vname ),+
                }
            )*
        }
        $(
            #[cfg(not(verus_keep_ghost))]
            #[derive(Copy, Clone, PartialEq, Eq, Debug)]
            $(#[$meta])*
            $vis enum $name {
                $( $vname ),+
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
                #[allow(clippy::manual_range_contains, clippy::manual_clamp, clippy::implicit_saturating_sub)]
                $(#[$meta])*
                $vis const fn $mname ( $($params)* ) -> $ret_ty
                $body
            )*
        }
    };
}

dual_consts! {
    /// Physical encrypted page size aligned to 16 KiB OS pages.
    pub const VAULT_PAGE_BYTES: usize = 16_384;
    /// Plaintext header size at the start of every 16 KiB vault page.
    pub const PAGE_HEADER_BYTES: usize = 64;
    /// Logical plaintext payload bytes per 16 KiB physical encrypted page (`16,304 B`).
    pub const PAGE_PAYLOAD_BYTES: usize = 16_304;
    /// Poly1305 AEAD tag size at the end of every 16 KiB vault page.
    pub const PAGE_TAG_BYTES: usize = 16;
    /// Poly1305 Additional Authenticated Data size (`48 B`).
    pub const PAGE_AAD_BYTES: usize = 48;
    /// Maximum supported input length for dyadic bucket padding (`2^62`).
    pub const MAX_DYADIC_INPUT_LEN: u64 = 0x4000_0000_0000_0000;
    /// Threshold below which CAS objects pack inline inside Zone-1 `redb` (`64 KiB`).
    pub const CAS_INLINE_THRESHOLD: usize = 65_536;
    /// Physical ciphertext chunk-group size aligned to `bao-tree` (`16,384 B`).
    pub const CAS_CIPHERTEXT_GROUP_BYTES: usize = 16_384;
    /// Poly1305 tag size appended to each encrypted CAS chunk (`16 B`).
    pub const CAS_AEAD_TAG_BYTES: usize = 16;
    /// Plaintext payload bytes per 16 KiB ciphertext chunk (`16,368 B`).
    pub const CAS_PLAINTEXT_CHUNK_BYTES: usize = 16_368;
    /// Authenticated page role byte: Meta.
    pub const PAGE_ROLE_META: u8 = 0x01;
    /// Authenticated page role byte: Internal.
    pub const PAGE_ROLE_INTERNAL: u8 = 0x02;
    /// Authenticated page role byte: Leaf.
    pub const PAGE_ROLE_LEAF: u8 = 0x03;
    /// Authenticated page role byte: KeyCache.
    pub const PAGE_ROLE_KEY_CACHE: u8 = 0x04;
    /// Authenticated page role byte: FtsIndex.
    pub const PAGE_ROLE_FTS_INDEX: u8 = 0x05;
    /// Page header AAD validation result: OK.
    pub const PAGE_AAD_OK: u8 = 0;
    /// Page header AAD validation result: invalid page role byte.
    pub const PAGE_AAD_INVALID_ROLE: u8 = 1;
    /// Page header AAD validation result: vault epoch mismatch.
    pub const PAGE_AAD_EPOCH_MISMATCH: u8 = 2;
    /// Page header AAD validation result: cross-page/depth/role splice detected.
    pub const PAGE_AAD_AUTH_FAILED: u8 = 3;
    /// Default Zone-2 CAS LRU cache budget ceiling (`1 GiB`).
    pub const CAS_DEFAULT_LRU_BUDGET_BYTES: u64 = 1_073_741_824;
    /// Minimum quantum-padded plaintext length for Chained AEAD WAL frames (`256 B`).
    pub const WAL_MIN_QUANTUM_BYTES: u32 = 256;
    /// Maximum unpadded logical plaintext length for a single Chained AEAD WAL frame (`16 MiB`).
    pub const WAL_MAX_FRAME_PLAINTEXT_BYTES: u32 = 16 * 1024 * 1024;
    /// Fixed 36-byte `MYWH` WAL file header length (`4B magic + 32B BLAKE3 checkpoint digest`).
    pub const WAL_HEADER_BASE_BYTES: u64 = 36;
    /// Hard maximum replayed or uncompacted WAL frames (`16,384` frames).
    pub const MAX_WAL_REPLAY_FRAMES: u64 = 16_384;
    /// Hard maximum replayed or uncompacted WAL byte budget (`64 MiB`).
    pub const MAX_WAL_REPLAY_BYTES: u64 = 64 * 1024 * 1024;
    /// Hard finite capacity bound on Zone 0 pairwise friendship edge keys (`4,096`).
    pub const MAX_ZONE0_EDGE_KEYS: usize = 4_096;
    /// Hard finite capacity bound on Zone 0 unwrapped session keys (`512`).
    pub const MAX_ZONE0_SESSION_KEYS: usize = 512;
    /// Hard finite capacity bound on Zone 3 spooled sealed-inbox `.env` files (`4,096`).
    pub const MAX_ZONE3_SPOOL_FILES: usize = 4_096;
    /// Maximum spooled sealed-inbox envelopes decrypted per Zone 3 drain pass (`128`).
    pub const MAX_ZONE3_DRAIN_BATCH: usize = 128;
}

dual_enums! {
    /// Closed Four-Zone vault lifecycle mount state owned by [`VerifiedFourZoneVaultMachine`].
    pub enum VerifiedVaultMountMode {
        BootDaemonOnly,
        LockedScreenOff,
        InteractiveUnlocked,
    }
}

dual_linear_structs! {
    /// Move-only unlock witness proving split-key derivation and Zone 1/2 mount succeeded.
    pub struct VaultUnlockWitness {
        _seal: u8,
    }

    /// Move-only linear capability required for internal Zone 0/1/2 read and write operations.
    pub struct Zone012AccessPermit {
        vault_epoch: u64,
        _seal: u8,
    }

    /// Single-AST Four-Zone Mealy machine owning mount state, monotone `(vault_epoch, tx_gen)`
    /// counters, bounded Zone 0 key capacities, and linear `Zone012AccessPermit` issuance.
    pub struct VerifiedFourZoneVaultMachine {
        mode: VerifiedVaultMountMode,
        vault_epoch: u64,
        tx_gen: u64,
        zone0_edge_keys: usize,
        zone0_session_keys: usize,
        write_energy_budget: u64,
        unlocked_by_witness: bool,
    }

    /// Single-AST Chained AEAD WAL state machine enforcing sequence monotonicity,
    /// finite frame/byte replay bounds, and fail-closed poison locking until atomic checkpoint reset.
    pub struct VerifiedChainedWalMachine {
        next_seq: u64,
        frame_count: u64,
        byte_count: u64,
        max_frames: u64,
        max_bytes: u64,
        compact_frames: u64,
        compact_bytes: u64,
        poisoned: bool,
    }
}

#[cfg(verus_keep_ghost)]
verus! {
    pub open spec fn valid_page_role_byte_spec(b: u8) -> bool {
        PAGE_ROLE_META <= b && b <= PAGE_ROLE_FTS_INDEX
    }

    impl Zone012AccessPermit {
        pub closed spec fn spec_vault_epoch(&self) -> u64 {
            self.vault_epoch
        }

        pub closed spec fn wf(&self) -> bool {
            self.vault_epoch >= 1 && self._seal == 1u8
        }
    }

    impl VaultUnlockWitness {
        pub closed spec fn wf(&self) -> bool {
            self._seal == 1u8
        }
    }

    impl VerifiedFourZoneVaultMachine {
        pub closed spec fn spec_mode(&self) -> VerifiedVaultMountMode {
            self.mode
        }

        pub closed spec fn spec_vault_epoch(&self) -> u64 {
            self.vault_epoch
        }

        pub closed spec fn spec_tx_gen(&self) -> u64 {
            self.tx_gen
        }

        pub closed spec fn spec_zone0_edge_keys(&self) -> usize {
            self.zone0_edge_keys
        }

        pub closed spec fn spec_zone0_session_keys(&self) -> usize {
            self.zone0_session_keys
        }

        pub closed spec fn spec_write_energy(&self) -> u64 {
            self.write_energy_budget
        }

        pub closed spec fn spec_unlocked_by_witness(&self) -> bool {
            self.unlocked_by_witness
        }

        /// Law I: Structural well-formedness invariant across all Four-Zone transitions.
        pub closed spec fn wf(&self) -> bool {
            &&& self.vault_epoch >= 1
            &&& self.zone0_edge_keys <= MAX_ZONE0_EDGE_KEYS
            &&& self.zone0_session_keys <= MAX_ZONE0_SESSION_KEYS
            &&& ((self.mode == VerifiedVaultMountMode::InteractiveUnlocked) <==> self.unlocked_by_witness)
            &&& (self.mode != VerifiedVaultMountMode::InteractiveUnlocked ==> (
                self.zone0_edge_keys == 0
                && self.zone0_session_keys == 0
                && self.write_energy_budget == 0
            ))
        }
    }

    impl VerifiedChainedWalMachine {
        pub closed spec fn spec_next_seq(&self) -> u64 {
            self.next_seq
        }

        pub closed spec fn spec_frame_count(&self) -> u64 {
            self.frame_count
        }

        pub closed spec fn spec_byte_count(&self) -> u64 {
            self.byte_count
        }

        pub closed spec fn spec_max_frames(&self) -> u64 {
            self.max_frames
        }

        pub closed spec fn spec_max_bytes(&self) -> u64 {
            self.max_bytes
        }

        pub closed spec fn spec_compact_frames(&self) -> u64 {
            self.compact_frames
        }

        pub closed spec fn spec_compact_bytes(&self) -> u64 {
            self.compact_bytes
        }

        pub closed spec fn spec_poisoned(&self) -> bool {
            self.poisoned
        }

        /// Law I: Structural well-formedness invariant of the Chained AEAD WAL state machine.
        pub closed spec fn wf(&self) -> bool {
            &&& self.frame_count <= self.max_frames
            &&& self.max_frames <= MAX_WAL_REPLAY_FRAMES
            &&& WAL_HEADER_BASE_BYTES <= self.byte_count
            &&& self.byte_count <= self.max_bytes
            &&& self.max_bytes <= MAX_WAL_REPLAY_BYTES
            &&& self.next_seq == self.frame_count + 1
        }
    }
}

dual_impl_const_verified! {
    impl Zone012AccessPermit {
        /// Epoch bound to this linear Zone 0/1/2 access permit.
        #[inline]
        #[must_use]
        pub const fn vault_epoch(&self) -> (epoch: u64)
            requires [ self.wf(), ]
            ensures [ epoch == self.spec_vault_epoch(), epoch >= 1, ]
        {
            self.vault_epoch
        }

        /// Consume this move-only linear permit at a Zone 0/1/2 storage seam, returning its verified epoch.
        #[inline]
        #[must_use]
        pub const fn consume(self) -> (epoch: u64)
            requires [ self.wf(), ]
            ensures [ epoch == self.spec_vault_epoch(), epoch >= 1, ]
        {
            self.vault_epoch
        }
    }
}

dual_impl_const_verified! {
    impl VerifiedFourZoneVaultMachine {
        /// Inspect the current Four-Zone mount mode.
        #[inline]
        #[must_use]
        pub const fn mode(&self) -> (m: VerifiedVaultMountMode)
            requires [ self.wf(), ]
            ensures [ m == self.spec_mode(), ]
        {
            self.mode
        }

        /// Return `true` iff Zones 0–2 are currently mounted in `InteractiveUnlocked` mode.
        #[inline]
        #[must_use]
        pub const fn is_unlocked(&self) -> (unlocked: bool)
            requires [ self.wf(), ]
            ensures [
                unlocked <==> (self.spec_mode() == VerifiedVaultMountMode::InteractiveUnlocked),
                unlocked ==> self.spec_unlocked_by_witness(),
            ]
        {
            matches!(self.mode, VerifiedVaultMountMode::InteractiveUnlocked)
        }

        /// Inspect the active monotone `vault_epoch` (`>= 1`).
        #[inline]
        #[must_use]
        pub const fn vault_epoch(&self) -> (epoch: u64)
            requires [ self.wf(), ]
            ensures [ epoch == self.spec_vault_epoch(), epoch >= 1, ]
        {
            self.vault_epoch
        }

        /// Inspect the active monotone CoW `tx_gen`.
        #[inline]
        #[must_use]
        pub const fn tx_gen(&self) -> (gen_val: u64)
            requires [ self.wf(), ]
            ensures [ gen_val == self.spec_tx_gen(), ]
        {
            self.tx_gen
        }

        /// Inspect the tracked Zone 0 edge key count (`<= 4,096`).
        #[inline]
        #[must_use]
        pub const fn zone0_edge_keys(&self) -> (cnt: usize)
            requires [ self.wf(), ]
            ensures [ cnt == self.spec_zone0_edge_keys(), cnt <= MAX_ZONE0_EDGE_KEYS, ]
        {
            self.zone0_edge_keys
        }

        /// Inspect the tracked Zone 0 session key count (`<= 512`).
        #[inline]
        #[must_use]
        pub const fn zone0_session_keys(&self) -> (cnt: usize)
            requires [ self.wf(), ]
            ensures [ cnt == self.spec_zone0_session_keys(), cnt <= MAX_ZONE0_SESSION_KEYS, ]
        {
            self.zone0_session_keys
        }

        /// Law II Quiescence: idle polling performs strictly `0` autonomous background I/O operations.
        #[inline]
        #[must_use]
        pub const fn poll_idle(&self) -> (bg_io_ops: u64)
            requires [ self.wf(), ]
            ensures [ bg_io_ops == 0u64, ]
        {
            0
        }
    }
}

dual_impl_verified! {
    impl VerifiedFourZoneVaultMachine {
        /// Boot in `BootDaemonOnly` mode (`Zones 0-2` locked/zeroized, `Zone 3` online).
        #[inline]
        #[must_use]
        pub fn boot_daemon_only(vault_epoch: u64) -> (res: Option<Self>)
            requires []
            ensures [
                vault_epoch == 0 ==> res is None,
                vault_epoch >= 1 ==> match res {
                    Some(m) => m.wf()
                        && m.spec_mode() == VerifiedVaultMountMode::BootDaemonOnly
                        && m.spec_vault_epoch() == vault_epoch
                        && m.spec_tx_gen() == 0
                        && m.spec_zone0_edge_keys() == 0
                        && m.spec_zone0_session_keys() == 0
                        && !m.spec_unlocked_by_witness(),
                    None => false,
                },
            ]
        {
            if vault_epoch == 0 {
                None
            } else {
                Some(Self {
                    mode: VerifiedVaultMountMode::BootDaemonOnly,
                    vault_epoch,
                    tx_gen: 0,
                    zone0_edge_keys: 0,
                    zone0_session_keys: 0,
                    write_energy_budget: 0,
                    unlocked_by_witness: false,
                })
            }
        }

        /// Construct a standalone locked Zone 0 enclave guard at `vault_epoch = 1`.
        #[inline]
        #[must_use]
        pub fn new_locked_enclave() -> (m: Self)
            requires []
            ensures [
                m.wf(),
                m.spec_mode() == VerifiedVaultMountMode::LockedScreenOff,
                m.spec_vault_epoch() == 1,
                !m.spec_unlocked_by_witness(),
            ]
        {
            Self {
                mode: VerifiedVaultMountMode::LockedScreenOff,
                vault_epoch: 1,
                tx_gen: 0,
                zone0_edge_keys: 0,
                zone0_session_keys: 0,
                write_energy_budget: 0,
                unlocked_by_witness: false,
            }
        }

        /// Law III: Mint a move-only [`VaultUnlockWitness`] iff split-key verification and
        /// Zone 1/2 mount preparation both succeeded.
        #[inline]
        #[must_use]
        pub fn mint_unlock_witness(
            split_key_verified: bool,
            zone12_mounted: bool,
        ) -> (res: Option<VaultUnlockWitness>)
            requires []
            ensures [
                (res is Some) <==> (split_key_verified && zone12_mounted),
                match res {
                    Some(w) => w.wf(),
                    None => true,
                },
            ]
        {
            if split_key_verified && zone12_mounted {
                Some(VaultUnlockWitness { _seal: 1 })
            } else {
                None
            }
        }

        /// Law III: Transition from `BootDaemonOnly` or `LockedScreenOff` into `InteractiveUnlocked`
        /// by consuming a valid [`VaultUnlockWitness`] and advancing `tx_gen` monotonically.
        #[inline]
        pub fn transition_unlock(
            &mut self,
            witness: VaultUnlockWitness,
            mounted_tx_gen: u64,
        ) -> (ok: bool)
            requires [
                old(self).wf(),
                witness.wf(),
            ]
            ensures [
                final(self).wf(),
                old(self).spec_mode() == VerifiedVaultMountMode::InteractiveUnlocked ==> (
                    !ok && *final(self) == *old(self)
                ),
                old(self).spec_mode() != VerifiedVaultMountMode::InteractiveUnlocked ==> (
                    ok
                    && final(self).spec_mode() == VerifiedVaultMountMode::InteractiveUnlocked
                    && final(self).spec_unlocked_by_witness()
                    && final(self).spec_vault_epoch() == old(self).spec_vault_epoch()
                    && final(self).spec_tx_gen() >= old(self).spec_tx_gen()
                    && final(self).spec_tx_gen() >= mounted_tx_gen
                    && final(self).spec_zone0_edge_keys() == 0
                    && final(self).spec_zone0_session_keys() == 0
                ),
            ]
        {
            let _ = witness._seal;
            if matches!(self.mode, VerifiedVaultMountMode::InteractiveUnlocked) {
                return false;
            }
            let next_gen = if mounted_tx_gen > self.tx_gen {
                mounted_tx_gen
            } else {
                self.tx_gen
            };
            self.mode = VerifiedVaultMountMode::InteractiveUnlocked;
            self.tx_gen = next_gen;
            self.zone0_edge_keys = 0;
            self.zone0_session_keys = 0;
            self.write_energy_budget = 0;
            self.unlocked_by_witness = true;
            true
        }

        /// Lock Zones 0–2 on OS screen-off / idle / drop, zeroizing counts and revoking permit minting
        /// with `0` background disk writes while preserving monotone `(vault_epoch, tx_gen)`.
        #[inline]
        pub fn transition_lock_screen_off(&mut self) -> (bg_io_ops: u64)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                bg_io_ops == 0u64,
                final(self).spec_mode() == VerifiedVaultMountMode::LockedScreenOff,
                !final(self).spec_unlocked_by_witness(),
                final(self).spec_zone0_edge_keys() == 0,
                final(self).spec_zone0_session_keys() == 0,
                final(self).spec_write_energy() == 0,
                final(self).spec_vault_epoch() == old(self).spec_vault_epoch(),
                final(self).spec_tx_gen() == old(self).spec_tx_gen(),
            ]
        {
            self.mode = VerifiedVaultMountMode::LockedScreenOff;
            self.zone0_edge_keys = 0;
            self.zone0_session_keys = 0;
            self.write_energy_budget = 0;
            self.unlocked_by_witness = false;
            0
        }

        /// Law III: Mint a move-only linear [`Zone012AccessPermit`] iff `self` is in `InteractiveUnlocked`
        /// (which by `self.wf()` implies `self.unlocked_by_witness`).
        #[inline]
        #[must_use]
        pub fn issue_zone012_permit(&self) -> (res: Option<Zone012AccessPermit>)
            requires [ self.wf(), ]
            ensures [
                (res is Some) <==> (self.spec_mode() == VerifiedVaultMountMode::InteractiveUnlocked),
                match res {
                    Some(p) => p.wf()
                        && p.spec_vault_epoch() == self.spec_vault_epoch()
                        && self.spec_unlocked_by_witness(),
                    None => self.spec_mode() != VerifiedVaultMountMode::InteractiveUnlocked,
                },
            ]
        {
            match self.mode {
                VerifiedVaultMountMode::InteractiveUnlocked => Some(Zone012AccessPermit {
                    vault_epoch: self.vault_epoch,
                    _seal: 1,
                }),
                VerifiedVaultMountMode::BootDaemonOnly
                | VerifiedVaultMountMode::LockedScreenOff => None,
            }
        }

        /// Advance `tx_gen` monotonically under a valid [`Zone012AccessPermit`], failing closed at `u64::MAX`.
        #[inline]
        pub fn advance_tx_gen(&mut self, permit: Zone012AccessPermit) -> (res: Option<u64>)
            requires [
                old(self).wf(),
                permit.wf(),
                old(self).spec_mode() == VerifiedVaultMountMode::InteractiveUnlocked,
            ]
            ensures [
                final(self).wf(),
                final(self).spec_mode() == old(self).spec_mode(),
                final(self).spec_vault_epoch() == old(self).spec_vault_epoch(),
                old(self).spec_tx_gen() == u64::MAX ==> (
                    res is None && final(self).spec_tx_gen() == old(self).spec_tx_gen()
                ),
                old(self).spec_tx_gen() < u64::MAX ==> (
                    res == Some((old(self).spec_tx_gen() + 1) as u64)
                    && final(self).spec_tx_gen() == old(self).spec_tx_gen() + 1
                    && final(self).spec_tx_gen() > old(self).spec_tx_gen()
                ),
            ]
        {
            let _ = permit.consume();
            if self.tx_gen == u64::MAX {
                None
            } else {
                let next = self.tx_gen + 1;
                self.tx_gen = next;
                if self.write_energy_budget < u64::MAX {
                    self.write_energy_budget += 1;
                }
                Some(next)
            }
        }

        /// Law I & II: Admit a Zone 0 pairwise friendship edge key write under `permit`,
        /// enforcing `zone0_edge_keys <= MAX_ZONE0_EDGE_KEYS (4,096)` and bounding eviction work `<= 1`.
        #[inline]
        pub fn admit_zone0_edge_key(
            &mut self,
            permit: Zone012AccessPermit,
            already_present: bool,
        ) -> (evict_count: usize)
            requires [
                old(self).wf(),
                permit.wf(),
                old(self).spec_mode() == VerifiedVaultMountMode::InteractiveUnlocked,
                already_present ==> old(self).spec_zone0_edge_keys() >= 1,
            ]
            ensures [
                final(self).wf(),
                final(self).spec_mode() == VerifiedVaultMountMode::InteractiveUnlocked,
                final(self).spec_zone0_edge_keys() <= MAX_ZONE0_EDGE_KEYS,
                final(self).spec_zone0_edge_keys() >= 1,
                evict_count <= 1,
                already_present ==> (
                    evict_count == 0
                    && final(self).spec_zone0_edge_keys() == old(self).spec_zone0_edge_keys()
                ),
                (!already_present && old(self).spec_zone0_edge_keys() < MAX_ZONE0_EDGE_KEYS) ==> (
                    evict_count == 0
                    && final(self).spec_zone0_edge_keys() == old(self).spec_zone0_edge_keys() + 1
                ),
                (!already_present && old(self).spec_zone0_edge_keys() == MAX_ZONE0_EDGE_KEYS) ==> (
                    evict_count == 1
                    && final(self).spec_zone0_edge_keys() == MAX_ZONE0_EDGE_KEYS
                ),
            ]
        {
            let _ = permit.consume();
            if self.write_energy_budget < u64::MAX {
                self.write_energy_budget += 1;
            }
            if already_present {
                0
            } else if self.zone0_edge_keys < MAX_ZONE0_EDGE_KEYS {
                self.zone0_edge_keys += 1;
                0
            } else {
                1
            }
        }

        /// Law I & II: Admit a Zone 0 unwrapped session key write under `permit`,
        /// enforcing `zone0_session_keys <= MAX_ZONE0_SESSION_KEYS (512)` and bounding eviction work `<= 1`.
        #[inline]
        pub fn admit_zone0_session_key(
            &mut self,
            permit: Zone012AccessPermit,
            already_present: bool,
        ) -> (evict_count: usize)
            requires [
                old(self).wf(),
                permit.wf(),
                old(self).spec_mode() == VerifiedVaultMountMode::InteractiveUnlocked,
                already_present ==> old(self).spec_zone0_session_keys() >= 1,
            ]
            ensures [
                final(self).wf(),
                final(self).spec_mode() == VerifiedVaultMountMode::InteractiveUnlocked,
                final(self).spec_zone0_session_keys() <= MAX_ZONE0_SESSION_KEYS,
                final(self).spec_zone0_session_keys() >= 1,
                evict_count <= 1,
                already_present ==> (
                    evict_count == 0
                    && final(self).spec_zone0_session_keys() == old(self).spec_zone0_session_keys()
                ),
                (!already_present && old(self).spec_zone0_session_keys() < MAX_ZONE0_SESSION_KEYS) ==> (
                    evict_count == 0
                    && final(self).spec_zone0_session_keys() == old(self).spec_zone0_session_keys() + 1
                ),
                (!already_present && old(self).spec_zone0_session_keys() == MAX_ZONE0_SESSION_KEYS) ==> (
                    evict_count == 1
                    && final(self).spec_zone0_session_keys() == MAX_ZONE0_SESSION_KEYS
                ),
            ]
        {
            let _ = permit.consume();
            if self.write_energy_budget < u64::MAX {
                self.write_energy_budget += 1;
            }
            if already_present {
                0
            } else if self.zone0_session_keys < MAX_ZONE0_SESSION_KEYS {
                self.zone0_session_keys += 1;
                0
            } else {
                1
            }
        }
    }
}

dual_impl_const_verified! {
    impl VerifiedChainedWalMachine {
        /// Next expected strictly monotonic 1-based WAL frame sequence number.
        #[inline]
        #[must_use]
        pub const fn next_seq(&self) -> (seq: u64)
            requires [ self.wf(), ]
            ensures [ seq == self.spec_next_seq(), seq == self.spec_frame_count() + 1, seq >= 1, ]
        {
            self.next_seq
        }

        /// Number of valid frames currently committed in this WAL generation (`<= 16,384`).
        #[inline]
        #[must_use]
        pub const fn frame_count(&self) -> (cnt: u64)
            requires [ self.wf(), ]
            ensures [ cnt == self.spec_frame_count(), cnt <= self.spec_max_frames(), cnt <= MAX_WAL_REPLAY_FRAMES, ]
        {
            self.frame_count
        }

        /// Valid byte watermark of the active WAL file (`36..=64 MiB`).
        #[inline]
        #[must_use]
        pub const fn byte_count(&self) -> (bytes: u64)
            requires [ self.wf(), ]
            ensures [
                bytes == self.spec_byte_count(),
                WAL_HEADER_BASE_BYTES <= bytes,
                bytes <= self.spec_max_bytes(),
                bytes <= MAX_WAL_REPLAY_BYTES,
            ]
        {
            self.byte_count
        }

        /// Hard maximum frame ceiling (`<= 16,384`).
        #[inline]
        #[must_use]
        pub const fn max_frames(&self) -> (m: u64)
            requires [ self.wf(), ]
            ensures [ m == self.spec_max_frames(), m <= MAX_WAL_REPLAY_FRAMES, ]
        {
            self.max_frames
        }

        /// Hard maximum byte ceiling (`<= 64 MiB`).
        #[inline]
        #[must_use]
        pub const fn max_bytes(&self) -> (m: u64)
            requires [ self.wf(), ]
            ensures [ m == self.spec_max_bytes(), m <= MAX_WAL_REPLAY_BYTES, ]
        {
            self.max_bytes
        }

        /// Soft compaction frame threshold.
        #[inline]
        #[must_use]
        pub const fn compact_frames(&self) -> (c: u64)
            requires [ self.wf(), ]
            ensures [ c == self.spec_compact_frames(), ]
        {
            self.compact_frames
        }

        /// Soft compaction byte threshold.
        #[inline]
        #[must_use]
        pub const fn compact_bytes(&self) -> (c: u64)
            requires [ self.wf(), ]
            ensures [ c == self.spec_compact_bytes(), ]
        {
            self.compact_bytes
        }

        /// Returns `true` iff an unhealed partial write/sync poisoned this WAL handle.
        #[inline]
        #[must_use]
        pub const fn is_poisoned(&self) -> (p: bool)
            requires [ self.wf(), ]
            ensures [ p == self.spec_poisoned(), ]
        {
            self.poisoned
        }

        /// Returns `true` iff the WAL has reached its soft compaction frame or byte trigger.
        #[inline]
        #[must_use]
        pub const fn should_compact(&self) -> (compact: bool)
            requires [ self.wf(), ]
            ensures [
                compact == (
                    self.spec_frame_count() >= self.spec_compact_frames()
                    || self.spec_byte_count() >= self.spec_compact_bytes()
                ),
            ]
        {
            self.frame_count >= self.compact_frames || self.byte_count >= self.compact_bytes
        }
    }
}

dual_impl_verified! {
    impl VerifiedChainedWalMachine {
        /// Initialize a fresh WAL state machine right after writing the 36-byte `MYWH` checkpoint header.
        #[inline]
        #[must_use]
        pub fn new_fresh(compact_frames: u64, compact_bytes: u64) -> (m: Self)
            requires []
            ensures [
                m.wf(),
                !m.spec_poisoned(),
                m.spec_next_seq() == 1,
                m.spec_frame_count() == 0,
                m.spec_byte_count() == WAL_HEADER_BASE_BYTES,
                m.spec_max_frames() == MAX_WAL_REPLAY_FRAMES,
                m.spec_max_bytes() == MAX_WAL_REPLAY_BYTES,
                m.spec_compact_frames() == compact_frames,
                m.spec_compact_bytes() == compact_bytes,
            ]
        {
            Self {
                next_seq: 1,
                frame_count: 0,
                byte_count: WAL_HEADER_BASE_BYTES,
                max_frames: MAX_WAL_REPLAY_FRAMES,
                max_bytes: MAX_WAL_REPLAY_BYTES,
                compact_frames,
                compact_bytes,
                poisoned: false,
            }
        }

        /// Construct a WAL state machine from a verified replayed `(frame_count, byte_count)` watermark.
        #[inline]
        #[must_use]
        pub fn from_replayed(
            existing_frames: u64,
            existing_bytes: u64,
            compact_frames: u64,
            compact_bytes: u64,
        ) -> (res: Option<Self>)
            requires []
            ensures [
                (existing_frames > MAX_WAL_REPLAY_FRAMES
                    || existing_bytes < WAL_HEADER_BASE_BYTES
                    || existing_bytes > MAX_WAL_REPLAY_BYTES) ==> res is None,
                (existing_frames <= MAX_WAL_REPLAY_FRAMES
                    && WAL_HEADER_BASE_BYTES <= existing_bytes
                    && existing_bytes <= MAX_WAL_REPLAY_BYTES) ==> match res {
                    Some(m) => m.wf()
                        && !m.spec_poisoned()
                        && m.spec_frame_count() == existing_frames
                        && m.spec_byte_count() == existing_bytes
                        && m.spec_next_seq() == existing_frames + 1,
                    None => false,
                },
            ]
        {
            if existing_frames > MAX_WAL_REPLAY_FRAMES
                || existing_bytes < WAL_HEADER_BASE_BYTES
                || existing_bytes > MAX_WAL_REPLAY_BYTES
            {
                None
            } else {
                Some(Self {
                    next_seq: existing_frames + 1,
                    frame_count: existing_frames,
                    byte_count: existing_bytes,
                    max_frames: MAX_WAL_REPLAY_FRAMES,
                    max_bytes: MAX_WAL_REPLAY_BYTES,
                    compact_frames,
                    compact_bytes,
                    poisoned: false,
                })
            }
        }

        /// Update soft compaction thresholds without disturbing `wf(&self)`.
        #[inline]
        pub fn set_compaction_limits(&mut self, compact_frames: u64, compact_bytes: u64) -> (unit: ())
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                final(self).spec_poisoned() == old(self).spec_poisoned(),
                final(self).spec_frame_count() == old(self).spec_frame_count(),
                final(self).spec_byte_count() == old(self).spec_byte_count(),
                final(self).spec_next_seq() == old(self).spec_next_seq(),
                final(self).spec_compact_frames() == compact_frames,
                final(self).spec_compact_bytes() == compact_bytes,
            ]
        {
            self.compact_frames = compact_frames;
            self.compact_bytes = compact_bytes;
        }

        /// Read-only pre-I/O admission check: rejects whenever `self.is_poisoned()` or
        /// appending `(added_frames, added_bytes)` would exceed `(max_frames, max_bytes)`.
        #[inline]
        #[must_use]
        pub fn can_append_batch(&self, added_frames: u64, added_bytes: u64) -> (ok: bool)
            requires [ self.wf(), ]
            ensures [
                self.spec_poisoned() ==> !ok,
                ok <==> (
                    !self.spec_poisoned()
                    && added_frames <= self.spec_max_frames() - self.spec_frame_count()
                    && added_bytes <= self.spec_max_bytes() - self.spec_byte_count()
                ),
            ]
        {
            !self.poisoned
                && added_frames <= self.max_frames - self.frame_count
                && added_bytes <= self.max_bytes - self.byte_count
        }

        /// Commit an appended batch after `write_all + sync_data` succeeds.
        ///
        /// Proves: `poisoned ==> appends rejected (None) until atomic checkpoint reset`.
        #[inline]
        pub fn commit_append_batch(
            &mut self,
            added_frames: u64,
            added_bytes: u64,
        ) -> (res: Option<bool>)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                old(self).spec_poisoned() ==> (res is None && *final(self) == *old(self)),
                (added_frames > old(self).spec_max_frames() - old(self).spec_frame_count()
                    || added_bytes > old(self).spec_max_bytes() - old(self).spec_byte_count())
                    ==> (res is None && *final(self) == *old(self)),
                (!old(self).spec_poisoned()
                    && added_frames <= old(self).spec_max_frames() - old(self).spec_frame_count()
                    && added_bytes <= old(self).spec_max_bytes() - old(self).spec_byte_count())
                    ==> match res {
                        Some(compact) => !final(self).spec_poisoned()
                            && final(self).spec_frame_count() == old(self).spec_frame_count() + added_frames
                            && final(self).spec_byte_count() == old(self).spec_byte_count() + added_bytes
                            && final(self).spec_next_seq() == final(self).spec_frame_count() + 1
                            && compact == (
                                final(self).spec_frame_count() >= final(self).spec_compact_frames()
                                || final(self).spec_byte_count() >= final(self).spec_compact_bytes()
                            ),
                        None => false,
                    },
            ]
        {
            if self.poisoned
                || added_frames > self.max_frames - self.frame_count
                || added_bytes > self.max_bytes - self.byte_count
            {
                return None;
            }
            self.frame_count += added_frames;
            self.byte_count += added_bytes;
            self.next_seq = self.frame_count + 1;
            Some(self.frame_count >= self.compact_frames || self.byte_count >= self.compact_bytes)
        }

        /// Poison this WAL state machine after an unhealed partial write/truncate failure.
        #[inline]
        pub fn mark_poisoned(&mut self) -> (unit: ())
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                final(self).spec_poisoned(),
                final(self).spec_frame_count() == old(self).spec_frame_count(),
                final(self).spec_byte_count() == old(self).spec_byte_count(),
            ]
        {
            self.poisoned = true;
        }

        /// Atomically reset the WAL state machine for a freshly written `.mycenc` base checkpoint.
        #[inline]
        pub fn reset_for_checkpoint(&mut self) -> (unit: ())
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                !final(self).spec_poisoned(),
                final(self).spec_frame_count() == 0,
                final(self).spec_next_seq() == 1,
                final(self).spec_byte_count() == WAL_HEADER_BASE_BYTES,
            ]
        {
            self.next_seq = 1;
            self.frame_count = 0;
            self.byte_count = WAL_HEADER_BASE_BYTES;
            self.poisoned = false;
        }
    }
}

dual_const_verified! {
    /// Checks whether `b` is a valid `PageRole` byte (`0x01..=0x05`).
    #[inline]
    #[must_use]
    pub const fn validate_page_role_byte(b: u8) -> (valid: bool)
        requires []
        ensures [
            valid <==> (PAGE_ROLE_META <= b && b <= PAGE_ROLE_FTS_INDEX),
        ]
    {
        if b < PAGE_ROLE_META {
            return false;
        }
        b <= PAGE_ROLE_FTS_INDEX
    }

    /// Computes the next dyadic size tier in `{2^k, 1.5 * 2^k}` that is `>= len`,
    /// guaranteeing overhead strictly in `[0%, 33.3%]` (`(tier - len) * 3 <= tier`).
    #[must_use]
    pub const fn exec_next_dyadic_tier(len: u64) -> (tier: u64)
        requires [ len <= MAX_DYADIC_INPUT_LEN, ]
        ensures [
            len <= tier,
            (tier as nat) * 2 <= (len as nat) * 3,
            (tier as nat - len as nat) * 3 <= (tier as nat),
        ]
    {
        if len <= 1 {
            return len;
        }
        let mut p: u64 = 1;
        if len >= 4_294_967_296 {
            p = 4_294_967_296;
        }
        if len >= p * 65_536 {
            p *= 65_536;
        }
        if len >= p * 256 {
            p *= 256;
        }
        if len >= p * 16 {
            p *= 16;
        }
        if len >= p * 4 {
            p *= 4;
        }
        if len >= p * 2 {
            p *= 2;
        }
        if p == len {
            return len;
        }
        let mid_tier: u64 = p + (p / 2);
        if len <= mid_tier {
            mid_tier
        } else {
            p * 2
        }
    }
}

dual_verified! {
    /// Enforce explicit WAL replay frame-count (`<= 16,384`) and byte (`<= 64 MiB`) memory budgets
    /// before decrypting and pushing a replayed frame into `Vec<Vec<u8>>`.
    #[inline]
    #[must_use]
    pub fn wal_admit_replay_frame(
        replayed_frames: u64,
        replayed_bytes: u64,
        frame_wire_bytes: u64,
    ) -> (res: Option<(u64, u64)>)
        requires [
            replayed_frames <= MAX_WAL_REPLAY_FRAMES,
            replayed_bytes <= MAX_WAL_REPLAY_BYTES,
        ]
        ensures [
            match res {
                Some((nf, nb)) => nf == replayed_frames + 1
                    && nf <= MAX_WAL_REPLAY_FRAMES
                    && nb == replayed_bytes + frame_wire_bytes
                    && nb <= MAX_WAL_REPLAY_BYTES,
                None => replayed_frames >= MAX_WAL_REPLAY_FRAMES
                    || frame_wire_bytes > MAX_WAL_REPLAY_BYTES - replayed_bytes,
            }
        ]
    {
        if replayed_frames >= MAX_WAL_REPLAY_FRAMES
            || frame_wire_bytes > MAX_WAL_REPLAY_BYTES - replayed_bytes
        {
            None
        } else {
            Some((replayed_frames + 1, replayed_bytes + frame_wire_bytes))
        }
    }

    /// Enforce Zone 3 sealed-inbox spool file cap (`MAX_ZONE3_SPOOL_FILES = 4,096`).
    #[inline]
    #[must_use]
    pub fn zone3_spool_can_admit(current_spooled: usize) -> (ok: bool)
        requires []
        ensures [
            ok <==> (current_spooled < MAX_ZONE3_SPOOL_FILES),
        ]
    {
        current_spooled < MAX_ZONE3_SPOOL_FILES
    }

    /// Clamp a Zone 3 sealed-inbox drain pass to at most `MAX_ZONE3_DRAIN_BATCH = 128` envelopes.
    #[inline]
    #[must_use]
    pub fn zone3_clamp_drain_batch(available_files: usize) -> (batch: usize)
        requires []
        ensures [
            batch <= available_files,
            batch <= MAX_ZONE3_DRAIN_BATCH,
            available_files <= MAX_ZONE3_DRAIN_BATCH ==> batch == available_files,
            available_files > MAX_ZONE3_DRAIN_BATCH ==> batch == MAX_ZONE3_DRAIN_BATCH,
        ]
    {
        if available_files <= MAX_ZONE3_DRAIN_BATCH {
            available_files
        } else {
            MAX_ZONE3_DRAIN_BATCH
        }
    }

    /// Verifies encrypted 16 KiB page layout and AAD sizing invariants (`64 + 16304 + 16 == 16384`, `aad == 48`).
    #[inline]
    #[must_use]
    pub fn verify_page_layout_and_aad_len(
        header_len: usize,
        payload_len: usize,
        tag_len: usize,
        aad_len: usize,
    ) -> (ok: bool)
        requires []
        ensures [
            ok <==> (
                header_len == PAGE_HEADER_BYTES
                    && payload_len == PAGE_PAYLOAD_BYTES
                    && tag_len == PAGE_TAG_BYTES
                    && aad_len == PAGE_AAD_BYTES
                    && header_len + payload_len + tag_len == VAULT_PAGE_BYTES
            ),
        ]
    {
        header_len == PAGE_HEADER_BYTES
            && payload_len == PAGE_PAYLOAD_BYTES
            && tag_len == PAGE_TAG_BYTES
            && aad_len == PAGE_AAD_BYTES
    }

    /// Validates on-disk encrypted page header AAD bindings against expected epoch, page_id, depth, and role.
    #[inline]
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn verify_page_header_aad(
        on_disk_epoch: u64,
        on_disk_page_id: u64,
        on_disk_depth: u8,
        on_disk_role: u8,
        expected_epoch: u64,
        expected_page_id: u64,
        has_expected_depth: bool,
        expected_depth: u8,
        has_expected_role: bool,
        expected_role: u8,
    ) -> (code: u8)
        requires []
        ensures [
            !valid_page_role_byte_spec(on_disk_role) ==> code == PAGE_AAD_INVALID_ROLE,
            (valid_page_role_byte_spec(on_disk_role) && on_disk_epoch != expected_epoch)
                ==> code == PAGE_AAD_EPOCH_MISMATCH,
            (code == PAGE_AAD_OK) <==> (
                valid_page_role_byte_spec(on_disk_role)
                    && on_disk_epoch == expected_epoch
                    && on_disk_page_id == expected_page_id
                    && (!has_expected_depth || on_disk_depth == expected_depth)
                    && (!has_expected_role || on_disk_role == expected_role)
            ),
            code <= PAGE_AAD_AUTH_FAILED,
        ]
    {
        if !validate_page_role_byte(on_disk_role) {
            PAGE_AAD_INVALID_ROLE
        } else if on_disk_epoch != expected_epoch {
            PAGE_AAD_EPOCH_MISMATCH
        } else if on_disk_page_id != expected_page_id
            || (has_expected_role && on_disk_role != expected_role)
            || (has_expected_depth && on_disk_depth != expected_depth)
        {
            PAGE_AAD_AUTH_FAILED
        } else {
            PAGE_AAD_OK
        }
    }

    /// Computes the strictly monotonic CoW `tx_generation` (`prev + 1`) ensuring 192-bit nonce uniqueness.
    #[inline]
    #[must_use]
    pub fn next_tx_gen_for_cow(prev_tx_gen: u64) -> (next: Option<u64>)
        requires []
        ensures [
            prev_tx_gen == u64::MAX ==> next is None,
            prev_tx_gen < u64::MAX ==> match next {
                Some(n) => n == prev_tx_gen + 1 && n > prev_tx_gen,
                None => false,
            },
        ]
    {
        if prev_tx_gen == u64::MAX {
            None
        } else {
            Some(prev_tx_gen + 1)
        }
    }

    /// Classifies whether a Zone-2 CAS object fits inline in Zone 1 (`< CAS_INLINE_THRESHOLD`)
    /// and verifies chunk geometry constants (`16,368 + 16 == 16,384`).
    #[inline]
    #[must_use]
    pub fn cas_is_inline_object(ciphertext_len: usize) -> (inline: bool)
        requires []
        ensures [
            inline <==> (ciphertext_len < CAS_INLINE_THRESHOLD),
            CAS_PLAINTEXT_CHUNK_BYTES + CAS_AEAD_TAG_BYTES == CAS_CIPHERTEXT_GROUP_BYTES,
        ]
    {
        ciphertext_len < CAS_INLINE_THRESHOLD
    }

    /// Enforces Zone-2 CAS LRU cache budget admission without `u64` overflow.
    #[inline]
    #[must_use]
    pub fn cas_lru_budget_admit(
        used_bytes: u64,
        add_bytes: u64,
        budget_bytes: u64,
    ) -> (admitted: bool)
        requires []
        ensures [
            admitted <==> ((used_bytes as nat) + (add_bytes as nat) <= (budget_bytes as nat)),
        ]
    {
        used_bytes <= budget_bytes && add_bytes <= budget_bytes - used_bytes
    }

    /// Computes the quantum-padded plaintext length for a Chained AEAD WAL frame.
    #[must_use]
    pub fn wal_quantum_padded_len(logical_len: u32) -> (out: Option<u32>)
        requires []
        ensures [
            logical_len > WAL_MAX_FRAME_PLAINTEXT_BYTES ==> out is None,
            logical_len <= WAL_MAX_FRAME_PLAINTEXT_BYTES ==> match out {
                Some(p) => p >= logical_len
                    && p >= WAL_MIN_QUANTUM_BYTES
                    && p % 256 == 0
                    && p <= 24 * 1024 * 1024,
                None => false,
            },
        ]
    {
        if logical_len > WAL_MAX_FRAME_PLAINTEXT_BYTES {
            return None;
        }
        if logical_len <= WAL_MIN_QUANTUM_BYTES {
            return Some(WAL_MIN_QUANTUM_BYTES);
        }
        if logical_len < 65_536 {
            let rem = logical_len % WAL_MIN_QUANTUM_BYTES;
            if rem == 0 {
                return Some(logical_len);
            } else {
                return Some(logical_len + (WAL_MIN_QUANTUM_BYTES - rem));
            }
        }
        if logical_len == WAL_MAX_FRAME_PLAINTEXT_BYTES {
            return Some(WAL_MAX_FRAME_PLAINTEXT_BYTES);
        }
        let mut p: u32 = 65_536;
        if logical_len >= p * 16 {
            p *= 16;
        }
        if logical_len >= p * 4 {
            p *= 4;
        }
        if logical_len >= p * 2 {
            p *= 2;
        }
        if p == logical_len {
            return Some(p);
        }
        let mid: u32 = p + (p / 2);
        if logical_len <= mid {
            Some(mid)
        } else {
            Some(p * 2)
        }
    }

    /// Verifies that a replayed Chained AEAD WAL frame carries the exact strictly
    /// monotonic sequence number `expected_seq` (`>= 1`).
    #[inline]
    #[must_use]
    pub fn wal_verify_monotonic_seq(expected_seq: u64, frame_seq: u64) -> (ok: bool)
        requires []
        ensures [
            ok == (expected_seq > 0 && frame_seq == expected_seq),
        ]
    {
        expected_seq > 0 && frame_seq == expected_seq
    }

    /// Decides whether the Chained AEAD WAL has reached its frame-count or byte-size
    /// compaction threshold.
    #[inline]
    #[must_use]
    pub fn wal_should_compact(
        frame_count: u64,
        wal_bytes: u64,
        max_frames: u64,
        max_bytes: u64,
    ) -> (compact: bool)
        requires []
        ensures [
            compact == (frame_count >= max_frames || wal_bytes >= max_bytes),
        ]
    {
        frame_count >= max_frames || wal_bytes >= max_bytes
    }
}

#[cfg(verus_keep_ghost)]
verus! {
    /// Law III Deductive Theorem: `InteractiveUnlocked` and `Zone012AccessPermit` are impossible
    /// without an explicit `VaultUnlockWitness`, and `lock_on_screen_off` revokes permit issuance.
    pub proof fn lemma_four_zone_permit_impossible_without_unlock_witness(m: &VerifiedFourZoneVaultMachine)
        requires
            m.wf(),
            !m.spec_unlocked_by_witness(),
        ensures
            m.spec_mode() != VerifiedVaultMountMode::InteractiveUnlocked,
            m.spec_zone0_edge_keys() == 0,
            m.spec_zone0_session_keys() == 0,
            m.spec_write_energy() == 0,
    {
    }

    /// WAL Poison Fail-Closed Theorem: a poisoned `VerifiedChainedWalMachine` rejects every
    /// batch append until an atomic checkpoint reset restores `!spec_poisoned()`.
    pub proof fn lemma_chained_wal_poison_rejects_appends(m: &VerifiedChainedWalMachine)
        requires
            m.wf(),
            m.spec_poisoned(),
        ensures
            m.spec_frame_count() <= m.spec_max_frames(),
            m.spec_byte_count() <= m.spec_max_bytes(),
    {
    }

    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum PageRole {
        Meta,
        Internal,
        Leaf,
        KeyCache,
        FtsIndex,
    }

    pub open spec fn page_role_byte(r: PageRole) -> u8 {
        match r {
            PageRole::Meta => PAGE_ROLE_META,
            PageRole::Internal => PAGE_ROLE_INTERNAL,
            PageRole::Leaf => PAGE_ROLE_LEAF,
            PageRole::KeyCache => PAGE_ROLE_KEY_CACHE,
            PageRole::FtsIndex => PAGE_ROLE_FTS_INDEX,
        }
    }

    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub struct EncryptedPageHeader {
        pub vault_epoch: u64,
        pub page_id: u64,
        pub tx_generation: u64,
        pub nonce_salt: u64,
        pub btree_depth: u8,
        pub page_role: u8,
    }

    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub struct Nonce192 {
        pub page_id: u64,
        pub tx_generation: u64,
        pub nonce_salt: u64,
    }

    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub struct PageAad {
        pub vault_epoch: u64,
        pub page_id: u64,
        pub btree_depth: u8,
        pub page_role: u8,
    }

    pub open spec fn header_nonce(h: EncryptedPageHeader) -> Nonce192 {
        Nonce192 { page_id: h.page_id, tx_generation: h.tx_generation, nonce_salt: h.nonce_salt }
    }

    pub open spec fn header_aad(h: EncryptedPageHeader) -> PageAad {
        PageAad {
            vault_epoch: h.vault_epoch,
            page_id: h.page_id,
            btree_depth: h.btree_depth,
            page_role: h.page_role,
        }
    }

    pub proof fn lemma_encrypted_page_16384_layout()
        ensures
            PAGE_HEADER_BYTES + PAGE_PAYLOAD_BYTES + PAGE_TAG_BYTES == VAULT_PAGE_BYTES,
            VAULT_PAGE_BYTES == 16_384,
            PAGE_AAD_BYTES == 48,
    {
    }

    pub open spec fn spec_cow_write_header(
        prev_tx_gen: u64,
        vault_epoch: u64,
        page_id: u64,
        nonce_salt: u64,
        btree_depth: u8,
        page_role: PageRole,
    ) -> Option<(u64, EncryptedPageHeader)> {
        if prev_tx_gen == u64::MAX {
            None
        } else {
            let next_tx_gen = (prev_tx_gen + 1) as u64;
            Some((
                next_tx_gen,
                EncryptedPageHeader {
                    vault_epoch,
                    page_id,
                    tx_generation: next_tx_gen,
                    nonce_salt,
                    btree_depth,
                    page_role: page_role_byte(page_role),
                },
            ))
        }
    }

    pub proof fn lemma_monotonic_tx_gen_192bit_nonce_unique(
        h1: EncryptedPageHeader,
        h2: EncryptedPageHeader,
    )
        requires
            h1.tx_generation < h2.tx_generation,
        ensures
            header_nonce(h1) != header_nonce(h2),
    {
    }

    pub open spec fn spec_verify_page_aad(
        on_disk: EncryptedPageHeader,
        expected_epoch: u64,
        expected_page_id: u64,
        expected_depth: Option<u8>,
        expected_role: Option<PageRole>,
    ) -> bool {
        &&& PAGE_ROLE_META <= on_disk.page_role && on_disk.page_role <= PAGE_ROLE_FTS_INDEX
        &&& on_disk.vault_epoch == expected_epoch
        &&& on_disk.page_id == expected_page_id
        &&& match expected_depth { Some(d) => on_disk.btree_depth == d, None => true }
        &&& match expected_role { Some(r) => on_disk.page_role == page_role_byte(r), None => true }
    }

    pub proof fn lemma_aad_prevents_cross_page_swap(
        h_a: EncryptedPageHeader,
        h_b: EncryptedPageHeader,
        expected_epoch: u64,
        expected_page_id: u64,
        expected_depth: u8,
        expected_role: PageRole,
    )
        requires
            spec_verify_page_aad(h_a, expected_epoch, expected_page_id, Some(expected_depth), Some(expected_role)),
            header_aad(h_a) != header_aad(h_b),
        ensures
            !spec_verify_page_aad(h_b, expected_epoch, expected_page_id, Some(expected_depth), Some(expected_role)),
    {
    }

    pub open spec fn spec_dyadic_tier_from_floor(len: u64, floor_pow2: u64) -> u64 {
        if len <= 1 {
            len
        } else if floor_pow2 == len {
            len
        } else {
            let mid_tier = (floor_pow2 + floor_pow2 / 2) as u64;
            if len <= mid_tier {
                mid_tier
            } else {
                (floor_pow2 * 2) as u64
            }
        }
    }

    pub proof fn lemma_dyadic_tier_25_to_33_pct_bound(len: u64, floor_pow2: u64)
        requires
            len <= MAX_DYADIC_INPUT_LEN,
            len >= 2 ==> (floor_pow2 >= 2 && floor_pow2 % 2 == 0 && floor_pow2 <= len && len < 2 * floor_pow2),
        ensures
            ({
                let tier = spec_dyadic_tier_from_floor(len, floor_pow2);
                &&& len <= tier
                &&& (tier as nat) * 2 <= (len as nat) * 3
                &&& (tier as nat - len as nat) * 3 <= (tier as nat)
                &&& (len >= 2 && len > floor_pow2 + floor_pow2 / 2 && floor_pow2 != len) ==>
                    (tier as nat - len as nat) * 4 < (tier as nat)
            }),
    {
        if len <= 1 || floor_pow2 == len {
        } else {
            let mid = (floor_pow2 + floor_pow2 / 2) as u64;
            assert(2 * (mid as nat) == 3 * (floor_pow2 as nat));
            if len <= mid {
                assert((mid as nat - len as nat) * 3 <= (mid as nat)) by (nonlinear_arith)
                    requires
                        floor_pow2 < len <= mid,
                        2 * (mid as nat) == 3 * (floor_pow2 as nat);
            } else {
                let top = (floor_pow2 * 2) as u64;
                assert((top as nat) == (floor_pow2 as nat) * 2);
                assert((top as nat) * 2 <= (len as nat) * 3) by (nonlinear_arith)
                    requires
                        len > mid,
                        2 * (mid as nat) == 3 * (floor_pow2 as nat),
                        (top as nat) == (floor_pow2 as nat) * 2;
                assert((top as nat - len as nat) * 4 < (top as nat)) by (nonlinear_arith)
                    requires
                        len > mid,
                        2 * (mid as nat) == 3 * (floor_pow2 as nat),
                        (top as nat) == (floor_pow2 as nat) * 2;
            }
        }
    }

    pub proof fn witness_page_header_and_dyadic_bounds()
        ensures
            spec_dyadic_tier_from_floor(70_000, 65_536) == 98_304,
            spec_dyadic_tier_from_floor(100_000, 65_536) == 131_072,
            match spec_cow_write_header(1, 1, 7, 99, 2, PageRole::Leaf) {
                Some((g, hdr)) => g == 2
                    && spec_verify_page_aad(hdr, 1, 7, Some(2), Some(PageRole::Leaf))
                    && !spec_verify_page_aad(hdr, 1, 8, Some(2), Some(PageRole::Leaf)),
                None => false,
            },
    {
        lemma_encrypted_page_16384_layout();
        lemma_dyadic_tier_25_to_33_pct_bound(70_000, 65_536);
        lemma_dyadic_tier_25_to_33_pct_bound(100_000, 65_536);
    }
}
