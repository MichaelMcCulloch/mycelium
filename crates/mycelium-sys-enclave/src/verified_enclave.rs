// SPDX-License-Identifier: AGPL-3.0-or-later
//! Single-AST formally verified OS enclave lease Mealy machine (`VerifiedEnclaveLeaseMachine`)
//! and move-only zeroize-before-munlock drop capability (`ZeroizedDropPermit`).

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

dual_consts! {
    /// Maximum allocation size permitted for a single `LockedBuffer` (16 MiB).
    pub const MAX_ENCLAVE_BYTES: usize = 16_777_216;
    /// Enclave capacity admission result: valid non-zero length within `MAX_ENCLAVE_BYTES`.
    pub const ENCLAVE_CAP_OK: u8 = 0;
    /// Enclave capacity rejection result: requested buffer length is zero.
    pub const ENCLAVE_CAP_ZERO_LENGTH: u8 = 1;
    /// Enclave capacity rejection result: requested buffer length exceeds `MAX_ENCLAVE_BYTES`.
    pub const ENCLAVE_CAP_EXCEEDS_MAX: u8 = 2;
    /// Linear lifecycle phase 0: `Allocated` (freshly zeroed pages, no secret material loaded yet).
    pub const ENCLAVE_PHASE_ALLOCATED: u8 = 0;
    /// Linear lifecycle phase 1: `SecretLoaded` (mutable secret region active in RAM).
    pub const ENCLAVE_PHASE_SECRET_LOADED: u8 = 1;
    /// Linear lifecycle phase 2: `ZeroizedReadyToDrop` (terminal zeroized state; drop permit emitted).
    pub const ENCLAVE_PHASE_ZEROIZED_READY_TO_DROP: u8 = 2;
}

dual_linear_structs! {
    /// Law III move-only linear capability proving an enclave buffer was wiped to all-zero
    /// prior to `munlock` / `VirtualUnlock` and deallocation.
    #[derive(Debug, PartialEq, Eq)]
    pub struct ZeroizedDropPermit {
        _seal: u8,
        was_mlocked: bool,
    }

    /// Single-AST private-field Sans-I/O Mealy machine governing the 3-phase linear enclave lifecycle
    /// (`Allocated -> SecretLoaded -> ZeroizedReadyToDrop`) over `1..=16 MiB`.
    #[derive(Debug, PartialEq, Eq)]
    pub struct VerifiedEnclaveLeaseMachine {
        capacity_bytes: usize,
        phase: u8,
        is_mlocked: bool,
        is_dontdump: bool,
        is_zeroized: bool,
    }
}

#[cfg(verus_keep_ghost)]
verus! {
    impl ZeroizedDropPermit {
        /// Law III capability authenticity invariant (unforgeable private `_seal == 1`).
        pub closed spec fn wf(&self) -> bool {
            self._seal == 1u8
        }

        /// Ghost observer for whether the backing buffer held an OS `mlock` prior to zeroization.
        pub closed spec fn spec_was_mlocked(&self) -> bool {
            self.was_mlocked
        }
    }

    impl VerifiedEnclaveLeaseMachine {
        /// Law II quiescent zero-autonomous-work potential (`potential == 0` in every state).
        pub closed spec fn spec_potential(&self) -> nat {
            0
        }

        /// Law I structural well-formedness invariant across the 3-phase linear lifecycle.
        pub closed spec fn wf(&self) -> bool {
            &&& 1 <= self.capacity_bytes
            &&& self.capacity_bytes <= MAX_ENCLAVE_BYTES
            &&& (self.phase == ENCLAVE_PHASE_ALLOCATED
                || self.phase == ENCLAVE_PHASE_SECRET_LOADED
                || self.phase == ENCLAVE_PHASE_ZEROIZED_READY_TO_DROP)
            &&& (self.phase == ENCLAVE_PHASE_ALLOCATED ==> self.is_zeroized)
            &&& (self.phase == ENCLAVE_PHASE_ZEROIZED_READY_TO_DROP
                ==> (self.is_zeroized && !self.is_mlocked))
            &&& self.spec_potential() == 0
        }

        /// Ghost observer for bounded buffer capacity (`1..=MAX_ENCLAVE_BYTES`).
        pub closed spec fn spec_capacity_bytes(&self) -> usize {
            self.capacity_bytes
        }

        /// Ghost observer for current lifecycle phase (`Allocated`, `SecretLoaded`, `ZeroizedReadyToDrop`).
        pub closed spec fn spec_phase(&self) -> u8 {
            self.phase
        }

        /// Ghost observer for OS memory lock posture (`mlock` / `VirtualLock`).
        pub closed spec fn spec_is_mlocked(&self) -> bool {
            self.is_mlocked
        }

        /// Ghost observer for core-dump exclusion posture (`MADV_DONTDUMP`).
        pub closed spec fn spec_is_dontdump(&self) -> bool {
            self.is_dontdump
        }

        /// Ghost observer for whether the buffer is known to hold all-zero bytes.
        pub closed spec fn spec_is_zeroized(&self) -> bool {
            self.is_zeroized
        }
    }
}

dual_impl_verified! {
    impl ZeroizedDropPermit {
        /// Consumes the move-only [`ZeroizedDropPermit`] by value to authorize OS `munlock`.
        #[inline]
        #[must_use]
        pub fn consume_for_munlock(self) -> (should_munlock: bool)
            requires [
                self.wf(),
            ]
            ensures [
                should_munlock == self.spec_was_mlocked(),
            ]
        {
            self._seal == 1u8 && self.was_mlocked
        }
    }
}

dual_impl_verified! {
    impl VerifiedEnclaveLeaseMachine {
        /// Classifies requested buffer capacity against `1..=MAX_ENCLAVE_BYTES` (`16 MiB`).
        #[inline]
        #[must_use]
        pub fn check_capacity_code(len: usize) -> (code: u8)
            requires []
            ensures [
                len == 0 ==> code == ENCLAVE_CAP_ZERO_LENGTH,
                len > MAX_ENCLAVE_BYTES ==> code == ENCLAVE_CAP_EXCEEDS_MAX,
                (1 <= len && len <= MAX_ENCLAVE_BYTES) ==> code == ENCLAVE_CAP_OK,
                (code == ENCLAVE_CAP_OK) <==> (1 <= len && len <= MAX_ENCLAVE_BYTES),
                code <= ENCLAVE_CAP_EXCEEDS_MAX,
            ]
        {
            if len == 0 {
                ENCLAVE_CAP_ZERO_LENGTH
            } else if len > MAX_ENCLAVE_BYTES {
                ENCLAVE_CAP_EXCEEDS_MAX
            } else {
                ENCLAVE_CAP_OK
            }
        }

        /// Admits a new enclave lease in phase `Allocated` (`ENCLAVE_PHASE_ALLOCATED`),
        /// enforcing `1..=MAX_ENCLAVE_BYTES` and strict-lock policy.
        #[inline]
        #[must_use]
        pub fn try_allocate(
            len: usize,
            strict: bool,
            os_mlock_ok: bool,
            os_dontdump_ok: bool,
        ) -> (res: Option<VerifiedEnclaveLeaseMachine>)
            requires []
            ensures [
                (len == 0 || len > MAX_ENCLAVE_BYTES) ==> res is None,
                (strict && !os_mlock_ok) ==> res is None,
                (1 <= len && len <= MAX_ENCLAVE_BYTES && (!strict || os_mlock_ok)) ==> match res {
                    Some(m) => {
                        &&& m.wf()
                        &&& m.spec_potential() == 0
                        &&& m.spec_capacity_bytes() == len
                        &&& m.spec_phase() == ENCLAVE_PHASE_ALLOCATED
                        &&& m.spec_is_mlocked() == os_mlock_ok
                        &&& m.spec_is_dontdump() == os_dontdump_ok
                        &&& m.spec_is_zeroized()
                    },
                    None => false,
                },
            ]
        {
            if Self::check_capacity_code(len) != ENCLAVE_CAP_OK || (strict && !os_mlock_ok) {
                None
            } else {
                Some(VerifiedEnclaveLeaseMachine {
                    capacity_bytes: len,
                    phase: ENCLAVE_PHASE_ALLOCATED,
                    is_mlocked: os_mlock_ok,
                    is_dontdump: os_dontdump_ok,
                    is_zeroized: true,
                })
            }
        }

        /// Returns the verified buffer capacity in bytes (`1..=MAX_ENCLAVE_BYTES`).
        #[inline]
        #[must_use]
        pub fn capacity_bytes(&self) -> (cap: usize)
            requires [ self.wf(), ]
            ensures [
                1 <= cap && cap <= MAX_ENCLAVE_BYTES,
                cap == self.spec_capacity_bytes(),
            ]
        {
            self.capacity_bytes
        }

        /// Returns the current lifecycle phase (`ENCLAVE_PHASE_*`).
        #[inline]
        #[must_use]
        pub fn phase(&self) -> (p: u8)
            requires [ self.wf(), ]
            ensures [
                p == self.spec_phase(),
                p <= ENCLAVE_PHASE_ZEROIZED_READY_TO_DROP,
            ]
        {
            self.phase
        }

        /// Returns the Law II autonomous background work potential (identically `0`).
        #[inline]
        #[must_use]
        pub fn potential(&self) -> (p: u32)
            requires [ self.wf(), ]
            ensures [
                p == 0u32,
                self.spec_potential() == 0,
            ]
        {
            0
        }

        /// Returns `true` iff the backing allocation is currently locked into physical RAM.
        #[inline]
        #[must_use]
        pub fn is_mlocked(&self) -> (locked: bool)
            requires [ self.wf(), ]
            ensures [
                locked == self.spec_is_mlocked(),
            ]
        {
            self.is_mlocked
        }

        /// Returns `true` iff core-dump exclusion (`MADV_DONTDUMP`) is active on the allocation.
        #[inline]
        #[must_use]
        pub fn is_dontdump(&self) -> (dd: bool)
            requires [ self.wf(), ]
            ensures [
                dd == self.spec_is_dontdump(),
            ]
        {
            self.is_dontdump
        }

        /// Returns `true` iff the enclave pages currently hold verified all-zero bytes.
        #[inline]
        #[must_use]
        pub fn is_zeroized(&self) -> (zeroed: bool)
            requires [ self.wf(), ]
            ensures [
                zeroed == self.spec_is_zeroized(),
            ]
        {
            self.is_zeroized
        }

        /// Upgrades a live (`!ZeroizedReadyToDrop`) lease to strict OS `mlock` posture.
        #[inline]
        #[must_use]
        pub fn upgrade_strict_mlock(&mut self, os_mlock_ok: bool) -> (locked: bool)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                final(self).spec_potential() == 0,
                final(self).spec_capacity_bytes() == old(self).spec_capacity_bytes(),
                final(self).spec_phase() == old(self).spec_phase(),
                old(self).spec_phase() == ENCLAVE_PHASE_ZEROIZED_READY_TO_DROP ==> !locked,
                old(self).spec_phase() != ENCLAVE_PHASE_ZEROIZED_READY_TO_DROP
                    ==> (locked <==> (old(self).spec_is_mlocked() || os_mlock_ok)),
                locked ==> final(self).spec_is_mlocked(),
            ]
        {
            if self.phase == ENCLAVE_PHASE_ZEROIZED_READY_TO_DROP {
                false
            } else if self.is_mlocked || os_mlock_ok {
                self.is_mlocked = true;
                true
            } else {
                false
            }
        }

        /// Transitions `Allocated -> SecretLoaded` (idempotent in `SecretLoaded`; rejected once
        /// `ZeroizedReadyToDrop`) whenever mutable access to the enclave bytes is granted.
        #[inline]
        pub fn mark_secret_loaded(&mut self) -> (admitted: bool)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                final(self).spec_potential() == 0,
                final(self).spec_capacity_bytes() == old(self).spec_capacity_bytes(),
                final(self).spec_is_mlocked() == old(self).spec_is_mlocked(),
                final(self).spec_is_dontdump() == old(self).spec_is_dontdump(),
                old(self).spec_phase() <= final(self).spec_phase(),
                old(self).spec_phase() == ENCLAVE_PHASE_ZEROIZED_READY_TO_DROP ==> (
                    !admitted && final(self).spec_phase() == ENCLAVE_PHASE_ZEROIZED_READY_TO_DROP
                ),
                old(self).spec_phase() != ENCLAVE_PHASE_ZEROIZED_READY_TO_DROP ==> (
                    admitted
                    && final(self).spec_phase() == ENCLAVE_PHASE_SECRET_LOADED
                    && !final(self).spec_is_zeroized()
                ),
            ]
        {
            if self.phase == ENCLAVE_PHASE_ZEROIZED_READY_TO_DROP {
                false
            } else {
                self.phase = ENCLAVE_PHASE_SECRET_LOADED;
                self.is_zeroized = false;
                true
            }
        }

        /// Verifies and commits a `from_slice_zeroizing` secret transfer: requires matching
        /// non-zero bounded length, wiped source slice, and live (`!ZeroizedReadyToDrop`) lease.
        #[inline]
        #[must_use]
        pub fn confirm_secret_loaded_from_zeroized_source(
            &mut self,
            src_len: usize,
            src_zeroized: bool,
        ) -> (ok: bool)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                final(self).spec_potential() == 0,
                final(self).spec_capacity_bytes() == old(self).spec_capacity_bytes(),
                final(self).spec_is_mlocked() == old(self).spec_is_mlocked(),
                final(self).spec_is_dontdump() == old(self).spec_is_dontdump(),
                old(self).spec_phase() <= final(self).spec_phase(),
                ok <==> (
                    old(self).spec_phase() != ENCLAVE_PHASE_ZEROIZED_READY_TO_DROP
                    && src_len == old(self).spec_capacity_bytes()
                    && src_zeroized
                ),
                ok ==> (
                    final(self).spec_phase() == ENCLAVE_PHASE_SECRET_LOADED
                    && !final(self).spec_is_zeroized()
                ),
                !ok ==> final(self).spec_phase() == old(self).spec_phase(),
            ]
        {
            if self.phase != ENCLAVE_PHASE_ZEROIZED_READY_TO_DROP
                && src_len == self.capacity_bytes
                && src_zeroized
            {
                self.phase = ENCLAVE_PHASE_SECRET_LOADED;
                self.is_zeroized = false;
                true
            } else {
                false
            }
        }

        /// Records an explicit in-place zeroization (`Zeroize::zeroize`) while the buffer remains live.
        #[inline]
        pub fn record_in_place_zeroize(&mut self) -> (zeroed: bool)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                final(self).spec_potential() == 0,
                final(self).spec_capacity_bytes() == old(self).spec_capacity_bytes(),
                final(self).spec_is_mlocked() == old(self).spec_is_mlocked(),
                final(self).spec_is_dontdump() == old(self).spec_is_dontdump(),
                final(self).spec_phase() == old(self).spec_phase(),
                final(self).spec_is_zeroized(),
                zeroed,
            ]
        {
            self.is_zeroized = true;
            true
        }

        /// Law III terminal transition (`{Allocated, SecretLoaded} -> ZeroizedReadyToDrop`):
        /// requires verified all-zero wipe (`wiped_all_zero == true`) and mints a single-fire
        /// move-only [`ZeroizedDropPermit`] authorizing OS `munlock`.
        #[inline]
        #[must_use]
        pub fn finalize_zeroized_for_drop(
            &mut self,
            wiped_all_zero: bool,
        ) -> (permit: Option<ZeroizedDropPermit>)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                final(self).spec_potential() == 0,
                final(self).spec_capacity_bytes() == old(self).spec_capacity_bytes(),
                final(self).spec_is_dontdump() == old(self).spec_is_dontdump(),
                old(self).spec_phase() <= final(self).spec_phase(),
                !wiped_all_zero ==> (
                    permit is None
                    && final(self).spec_phase() == old(self).spec_phase()
                    && final(self).spec_is_mlocked() == old(self).spec_is_mlocked()
                ),
                old(self).spec_phase() == ENCLAVE_PHASE_ZEROIZED_READY_TO_DROP ==> (
                    permit is None
                    && final(self).spec_phase() == ENCLAVE_PHASE_ZEROIZED_READY_TO_DROP
                ),
                (wiped_all_zero && old(self).spec_phase() != ENCLAVE_PHASE_ZEROIZED_READY_TO_DROP) ==> match permit {
                    Some(p) => {
                        &&& p.wf()
                        &&& p.spec_was_mlocked() == old(self).spec_is_mlocked()
                        &&& final(self).spec_phase() == ENCLAVE_PHASE_ZEROIZED_READY_TO_DROP
                        &&& final(self).spec_is_zeroized()
                        &&& !final(self).spec_is_mlocked()
                    },
                    None => false,
                },
            ]
        {
            if self.phase == ENCLAVE_PHASE_ZEROIZED_READY_TO_DROP || !wiped_all_zero {
                None
            } else {
                let was_mlocked = self.is_mlocked;
                self.is_zeroized = true;
                self.is_mlocked = false;
                self.phase = ENCLAVE_PHASE_ZEROIZED_READY_TO_DROP;
                Some(ZeroizedDropPermit {
                    _seal: 1u8,
                    was_mlocked,
                })
            }
        }
    }
}

#[cfg(verus_keep_ghost)]
verus! {
    /// Proves capacity admission rejects `0` and `> 16 MiB` and preserves Law I `wf()` + Law II `potential == 0`.
    pub fn theorem_enclave_capacity_and_quiescence(
        len: usize,
        strict: bool,
        os_mlock_ok: bool,
        os_dontdump_ok: bool,
    ) -> (code: u8)
        ensures
            (len == 0 || len > MAX_ENCLAVE_BYTES) ==> code != ENCLAVE_CAP_OK,
            (1 <= len && len <= MAX_ENCLAVE_BYTES) ==> code == ENCLAVE_CAP_OK,
    {
        let code = VerifiedEnclaveLeaseMachine::check_capacity_code(len);
        let allocated = VerifiedEnclaveLeaseMachine::try_allocate(
            len,
            strict,
            os_mlock_ok,
            os_dontdump_ok,
        );
        match allocated {
            Some(m) => {
                assert(code == ENCLAVE_CAP_OK);
                assert(m.wf());
                assert(m.spec_potential() == 0);
                assert(1 <= m.spec_capacity_bytes() && m.spec_capacity_bytes() <= MAX_ENCLAVE_BYTES);
                assert(m.spec_phase() == ENCLAVE_PHASE_ALLOCATED);
            }
            None => {}
        }
        code
    }

    /// Executes the full 3-phase linear lifecycle (`Allocated -> SecretLoaded -> ZeroizedReadyToDrop`)
    /// on the live production `VerifiedEnclaveLeaseMachine` and proves single-fire `ZeroizedDropPermit`.
    pub fn theorem_enclave_three_phase_linear_drop_permit(len: usize)
        requires
            1 <= len && len <= MAX_ENCLAVE_BYTES,
    {
        let mut lease = VerifiedEnclaveLeaseMachine::try_allocate(len, true, true, true).unwrap();
        assert(lease.wf());
        let p0 = lease.phase();
        let pot0 = lease.potential();
        assert(p0 == ENCLAVE_PHASE_ALLOCATED);
        assert(pot0 == 0u32);

        let loaded = lease.mark_secret_loaded();
        assert(loaded);
        assert(lease.wf());
        let p1 = lease.phase();
        let z1 = lease.is_zeroized();
        assert(p1 == ENCLAVE_PHASE_SECRET_LOADED);
        assert(!z1);

        // Attempting to finalize without zeroizing MUST fail closed and emit 0 permits.
        let unzeroized_attempt = lease.finalize_zeroized_for_drop(false);
        assert(unzeroized_attempt is None);
        assert(lease.spec_phase() == ENCLAVE_PHASE_SECRET_LOADED);

        // Zeroizing mints the move-only `ZeroizedDropPermit` and transitions to `ZeroizedReadyToDrop`.
        let permit = lease.finalize_zeroized_for_drop(true).unwrap();
        assert(permit.wf());
        assert(lease.wf());
        let p2 = lease.phase();
        let z2 = lease.is_zeroized();
        let ml2 = lease.is_mlocked();
        assert(p2 == ENCLAVE_PHASE_ZEROIZED_READY_TO_DROP);
        assert(z2);
        assert(!ml2);

        // Terminal phase is absorbing: second drop attempt emits 0 permits and cannot reload secrets.
        let replay = lease.finalize_zeroized_for_drop(true);
        assert(replay is None);
        let reload = lease.mark_secret_loaded();
        assert(!reload);

        let should_munlock = permit.consume_for_munlock();
        assert(should_munlock);
    }
}
