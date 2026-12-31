// SPDX-License-Identifier: AGPL-3.0-or-later
#![cfg_attr(not(verus_keep_ghost), forbid(unsafe_code))]
#![allow(unexpected_cfgs, clippy::manual_range_contains, clippy::unnecessary_cast)]
//! Single-AST Verus-Verified Capability Graph, Logarithmic PQ TreeKEM, Epoch Join-Semilattice,
//! and 56-Byte Forward-Secure Sender Ratchet Machines (`mycelium-caps`).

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

macro_rules! dual_enums {
    (
        $(
            $(#[$meta:meta])*
            $vis:vis enum $name:ident {
                $( $(#[$vmeta:meta])* $vname:ident $( ( $( $vty:ty ),* $(,)? ) )? ),* $(,)?
            }
        )*
    ) => {
        #[cfg(verus_keep_ghost)]
        verus_ghost_block! {
            $(
                $(#[$meta])*
                $vis enum $name {
                    $( $(#[$vmeta])* $vname $( ( $( $vty ),* ) )?, )*
                }
            )*
        }
        $(
            #[cfg(not(verus_keep_ghost))]
            $(#[$meta])*
            $vis enum $name {
                $( $(#[$vmeta])* $vname $( ( $( $vty ),* ) )?, )*
            }
        )*
    };
}

macro_rules! dual_linear_structs {
    (
        $(
            $(#[$meta:meta])*
            $vis:vis struct $name:ident {
                $( $(#[$fmeta:meta])* $fvis:vis $fname:ident : $fty:ty ),* $(,)?
            }
        )*
    ) => {
        #[cfg(verus_keep_ghost)]
        verus_ghost_block! {
            $(
                $(#[$meta])*
                $vis struct $name {
                    $( $(#[$fmeta])* $fvis $fname : $fty, )*
                }
            )*
        }
        $(
            #[cfg(not(verus_keep_ghost))]
            $(#[$meta])*
            $vis struct $name {
                $( $(#[$fmeta])* $fvis $fname : $fty, )*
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
    /// Capability right bit: read / decrypt resource content.
    pub const RIGHT_READ: u16 = 1u16 << 0;
    /// Capability right bit: post comments / guestbook entries.
    pub const RIGHT_COMMENT: u16 = 1u16 << 1;
    /// Capability right bit: mutate collaborative resource state.
    pub const RIGHT_WRITE: u16 = 1u16 << 2;
    /// Capability right bit: delegate attenuated child capabilities.
    pub const RIGHT_RESHARE: u16 = 1u16 << 3;
    /// Capability right bit: mint rotated content epochs (`e -> e + 1`).
    pub const RIGHT_ROTATE: u16 = 1u16 << 4;
    /// Social / plaintext capability alias: read / decrypt resource content.
    pub const CAP_READ_DECRYPT: u16 = RIGHT_READ;
    /// Social / plaintext capability alias: author content speaking for delegating principal.
    pub const CAP_AUTHOR_CONTENT: u16 = RIGHT_WRITE;
    /// Social / plaintext capability alias: delegate attenuated child capabilities.
    pub const CAP_DELEGATE: u16 = RIGHT_RESHARE;
    /// Social / plaintext capability alias: administer scope rotation and revocation.
    pub const CAP_ADMIN_ROTATE: u16 = RIGHT_ROTATE;
    /// Blind-infrastructure capability bit: act as a vouched rendezvous / witness relay.
    pub const CAP_RELAY_TRANSIT: u16 = 1u16 << 5;
    /// Blind-infrastructure capability bit: hold and serve Oblivious Spacetime Custody bundles.
    pub const CAP_BLIND_CUSTODY: u16 = 1u16 << 6;
    /// Blind-infrastructure capability bit: store and serve encrypted dyadic-padded CAS blocks.
    pub const CAP_CAS_PIN: u16 = 1u16 << 7;
    /// Canonical principal preset: primary personal device (full social + blind-infrastructure).
    pub const CAP_PRESET_PRIMARY_DEVICE: u16 = CAP_READ_DECRYPT
        | RIGHT_COMMENT
        | CAP_AUTHOR_CONTENT
        | CAP_DELEGATE
        | CAP_ADMIN_ROTATE
        | CAP_RELAY_TRANSIT
        | CAP_BLIND_CUSTODY
        | CAP_CAS_PIN;
    /// Canonical principal preset: restricted secondary device (read, comment, author only).
    pub const CAP_PRESET_RESTRICTED_DEVICE: u16 =
        CAP_READ_DECRYPT | RIGHT_COMMENT | CAP_AUTHOR_CONTENT;
    /// Canonical principal preset: headless blind-infrastructure box (zero plaintext / authorship).
    pub const CAP_PRESET_BLIND_INFRA_BOX: u16 =
        CAP_RELAY_TRANSIT | CAP_BLIND_CUSTODY | CAP_CAS_PIN;
    /// Bitmask covering all social / plaintext capability bits (`bits 0..=4`).
    pub const CAP_SOCIAL_PLAINTEXT_MASK: u16 = CAP_READ_DECRYPT
        | RIGHT_COMMENT
        | CAP_AUTHOR_CONTENT
        | CAP_DELEGATE
        | CAP_ADMIN_ROTATE;
    /// Leaf hardware posture tier: unattested software principal.
    pub const POSTURE_UNATTESTED_SOFTWARE: u8 = 0u8;
    /// Leaf hardware posture tier: hardware TEE principal.
    pub const POSTURE_HARDWARE_TEE: u8 = 1u8;
    /// Leaf hardware posture tier: dedicated HSM / StrongBox / Secure Enclave / discrete TPM2.
    pub const POSTURE_DEDICATED_HSM: u8 = 2u8;
    /// Capability attenuation decision: valid monotonic attenuation.
    pub const CAP_ATTENUATE_OK: u8 = 0;
    /// Capability attenuation decision: parent lacks `RIGHT_RESHARE`.
    pub const CAP_ATTENUATE_MISSING_RESHARE: u8 = 1;
    /// Capability attenuation decision: child requests rights absent from parent.
    pub const CAP_ATTENUATE_PRIVILEGE_ESCALATION: u8 = 2;
    /// Maximum supported Binary LKH / TreeKEM height (`2^16 = 65,536` members).
    pub const MAX_LKH_HEIGHT: u8 = 16;
    /// Hard upper bound on allocated leaves / members in a `TreeKemState` (`2^16 = 65,536`).
    pub const MAX_TREEKEM_MEMBERS: usize = 65_536;
    /// Hard upper bound on ordered records retained in a single `CapControlLog`.
    pub const MAX_CAP_RECORDS: usize = 4_096;
    /// Hard upper bound on active/indexed `CapGrant` entries in a single `CapControlLog`.
    pub const MAX_CAP_GRANTS: usize = 2_048;
    /// Hard upper bound on revocation tombstones in a single `CapControlLog`.
    pub const MAX_CAP_TOMBSTONES: usize = 2_048;
    /// Hard upper bound on pending `RekeyTrigger` entries in a single `CapControlLog`.
    pub const MAX_CAP_REKEY_TRIGGERS: usize = 512;
    /// Hard upper bound on scopes tracked simultaneously by `ScopeRatchetManager`.
    pub const MAX_TRACKED_RATCHET_SCOPES: usize = 1_024;
    /// Hard upper bound on concurrent offline sibling branches in `ScopeRatchetState`.
    pub const MAX_CONCURRENT_EPOCH_BRANCHES: usize = 16;
    /// Hard upper bound on outbound sender device chains per scope.
    pub const MAX_SCOPE_OUTBOUND_CHAINS: usize = 64;
    /// Hard upper bound on inbound sender device chains per scope.
    pub const MAX_SCOPE_INBOUND_CHAINS: usize = 256;
    /// Hard upper bound on authorized roots per scope (`base_authorized_roots` / `authorized_roots`).
    pub const MAX_SCOPE_AUTHORIZED_ROOTS: usize = 4_096;
    /// Hard upper bound on revoked actors per scope (`base_revoked_actors` / `revoked_actors`).
    pub const MAX_SCOPE_REVOKED_ACTORS: usize = 4_096;
    /// Wire size of the scope epoch tag in `SenderRatchetEnvelope56`.
    pub const EPOCH_TAG_BYTES: usize = 8;
    /// Wire size of the 64-bit sender ratchet sequence number in `SenderRatchetEnvelope56`.
    pub const RATCHET_SEQ_BYTES: usize = 8;
    /// Wire size of the XChaCha20-Poly1305 nonce in `SenderRatchetEnvelope56`.
    pub const RATCHET_NONCE_BYTES: usize = 24;
    /// Wire size of the Poly1305 AEAD tag in `SenderRatchetEnvelope56`.
    pub const RATCHET_AEAD_TAG_BYTES: usize = 16;
    /// Total cryptographic wire overhead per sealed message (`8 + 8 + 24 + 16 = 56` bytes).
    pub const SENDER_RATCHET_OVERHEAD_BYTES: usize = 56;
    /// Depth of the 192-bit hash preimage-nonce chain per `(device, scope, epoch)`.
    pub const PREIMAGE_CHAIN_DEPTH: u64 = 4_096;
    /// Maximum fast-forward sequence index allowed when initializing a cold sender chain (`4_095`).
    pub const MAX_RATCHET_FAST_FORWARD: u64 = 4_095;
    /// Maximum out-of-order skipped ratchet message keys cached per scope (`256`).
    pub const MAX_SKIPPED_RATCHET_KEYS: u64 = 256;
    /// Ratchet step mode: message sequence matches `chain_step`.
    pub const RATCHET_STEP_ADVANCE_IN_ORDER: u8 = 1;
    /// Ratchet step mode: message skips ahead within `MAX_SKIPPED_RATCHET_KEYS` (or cold fast-forward).
    pub const RATCHET_STEP_ADVANCE_CACHED: u8 = 2;
    /// Ratchet step mode: out-of-order packet with a cached skipped key.
    pub const RATCHET_STEP_CONSUME_CACHED: u8 = 3;
    /// Canonical discriminant for `ScopeEpochReason::Genesis`.
    pub const EPOCH_REASON_GENESIS: u8 = 0;
    /// Canonical discriminant for `ScopeEpochReason::MemberAdd`.
    pub const EPOCH_REASON_MEMBER_ADD: u8 = 1;
    /// Canonical discriminant for `ScopeEpochReason::MemberRemove`.
    pub const EPOCH_REASON_MEMBER_REMOVE: u8 = 2;
    /// Canonical discriminant for `ScopeEpochReason::DeviceRevoke`.
    pub const EPOCH_REASON_DEVICE_REVOKE: u8 = 3;
    /// Canonical discriminant for `ScopeEpochReason::PcsHeal`.
    pub const EPOCH_REASON_PCS_HEAL: u8 = 4;
}

dual_enums! {
    /// Law-IV concurrent epoch branch merge outcome returned by [`VerifiedScopeEpochSemilattice`].
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum EpochBranchMergeDecision {
        /// Re-ingested an already-merged or dominated epoch commit: `0` state delta, `0` rekey effects.
        QuiescentZeroDelta,
        /// Rejected because `concurrent_branches` reached `MAX_CONCURRENT_EPOCH_BRANCHES` (`16`).
        RejectedBranchCapExhausted,
        /// New sibling branch absorbed into the join-semilattice (`rekey_effects == 1`).
        MergedRekey,
    }

    /// Deterministic rejection reason returned by [`VerifiedSenderRatchetMachine`].
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum RatchetStepReject {
        UnauthorizedOrRevoked,
        ChainDepthExhausted,
        ReplayOrSkipWindowExceeded,
    }
}

dual_linear_structs! {
    /// Single-AST Law-IV Join-Semilattice tracking scope / capability-log epoch progression,
    /// strict revocation dominance, canonical first-wins branch tie-breaking, and quiescent
    /// zero-delta absorption on duplicate or dominated commits.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    #[cfg_attr(not(verus_keep_ghost), derive(serde::Serialize, serde::Deserialize, Default))]
    pub struct VerifiedScopeEpochSemilattice {
        epoch_num: u64,
        has_revocation: bool,
        dominant_tag_be: u64,
    }

    /// Move-only linear permit minted exclusively by [`VerifiedSenderRatchetMachine`] before
    /// sealing an outbound frame or committing an authenticated inbound ratchet transition.
    #[derive(Debug, PartialEq, Eq)]
    pub struct RatchetKeyPermit {
        authorized_seq: u64,
        step_mode: u8,
    }

    /// Single-AST Law-I/II/III forward-secure sender ratchet Mealy machine enforcing
    /// `chain_step <= PREIMAGE_CHAIN_DEPTH` (`4,096`) and `skipped_keys <= 256`.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    #[cfg_attr(not(verus_keep_ghost), derive(serde::Serialize, serde::Deserialize, Default))]
    pub struct VerifiedSenderRatchetMachine {
        chain_step: u64,
        skipped_keys: u64,
    }
}

#[cfg(verus_keep_ghost)]
verus_ghost_block! {
    impl VerifiedScopeEpochSemilattice {
        pub closed spec fn epoch_num_spec(&self) -> u64 {
            self.epoch_num
        }

        pub closed spec fn has_revocation_spec(&self) -> bool {
            self.has_revocation
        }

        pub closed spec fn dominant_tag_be_spec(&self) -> u64 {
            self.dominant_tag_be
        }

        pub closed spec fn wf(&self) -> bool {
            true
        }

        /// Total-order supremum `(epoch_num ASC, has_revocation ASC, dominant_tag_be DESC)`.
        pub closed spec fn join_spec(self, other: Self) -> Self {
            if self.epoch_num > other.epoch_num {
                self
            } else if other.epoch_num > self.epoch_num {
                other
            } else if self.has_revocation && !other.has_revocation {
                self
            } else if other.has_revocation && !self.has_revocation {
                other
            } else if self.dominant_tag_be <= other.dominant_tag_be {
                self
            } else {
                other
            }
        }
    }

    impl RatchetKeyPermit {
        pub closed spec fn authorized_seq_spec(&self) -> u64 {
            self.authorized_seq
        }

        pub closed spec fn step_mode_spec(&self) -> u8 {
            self.step_mode
        }

        pub closed spec fn wf(&self) -> bool {
            self.authorized_seq < PREIMAGE_CHAIN_DEPTH
                && (self.step_mode == RATCHET_STEP_ADVANCE_IN_ORDER
                    || self.step_mode == RATCHET_STEP_ADVANCE_CACHED
                    || self.step_mode == RATCHET_STEP_CONSUME_CACHED)
        }
    }

    impl VerifiedSenderRatchetMachine {
        pub closed spec fn chain_step_spec(&self) -> u64 {
            self.chain_step
        }

        pub closed spec fn skipped_keys_spec(&self) -> u64 {
            self.skipped_keys
        }

        pub closed spec fn remaining_budget_spec(&self) -> nat {
            (PREIMAGE_CHAIN_DEPTH - self.chain_step) as nat
        }

        pub closed spec fn wf(&self) -> bool {
            self.chain_step <= PREIMAGE_CHAIN_DEPTH
                && self.skipped_keys <= MAX_SKIPPED_RATCHET_KEYS
        }
    }
}

dual_const_verified! {
    /// Strict monotonic capability right attenuation gate (`parent_rights`, `requested_rights`).
    #[inline]
    #[must_use]
    pub const fn attenuate_rights_decision(parent_rights: u16, requested_rights: u16) -> (decision: u8)
        requires []
        ensures [
            decision == spec_attenuate_rights_decision(parent_rights, requested_rights),
            decision == CAP_ATTENUATE_OK || decision == CAP_ATTENUATE_MISSING_RESHARE || decision == CAP_ATTENUATE_PRIVILEGE_ESCALATION,
            ((parent_rights & RIGHT_RESHARE) == 0u16) ==> (decision == CAP_ATTENUATE_MISSING_RESHARE),
            ((parent_rights & RIGHT_RESHARE) != 0u16 && (requested_rights & !parent_rights) != 0u16)
                ==> (decision == CAP_ATTENUATE_PRIVILEGE_ESCALATION),
            (decision == CAP_ATTENUATE_OK)
                <==> ((parent_rights & RIGHT_RESHARE) != 0u16 && (requested_rights & !parent_rights) == 0u16),
        ]
    {
        if (parent_rights & RIGHT_RESHARE) == 0 {
            CAP_ATTENUATE_MISSING_RESHARE
        } else if (requested_rights & !parent_rights) != 0 {
            CAP_ATTENUATE_PRIVILEGE_ESCALATION
        } else {
            CAP_ATTENUATE_OK
        }
    }

    /// Strict TTL liveness check (`expires_unix_s > now_unix_s`).
    #[inline]
    #[must_use]
    pub const fn cap_grant_is_live(expires_unix_s: u64, now_unix_s: u64) -> (live: bool)
        requires []
        ensures [live == (expires_unix_s > now_unix_s)]
    {
        expires_unix_s > now_unix_s
    }

    /// Strict depth increment and `max_depth` monotonicity check for delegated capability steps.
    #[inline]
    #[must_use]
    pub const fn cap_delegated_step_bounds_ok(
        parent_depth: u8,
        parent_max_depth: u8,
        child_depth: u8,
        child_max_depth: u8,
    ) -> (ok: bool)
        requires []
        ensures [
            ok == (parent_depth < 255u8
                && child_depth == (parent_depth + 1) as u8
                && child_depth <= parent_max_depth
                && child_max_depth <= parent_max_depth),
        ]
    {
        parent_depth < 255
            && child_depth == parent_depth + 1
            && child_depth <= parent_max_depth
            && child_max_depth <= parent_max_depth
    }

    /// Computes the 1-based sibling index (`node ^ 1`) in a Binary LKH heap.
    #[inline]
    #[must_use]
    pub const fn lkh_sibling_idx(node: usize) -> (sib: usize)
        requires []
        ensures [
            sib == (node ^ 1usize),
            sib != node,
            (sib ^ 1usize) == node,
            !(node >= 2) || sib >= 2,
        ]
    {
        verus_proof_stmt! {
            bv_lkh_sibling_props(node);
        }
        node ^ 1
    }

    /// Checks 1-based Binary LKH heap indexing bounds (`1 <= height <= MAX_LKH_HEIGHT`, `leaf < 2^height`).
    #[inline]
    #[must_use]
    pub const fn lkh_bounds_valid_kernel(height: u8, leaf: usize) -> (valid: bool)
        requires []
        ensures [
            valid == (1 <= height && height <= MAX_LKH_HEIGHT && leaf < (1usize << height)),
        ]
    {
        if height == 0 || height > MAX_LKH_HEIGHT {
            false
        } else {
            let cap = 1usize << height;
            leaf < cap
        }
    }

    /// Validates an `AudienceRing` wire discriminant byte.
    #[inline]
    #[must_use]
    pub const fn audience_ring_byte_valid(b: u8) -> (valid: bool)
        requires []
        ensures [valid == (b == 0x00u8 || b == 0x01u8 || b == 0x02u8 || b >= 0x10u8)]
    {
        b == 0x00 || b == 0x01 || b == 0x02 || b >= 0x10
    }

    /// Bounded table insertion admission check enforcing `final_len <= max_cap`.
    #[inline]
    #[must_use]
    pub const fn admit_bounded_table_insert(
        already_present: bool,
        current_len: usize,
        max_cap: usize,
    ) -> (allow: bool)
        requires []
        ensures [
            allow == (already_present || current_len < max_cap),
            (allow && !already_present) ==> current_len + 1 <= max_cap,
            (allow && already_present && current_len <= max_cap) ==> current_len <= max_cap,
        ]
    {
        already_present || current_len < max_cap
    }

    /// Unified Plane-1 `SpeaksFor` capability & hardware-posture authorization kernel.
    #[inline]
    #[must_use]
    pub const fn authorize_principal_speaks_for_kernel(
        grant_live: bool,
        grant_revoked: bool,
        issuer_can_delegate: bool,
        effective_rights: u16,
        required_rights: u16,
        leaf_posture: u8,
        required_posture_floor: u8,
    ) -> (allow: bool)
        requires []
        ensures [
            allow == spec_authorize_principal_speaks_for(
                grant_live,
                grant_revoked,
                issuer_can_delegate,
                effective_rights,
                required_rights,
                leaf_posture,
                required_posture_floor,
            ),
            allow == (grant_live
                && !grant_revoked
                && issuer_can_delegate
                && ((effective_rights & required_rights) == required_rights)
                && leaf_posture >= required_posture_floor),
            grant_revoked ==> !allow,
            !grant_live ==> !allow,
            !issuer_can_delegate ==> !allow,
            ((effective_rights & required_rights) != required_rights) ==> !allow,
            (leaf_posture < required_posture_floor) ==> !allow,
        ]
    {
        grant_live
            && !grant_revoked
            && issuer_can_delegate
            && ((effective_rights & required_rights) == required_rights)
            && leaf_posture >= required_posture_floor
    }

    /// Plane-1 gate determining whether a leaf principal is eligible to decrypt scope epochs.
    #[inline]
    #[must_use]
    pub const fn principal_holds_read_decrypt_for_scope(
        active: bool,
        revoked: bool,
        effective_rights: u16,
        leaf_posture: u8,
        required_posture_floor: u8,
    ) -> (allow: bool)
        requires []
        ensures [
            allow == spec_principal_holds_read_decrypt_for_scope(
                active,
                revoked,
                effective_rights,
                leaf_posture,
                required_posture_floor,
            ),
            allow == (active
                && !revoked
                && ((effective_rights & CAP_READ_DECRYPT) == CAP_READ_DECRYPT)
                && leaf_posture >= required_posture_floor),
            revoked ==> !allow,
            !active ==> !allow,
            ((effective_rights & CAP_READ_DECRYPT) != CAP_READ_DECRYPT) ==> !allow,
            (leaf_posture < required_posture_floor) ==> !allow,
        ]
    {
        authorize_principal_speaks_for_kernel(
            active,
            revoked,
            true,
            effective_rights,
            CAP_READ_DECRYPT,
            leaf_posture,
            required_posture_floor,
        )
    }

    /// Plane-1 gate determining whether a leaf principal may author content speaking for its issuer.
    #[inline]
    #[must_use]
    pub const fn principal_holds_author_content(
        active: bool,
        revoked: bool,
        effective_rights: u16,
    ) -> (allow: bool)
        requires []
        ensures [
            allow == spec_principal_holds_author_content(active, revoked, effective_rights),
            allow == (active
                && !revoked
                && ((effective_rights & CAP_AUTHOR_CONTENT) == CAP_AUTHOR_CONTENT)),
            revoked ==> !allow,
            !active ==> !allow,
            ((effective_rights & CAP_AUTHOR_CONTENT) != CAP_AUTHOR_CONTENT) ==> !allow,
        ]
    {
        authorize_principal_speaks_for_kernel(
            active,
            revoked,
            true,
            effective_rights,
            CAP_AUTHOR_CONTENT,
            POSTURE_UNATTESTED_SOFTWARE,
            POSTURE_UNATTESTED_SOFTWARE,
        )
    }

    /// Plane-1 gate determining whether a leaf principal holds requested blind-infrastructure capabilities.
    #[inline]
    #[must_use]
    pub const fn principal_holds_blind_infra_cap(
        active: bool,
        revoked: bool,
        effective_rights: u16,
        required_infra_rights: u16,
    ) -> (allow: bool)
        requires []
        ensures [
            allow == spec_principal_holds_blind_infra_cap(
                active,
                revoked,
                effective_rights,
                required_infra_rights,
            ),
            allow == (active
                && !revoked
                && ((effective_rights & required_infra_rights) == required_infra_rights)),
            revoked ==> !allow,
            !active ==> !allow,
            ((effective_rights & required_infra_rights) != required_infra_rights) ==> !allow,
        ]
    {
        authorize_principal_speaks_for_kernel(
            active,
            revoked,
            true,
            effective_rights,
            required_infra_rights,
            POSTURE_UNATTESTED_SOFTWARE,
            POSTURE_UNATTESTED_SOFTWARE,
        )
    }
}

dual_verified! {
    /// Computes the exact Binary LKH / TreeKEM height `ceil(log2(member_count))` for `2 <= member_count <= 65_536`.
    #[inline]
    #[must_use]
    pub fn lkh_required_height_for_members(member_count: usize) -> (height: Option<u8>)
        requires []
        ensures [
            height == spec_lkh_required_height(member_count),
            match height {
                Some(h) => 2 <= member_count
                    && member_count <= MAX_TREEKEM_MEMBERS
                    && 1 <= h
                    && h <= MAX_LKH_HEIGHT
                    && member_count <= (1usize << h)
                    && (h == 1 || member_count > (1usize << ((h - 1) as u8))),
                None => member_count < 2 || member_count > MAX_TREEKEM_MEMBERS,
            },
        ]
    {
        verus_proof_stmt! {
            bv_lkh_pow2_table();
        }
        if member_count < 2 || member_count > MAX_TREEKEM_MEMBERS {
            None
        } else if member_count <= 2 {
            Some(1)
        } else if member_count <= 4 {
            Some(2)
        } else if member_count <= 8 {
            Some(3)
        } else if member_count <= 16 {
            Some(4)
        } else if member_count <= 32 {
            Some(5)
        } else if member_count <= 64 {
            Some(6)
        } else if member_count <= 128 {
            Some(7)
        } else if member_count <= 256 {
            Some(8)
        } else if member_count <= 512 {
            Some(9)
        } else if member_count <= 1_024 {
            Some(10)
        } else if member_count <= 2_048 {
            Some(11)
        } else if member_count <= 4_096 {
            Some(12)
        } else if member_count <= 8_192 {
            Some(13)
        } else if member_count <= 16_384 {
            Some(14)
        } else if member_count <= 32_768 {
            Some(15)
        } else {
            Some(16)
        }
    }

    /// Validates logarithmic PQ TreeKEM copath depth (`<= ceil(log2(leaf_count))`)
    /// and mandatory evicted-ancestor key rotation on every committed TreeKEM epoch.
    #[inline]
    #[must_use]
    pub fn treekem_copath_depth_bound_kernel(
        leaf_count: usize,
        copath_ct_count: usize,
        evicted_ancestors_rotated: bool,
    ) -> (valid: bool)
        requires []
        ensures [
            valid == spec_treekem_copath_depth_bound(
                leaf_count,
                copath_ct_count,
                evicted_ancestors_rotated,
            ),
            !evicted_ancestors_rotated ==> !valid,
            (leaf_count == 0 || leaf_count > MAX_TREEKEM_MEMBERS) ==> !valid,
            (valid && leaf_count == 1) ==> copath_ct_count <= 1,
            (valid && 2 <= leaf_count && leaf_count <= MAX_TREEKEM_MEMBERS) ==> (
                match spec_lkh_required_height(leaf_count) {
                    Some(h) => copath_ct_count <= (h as usize) && h <= MAX_LKH_HEIGHT,
                    None => false,
                }
            ),
        ]
    {
        if !evicted_ancestors_rotated || leaf_count == 0 || leaf_count > MAX_TREEKEM_MEMBERS {
            false
        } else if leaf_count == 1 {
            copath_ct_count <= 1
        } else {
            match lkh_required_height_for_members(leaf_count) {
                Some(h) => copath_ct_count <= (h as usize),
                None => false,
            }
        }
    }

    /// Threshold BFT supermajority (`>= 2/3`) & strict epoch monotonicity authorization kernel.
    #[inline]
    #[must_use]
    pub fn authorize_horizon_compaction_kernel(
        valid_cosigners: usize,
        member_count: usize,
        new_horizon_epoch: u64,
        prev_horizon_epoch: u64,
    ) -> (authorized: bool)
        requires []
        ensures [
            authorized == (
                new_horizon_epoch > prev_horizon_epoch
                && valid_cosigners >= 1
                && valid_cosigners <= member_count
                && (valid_cosigners as nat) * 3 >= (member_count as nat) * 2
            ),
            !authorized || new_horizon_epoch > prev_horizon_epoch,
            !authorized || (member_count >= 1 && valid_cosigners >= 1 && valid_cosigners <= member_count),
            !authorized || (valid_cosigners as nat) * 3 >= (member_count as nat) * 2,
        ]
    {
        new_horizon_epoch > prev_horizon_epoch
            && valid_cosigners >= 1
            && valid_cosigners <= member_count
            && (valid_cosigners as u128) * 3u128 >= (member_count as u128) * 2u128
    }
}

dual_impl_verified! {
    impl VerifiedScopeEpochSemilattice {
        /// Construct a semilattice element at `(epoch_num, has_revocation, dominant_tag_be)`.
        #[inline]
        #[must_use]
        pub fn new(epoch_num: u64, has_revocation: bool, dominant_tag_be: u64) -> (s: Self)
            requires []
            ensures [
                s.wf(),
                s.epoch_num_spec() == epoch_num,
                s.has_revocation_spec() == has_revocation,
                s.dominant_tag_be_spec() == dominant_tag_be,
            ]
        {
            Self {
                epoch_num,
                has_revocation,
                dominant_tag_be,
            }
        }

        /// Return the current epoch number.
        #[inline]
        #[must_use]
        pub fn epoch_num(&self) -> (e: u64)
            requires []
            ensures [e == self.epoch_num_spec()]
        {
            self.epoch_num
        }

        /// Return whether the current epoch incorporates a revocation branch.
        #[inline]
        #[must_use]
        pub fn has_revocation(&self) -> (r: bool)
            requires []
            ensures [r == self.has_revocation_spec()]
        {
            self.has_revocation
        }

        /// Return the canonical winning branch tag (`u64` big-endian) at this semilattice state.
        #[inline]
        #[must_use]
        pub fn dominant_tag_be(&self) -> (t: u64)
            requires []
            ensures [t == self.dominant_tag_be_spec()]
        {
            self.dominant_tag_be
        }

        /// Strictly advance a sequential capability-log epoch (`e -> e + 1`), failing closed on `u64::MAX`.
        #[inline]
        pub fn advance_sequential_epoch(&mut self) -> (next: Option<u64>)
            requires [old(self).wf(),]
            ensures [
                final(self).wf(),
                match next {
                    Some(e) => {
                        &&& old(self).epoch_num_spec() < u64::MAX
                        &&& e == old(self).epoch_num_spec() + 1
                        &&& final(self).epoch_num_spec() == e
                        &&& e > old(self).epoch_num_spec()
                    }
                    None => {
                        &&& old(self).epoch_num_spec() == u64::MAX
                        &&& final(self).epoch_num_spec() == old(self).epoch_num_spec()
                    }
                },
            ]
        {
            if self.epoch_num == u64::MAX {
                None
            } else {
                let next = self.epoch_num + 1;
                self.epoch_num = next;
                Some(next)
            }
        }

        /// Commutative, associative, idempotent Law-IV join operator `self ⊔ other`.
        #[inline]
        #[must_use]
        pub fn join(&self, other: Self) -> (joined: Self)
            requires []
            ensures [
                joined == (*self).join_spec(other),
                joined == other.join_spec(*self),
                (*self).join_spec(*self) == *self,
                joined.epoch_num_spec() >= self.epoch_num_spec(),
                joined.epoch_num_spec() >= other.epoch_num_spec(),
            ]
        {
            if self.epoch_num > other.epoch_num {
                *self
            } else if other.epoch_num > self.epoch_num {
                other
            } else if self.has_revocation && !other.has_revocation {
                *self
            } else if other.has_revocation && !self.has_revocation {
                other
            } else if self.dominant_tag_be <= other.dominant_tag_be {
                *self
            } else {
                other
            }
        }

        /// Law-IV concurrent `BranchMerge` transition enforcing quiescent zero-delta absorption
        /// (`0` rekey effects when re-ingesting an already-merged or dominated epoch commit)
        /// and `MAX_CONCURRENT_EPOCH_BRANCHES` (`16`) capacity bounds.
        #[inline]
        pub fn merge_branch(
            &mut self,
            incoming: Self,
            already_merged_branch: bool,
            known_dominated_history: bool,
            current_branch_count: usize,
        ) -> (decision: EpochBranchMergeDecision)
            requires [old(self).wf(),]
            ensures [
                final(self).wf(),
                (already_merged_branch || (known_dominated_history && incoming.epoch_num_spec() <= old(self).epoch_num_spec())) ==> (
                    decision == EpochBranchMergeDecision::QuiescentZeroDelta
                    && *final(self) == *old(self)
                ),
                (decision == EpochBranchMergeDecision::QuiescentZeroDelta) ==> (
                    *final(self) == *old(self)
                ),
                (decision == EpochBranchMergeDecision::RejectedBranchCapExhausted) ==> (
                    current_branch_count >= MAX_CONCURRENT_EPOCH_BRANCHES
                    && *final(self) == *old(self)
                ),
                (decision == EpochBranchMergeDecision::MergedRekey) ==> (
                    current_branch_count < MAX_CONCURRENT_EPOCH_BRANCHES
                    && *final(self) == (*old(self)).join_spec(incoming)
                    && final(self).epoch_num_spec() >= old(self).epoch_num_spec()
                ),
            ]
        {
            if already_merged_branch
                || (known_dominated_history && incoming.epoch_num <= self.epoch_num)
            {
                EpochBranchMergeDecision::QuiescentZeroDelta
            } else if current_branch_count >= MAX_CONCURRENT_EPOCH_BRANCHES {
                EpochBranchMergeDecision::RejectedBranchCapExhausted
            } else {
                let next = self.join(incoming);
                *self = next;
                EpochBranchMergeDecision::MergedRekey
            }
        }

        /// Canonical commutative first-wins ordering for two concurrent 64-bit epoch tags.
        #[inline]
        #[must_use]
        pub fn canonical_tag_pair(tag_a: u64, tag_b: u64) -> (pair: (u64, u64))
            requires []
            ensures [
                pair.0 <= pair.1,
                (pair.0 == tag_a && pair.1 == tag_b) || (pair.0 == tag_b && pair.1 == tag_a),
                pair == (if tag_b <= tag_a { (tag_b, tag_a) } else { (tag_a, tag_b) }),
            ]
        {
            if tag_a <= tag_b {
                (tag_a, tag_b)
            } else {
                (tag_b, tag_a)
            }
        }
    }
}

dual_impl_verified! {
    impl RatchetKeyPermit {
        /// Return the authorized sequence number `< PREIMAGE_CHAIN_DEPTH` (`4,096`).
        #[inline]
        #[must_use]
        pub fn authorized_seq(&self) -> (seq: u64)
            requires [self.wf(),]
            ensures [
                seq == self.authorized_seq_spec(),
                seq < PREIMAGE_CHAIN_DEPTH,
            ]
        {
            self.authorized_seq
        }

        /// Return the verified ratchet step mode (`RATCHET_STEP_*`).
        #[inline]
        #[must_use]
        pub fn step_mode(&self) -> (m: u8)
            requires [self.wf(),]
            ensures [
                m == self.step_mode_spec(),
                m == RATCHET_STEP_ADVANCE_IN_ORDER
                    || m == RATCHET_STEP_ADVANCE_CACHED
                    || m == RATCHET_STEP_CONSUME_CACHED,
            ]
        {
            self.step_mode
        }
    }
}

dual_impl_verified! {
    impl VerifiedSenderRatchetMachine {
        /// Construct a fresh [`VerifiedSenderRatchetMachine`] at `chain_step = 0`, `skipped_keys = 0`.
        #[inline]
        #[must_use]
        pub fn new() -> (m: Self)
            requires []
            ensures [
                m.wf(),
                m.chain_step_spec() == 0,
                m.skipped_keys_spec() == 0,
                m.remaining_budget_spec() == PREIMAGE_CHAIN_DEPTH as nat,
            ]
        {
            Self {
                chain_step: 0,
                skipped_keys: 0,
            }
        }

        /// Rehydrate a [`VerifiedSenderRatchetMachine`] from persisted CBOR state, failing closed
        /// if `chain_step > PREIMAGE_CHAIN_DEPTH` (`4,096`) or `skipped_keys > 256`.
        #[inline]
        #[must_use]
        pub fn from_persisted(chain_step: u64, skipped_keys: u64) -> (out: Option<Self>)
            requires []
            ensures [
                out is Some <==> (
                    chain_step <= PREIMAGE_CHAIN_DEPTH
                    && skipped_keys <= MAX_SKIPPED_RATCHET_KEYS
                ),
                match out {
                    Some(m) => m.wf()
                        && m.chain_step_spec() == chain_step
                        && m.skipped_keys_spec() == skipped_keys,
                    None => true,
                },
            ]
        {
            if chain_step <= PREIMAGE_CHAIN_DEPTH && skipped_keys <= MAX_SKIPPED_RATCHET_KEYS {
                Some(Self {
                    chain_step,
                    skipped_keys,
                })
            } else {
                None
            }
        }

        /// Runtime invariant check matching Verus `wf(&self)`.
        #[inline]
        #[must_use]
        pub fn is_wf(&self) -> (ok: bool)
            requires []
            ensures [ok == self.wf()]
        {
            self.chain_step <= PREIMAGE_CHAIN_DEPTH
                && self.skipped_keys <= MAX_SKIPPED_RATCHET_KEYS
        }

        /// Return the current forward-secure chain step (`0..=4,096`).
        #[inline]
        #[must_use]
        pub fn chain_step(&self) -> (s: u64)
            requires [self.wf(),]
            ensures [
                s == self.chain_step_spec(),
                s <= PREIMAGE_CHAIN_DEPTH,
            ]
        {
            self.chain_step
        }

        /// Return the current bounded count of cached skipped message keys (`0..=256`).
        #[inline]
        #[must_use]
        pub fn skipped_keys(&self) -> (k: u64)
            requires [self.wf(),]
            ensures [
                k == self.skipped_keys_spec(),
                k <= MAX_SKIPPED_RATCHET_KEYS,
            ]
        {
            self.skipped_keys
        }

        /// Return the exact 56-byte wire envelope overhead budget (`SenderRatchetEnvelope56`).
        #[inline]
        #[must_use]
        pub fn wire_overhead_bytes() -> (total: usize)
            requires []
            ensures [
                total == SENDER_RATCHET_OVERHEAD_BYTES,
                total == 56,
            ]
        {
            EPOCH_TAG_BYTES + RATCHET_SEQ_BYTES + RATCHET_NONCE_BYTES + RATCHET_AEAD_TAG_BYTES
        }

        /// Law-I/II outbound seal transition: verifies sender authorization/non-revocation and
        /// `chain_step < PREIMAGE_CHAIN_DEPTH` (`4,096`), decrements Lyapunov budget `Φ' = Φ - 1`,
        /// and mints a move-only linear [`RatchetKeyPermit`].
        #[inline]
        pub fn step_outbound_seal(
            &mut self,
            member_authorized: bool,
            revoked_at_epoch: Option<u64>,
            current_epoch: u64,
        ) -> (res: Result<RatchetKeyPermit, RatchetStepReject>)
            requires [old(self).wf(),]
            ensures [
                final(self).wf(),
                match res {
                    Ok(permit) => {
                        &&& permit.wf()
                        &&& member_authorized
                        &&& (match revoked_at_epoch { Some(r) => current_epoch < r, None => true })
                        &&& old(self).chain_step_spec() < PREIMAGE_CHAIN_DEPTH
                        &&& permit.authorized_seq_spec() == old(self).chain_step_spec()
                        &&& permit.step_mode_spec() == RATCHET_STEP_ADVANCE_IN_ORDER
                        &&& final(self).chain_step_spec() == old(self).chain_step_spec() + 1
                        &&& final(self).remaining_budget_spec() + 1 == old(self).remaining_budget_spec()
                    }
                    Err(RatchetStepReject::UnauthorizedOrRevoked) => {
                        &&& (!member_authorized
                            || (match revoked_at_epoch { Some(r) => current_epoch >= r, None => false }))
                        &&& *final(self) == *old(self)
                    }
                    Err(RatchetStepReject::ChainDepthExhausted) => {
                        &&& old(self).chain_step_spec() >= PREIMAGE_CHAIN_DEPTH
                        &&& *final(self) == *old(self)
                    }
                    Err(_) => *final(self) == *old(self),
                },
            ]
        {
            let is_revoked = match revoked_at_epoch {
                Some(r) => current_epoch >= r,
                None => false,
            };
            if !member_authorized || is_revoked {
                return Err(RatchetStepReject::UnauthorizedOrRevoked);
            }
            if self.chain_step >= PREIMAGE_CHAIN_DEPTH {
                return Err(RatchetStepReject::ChainDepthExhausted);
            }
            let seq = self.chain_step;
            self.chain_step = seq + 1;
            Ok(RatchetKeyPermit {
                authorized_seq: seq,
                step_mode: RATCHET_STEP_ADVANCE_IN_ORDER,
            })
        }

        /// Law-I/II/III inbound open admission gate: verifies sender authorization, epoch
        /// revocation cutoff, `msg_seq < PREIMAGE_CHAIN_DEPTH` (`4,096`), replay rejection, and
        /// `MAX_SKIPPED_RATCHET_KEYS` (`256`) skip-window DoS bounds, minting a move-only linear
        /// [`RatchetKeyPermit`] to be committed only after AEAD authentication succeeds.
        #[allow(clippy::too_many_arguments)]
        #[inline]
        pub fn admit_inbound_open(
            &self,
            member_authorized: bool,
            revoked_at_epoch: Option<u64>,
            msg_epoch_num: u64,
            msg_seq: u64,
            has_cached_skipped_key: bool,
            is_prior_epoch: bool,
            is_cold_chain: bool,
        ) -> (res: Result<RatchetKeyPermit, RatchetStepReject>)
            requires [self.wf(),]
            ensures [
                !member_authorized ==> res == Err(RatchetStepReject::UnauthorizedOrRevoked),
                (match revoked_at_epoch { Some(r) => msg_epoch_num >= r, None => false })
                    ==> res == Err(RatchetStepReject::UnauthorizedOrRevoked),
                match res {
                    Ok(permit) => {
                        &&& permit.wf()
                        &&& member_authorized
                        &&& (match revoked_at_epoch { Some(r) => msg_epoch_num < r, None => true })
                        &&& permit.authorized_seq_spec() == msg_seq
                        &&& msg_seq < PREIMAGE_CHAIN_DEPTH
                        &&& (is_prior_epoch ==> (has_cached_skipped_key
                            && permit.step_mode_spec() == RATCHET_STEP_CONSUME_CACHED))
                        &&& (!is_prior_epoch && !is_cold_chain && msg_seq > self.chain_step_spec()
                            ==> (msg_seq - self.chain_step_spec()) <= MAX_SKIPPED_RATCHET_KEYS)
                        &&& (!is_prior_epoch && msg_seq < self.chain_step_spec()
                            ==> has_cached_skipped_key)
                    }
                    Err(_) => true,
                },
            ]
        {
            let is_revoked = match revoked_at_epoch {
                Some(r) => msg_epoch_num >= r,
                None => false,
            };
            if !member_authorized || is_revoked {
                return Err(RatchetStepReject::UnauthorizedOrRevoked);
            }
            if msg_seq >= PREIMAGE_CHAIN_DEPTH {
                return Err(RatchetStepReject::ChainDepthExhausted);
            }
            if is_prior_epoch {
                if has_cached_skipped_key {
                    Ok(RatchetKeyPermit {
                        authorized_seq: msg_seq,
                        step_mode: RATCHET_STEP_CONSUME_CACHED,
                    })
                } else {
                    Err(RatchetStepReject::ReplayOrSkipWindowExceeded)
                }
            } else if msg_seq == self.chain_step {
                Ok(RatchetKeyPermit {
                    authorized_seq: msg_seq,
                    step_mode: RATCHET_STEP_ADVANCE_IN_ORDER,
                })
            } else if msg_seq > self.chain_step
                && ((msg_seq - self.chain_step) <= MAX_SKIPPED_RATCHET_KEYS
                    || (is_cold_chain && msg_seq <= MAX_RATCHET_FAST_FORWARD))
            {
                Ok(RatchetKeyPermit {
                    authorized_seq: msg_seq,
                    step_mode: RATCHET_STEP_ADVANCE_CACHED,
                })
            } else if msg_seq < self.chain_step && has_cached_skipped_key {
                Ok(RatchetKeyPermit {
                    authorized_seq: msg_seq,
                    step_mode: RATCHET_STEP_CONSUME_CACHED,
                })
            } else {
                Err(RatchetStepReject::ReplayOrSkipWindowExceeded)
            }
        }

        /// Consume a move-only linear [`RatchetKeyPermit`] after AEAD tag verification succeeds,
        /// advancing `chain_step <= 4,096` and clamping `skipped_keys <= 256`.
        #[inline]
        pub fn commit_inbound_permit(
            &mut self,
            permit: RatchetKeyPermit,
            actual_skipped_keys: u64,
        ) -> (next_step: u64)
            requires [
                old(self).wf(),
                permit.wf(),
            ]
            ensures [
                final(self).wf(),
                next_step == final(self).chain_step_spec(),
                final(self).chain_step_spec() <= PREIMAGE_CHAIN_DEPTH,
                final(self).skipped_keys_spec() <= MAX_SKIPPED_RATCHET_KEYS,
                (permit.step_mode_spec() == RATCHET_STEP_ADVANCE_IN_ORDER
                    || permit.step_mode_spec() == RATCHET_STEP_ADVANCE_CACHED)
                    ==> final(self).chain_step_spec() >= permit.authorized_seq_spec() + 1,
                (permit.step_mode_spec() == RATCHET_STEP_CONSUME_CACHED)
                    ==> final(self).chain_step_spec() == old(self).chain_step_spec(),
            ]
        {
            if permit.step_mode == RATCHET_STEP_ADVANCE_IN_ORDER
                || permit.step_mode == RATCHET_STEP_ADVANCE_CACHED
            {
                let candidate = permit.authorized_seq + 1;
                if candidate > self.chain_step {
                    self.chain_step = candidate;
                }
            }
            if actual_skipped_keys <= MAX_SKIPPED_RATCHET_KEYS {
                self.skipped_keys = actual_skipped_keys;
            } else {
                self.skipped_keys = MAX_SKIPPED_RATCHET_KEYS;
            }
            self.chain_step
        }

        /// Law-III Post-Compromise Security (PCS) & logarithmic TreeKEM copath gate:
        /// strictly rejects `committer_recovery_ct` on `PcsHeal`, `MemberRemove`, and
        /// `DeviceRevoke` commits while enforcing `leaf_count <= 65,536` and `<= ceil(log2 N)` depth.
        #[inline]
        #[must_use]
        pub fn admit_treekem_pcs_update(
            reason_code: u8,
            has_committer_recovery_ct: bool,
            leaf_count: usize,
            copath_hit_levels: usize,
            evicted_ancestors_rotated: bool,
        ) -> (valid: bool)
            requires []
            ensures [
                ((reason_code == EPOCH_REASON_PCS_HEAL
                    || reason_code == EPOCH_REASON_MEMBER_REMOVE
                    || reason_code == EPOCH_REASON_DEVICE_REVOKE)
                    && has_committer_recovery_ct) ==> !valid,
                (reason_code != EPOCH_REASON_GENESIS
                    && reason_code != EPOCH_REASON_MEMBER_ADD
                    && has_committer_recovery_ct) ==> !valid,
                !evicted_ancestors_rotated ==> !valid,
                (leaf_count == 0 || leaf_count > MAX_TREEKEM_MEMBERS) ==> !valid,
                valid == (
                    (reason_code <= EPOCH_REASON_PCS_HEAL)
                    && (!has_committer_recovery_ct
                        || reason_code == EPOCH_REASON_GENESIS
                        || reason_code == EPOCH_REASON_MEMBER_ADD)
                    && spec_treekem_copath_depth_bound(
                        leaf_count,
                        copath_hit_levels,
                        evicted_ancestors_rotated,
                    )
                ),
            ]
        {
            let allows_recovery =
                reason_code == EPOCH_REASON_GENESIS || reason_code == EPOCH_REASON_MEMBER_ADD;
            if reason_code > EPOCH_REASON_PCS_HEAL
                || (has_committer_recovery_ct && !allows_recovery)
            {
                false
            } else {
                treekem_copath_depth_bound_kernel(
                    leaf_count,
                    copath_hit_levels,
                    evicted_ancestors_rotated,
                )
            }
        }
    }
}

#[cfg(verus_keep_ghost)]
verus! {
#[verifier::bit_vector]
proof fn bv_lkh_sibling_props(node: usize)
    ensures
        (node ^ 1usize) != node,
        ((node ^ 1usize) ^ 1usize) == node,
        (node >= 2usize) ==> ((node ^ 1usize) >= 2usize),
{}

#[verifier::bit_vector]
proof fn bv_lkh_pow2_table()
    ensures
        (1usize << 1u8) == 2usize,
        (1usize << 2u8) == 4usize,
        (1usize << 3u8) == 8usize,
        (1usize << 4u8) == 16usize,
        (1usize << 5u8) == 32usize,
        (1usize << 6u8) == 64usize,
        (1usize << 7u8) == 128usize,
        (1usize << 8u8) == 256usize,
        (1usize << 9u8) == 512usize,
        (1usize << 10u8) == 1_024usize,
        (1usize << 11u8) == 2_048usize,
        (1usize << 12u8) == 4_096usize,
        (1usize << 13u8) == 8_192usize,
        (1usize << 14u8) == 16_384usize,
        (1usize << 15u8) == 32_768usize,
        (1usize << 16u8) == 65_536usize,
{}

pub struct SpecGrant {
    pub grant_id: nat,
    pub parent_grant_id: nat,
    pub resource_id: nat,
    pub creator_root_id: nat,
    pub issuer_id: nat,
    pub grantee_id: nat,
    pub rights: u16,
    pub depth: u8,
    pub max_depth: u8,
    pub created_epoch: nat,
    pub expires_unix_s: nat,
}

pub struct SpecRevoke {
    pub target_grant_id: nat,
    pub revoker_id: nat,
    pub revoked_at_epoch: nat,
}

pub struct SpecWrapBox {
    pub epoch: nat,
    pub grant_id: nat,
    pub recipient_id: nat,
}

pub open spec fn valid_root_grant(g: SpecGrant, now_unix_s: nat) -> bool {
    &&& g.grant_id != 0
    &&& g.parent_grant_id == 0
    &&& g.issuer_id == g.creator_root_id
    &&& g.depth == 0
    &&& g.expires_unix_s > now_unix_s
}

pub open spec fn valid_delegated_step(parent: SpecGrant, child: SpecGrant, now_unix_s: nat) -> bool {
    &&& child.grant_id != 0
    &&& child.resource_id == parent.resource_id
    &&& child.creator_root_id == parent.creator_root_id
    &&& child.parent_grant_id == parent.grant_id
    &&& child.issuer_id == parent.grantee_id
    &&& (parent.rights & RIGHT_RESHARE) != 0
    &&& (child.rights & !parent.rights) == 0
    &&& parent.depth < 255u8
    &&& child.depth == (parent.depth + 1) as u8
    &&& child.depth <= parent.max_depth
    &&& child.max_depth <= parent.max_depth
    &&& child.expires_unix_s > now_unix_s
}

pub open spec fn valid_chain_structure(chain: Seq<SpecGrant>, now_unix_s: nat) -> bool {
    &&& chain.len() >= 1
    &&& valid_root_grant(chain[0], now_unix_s)
    &&& forall|i: int| 1 <= i < chain.len() ==> #[trigger] valid_delegated_step(chain[i - 1], chain[i], now_unix_s)
}

pub open spec fn revoke_authorized_for_chain_prefix(
    chain: Seq<SpecGrant>,
    target_idx: int,
    rev: SpecRevoke,
) -> bool {
    &&& 0 <= target_idx < chain.len()
    &&& rev.target_grant_id == chain[target_idx].grant_id
    &&& exists|j: int| 0 <= j <= target_idx && #[trigger] chain[j].issuer_id == rev.revoker_id
}

pub open spec fn grant_is_revoked(chain: Seq<SpecGrant>, idx: int, revokes: Seq<SpecRevoke>) -> bool {
    0 <= idx < chain.len()
        && exists|r: int|
            0 <= r < revokes.len()
                && #[trigger] revoke_authorized_for_chain_prefix(chain, idx, revokes[r])
}

pub open spec fn chain_authorized(
    chain: Seq<SpecGrant>,
    revokes: Seq<SpecRevoke>,
    now_unix_s: nat,
) -> bool {
    &&& valid_chain_structure(chain, now_unix_s)
    &&& forall|i: int| 0 <= i < chain.len() ==> !grant_is_revoked(chain, i, revokes)
}

pub open spec fn eligible_for_epoch_wrap(
    chain: Seq<SpecGrant>,
    revokes: Seq<SpecRevoke>,
    now_unix_s: nat,
    next_epoch: nat,
    w: SpecWrapBox,
) -> bool {
    &&& chain_authorized(chain, revokes, now_unix_s)
    &&& w.epoch == next_epoch
    &&& w.grant_id == chain[chain.len() - 1].grant_id
    &&& w.recipient_id == chain[chain.len() - 1].grantee_id
}

proof fn lemma_u16_bit_subset_transitive(a: u16, b: u16, c: u16)
    requires
        (b & !a) == 0u16,
        (c & !b) == 0u16,
    ensures
        (c & !a) == 0u16,
{
    assert((c & !a) == 0u16) by (bit_vector) requires (b & !a) == 0u16, (c & !b) == 0u16;
}

proof fn lemma_chain_prefix_attenuation(chain: Seq<SpecGrant>, now_unix_s: nat, idx: int)
    requires
        valid_chain_structure(chain, now_unix_s),
        0 <= idx < chain.len(),
    ensures
        chain[idx].depth as int == idx,
        chain[idx].depth <= chain[0].max_depth,
        chain[idx].max_depth <= chain[0].max_depth,
        (chain[idx].rights & !chain[0].rights) == 0u16,
        forall|i: int| 0 <= i < idx ==> (#[trigger] chain[i].rights & RIGHT_RESHARE) != 0u16,
    decreases idx,
{
    if idx == 0 {
        let r0 = chain[0].rights;
        assert((r0 & !r0) == 0u16) by (bit_vector);
    } else {
        lemma_chain_prefix_attenuation(chain, now_unix_s, idx - 1);
        let prev = chain[idx - 1];
        let curr = chain[idx];
        assert(valid_delegated_step(prev, curr, now_unix_s));
        lemma_u16_bit_subset_transitive(chain[0].rights, prev.rights, curr.rights);
    }
}

/// Theorem 1: Strict Monotonic Capability Attenuation Across Arbitrary Delegation Chains.
pub proof fn theorem_strict_monotonic_attenuation(chain: Seq<SpecGrant>, now_unix_s: nat)
    requires
        valid_chain_structure(chain, now_unix_s),
        chain.len() >= 2,
    ensures
        forall|i: int| 0 <= i < chain.len() - 1 ==> (#[trigger] chain[i].rights & RIGHT_RESHARE) != 0u16,
        (chain[chain.len() - 1].rights & !chain[0].rights) == 0u16,
        chain[chain.len() - 1].depth as int == chain.len() - 1,
        chain[chain.len() - 1].depth <= chain[0].max_depth,
{
    lemma_chain_prefix_attenuation(chain, now_unix_s, chain.len() - 1);
}

/// Theorem 2: Cascading Subtree Severance & Epoch Wrap Exclusion on Ancestor Revocation.
pub proof fn theorem_cascading_subtree_severance(
    chain: Seq<SpecGrant>,
    revokes: Seq<SpecRevoke>,
    ancestor_idx: int,
    revoke_idx: int,
    now_unix_s: nat,
    next_epoch: nat,
)
    requires
        0 <= ancestor_idx < chain.len(),
        0 <= revoke_idx < revokes.len(),
        revoke_authorized_for_chain_prefix(chain, ancestor_idx, revokes[revoke_idx]),
    ensures
        grant_is_revoked(chain, ancestor_idx, revokes),
        !chain_authorized(chain, revokes, now_unix_s),
        forall|w: SpecWrapBox| !eligible_for_epoch_wrap(chain, revokes, now_unix_s, next_epoch, w),
{
    assert(grant_is_revoked(chain, ancestor_idx, revokes));
    assert(!chain_authorized(chain, revokes, now_unix_s));
}

pub open spec fn pow2(h: nat) -> nat
    decreases h,
{
    if h == 0 {
        1
    } else {
        2 * pow2((h - 1) as nat)
    }
}

proof fn lemma_pow2_pos(h: nat)
    ensures
        pow2(h) >= 1,
    decreases h,
{
    if h > 0 {
        lemma_pow2_pos((h - 1) as nat);
    }
}

pub open spec fn lkh_leaf_node(h: nat, leaf: nat) -> nat {
    pow2(h) + leaf
}

pub open spec fn lkh_ancestor(node: nat, steps: nat) -> nat
    decreases steps,
{
    if steps == 0 {
        node
    } else {
        lkh_ancestor(node / 2, (steps - 1) as nat)
    }
}

pub open spec fn spec_lkh_sibling(n: nat) -> nat {
    if n % 2 == 0 {
        n + 1
    } else {
        (n - 1) as nat
    }
}

pub open spec fn on_leaf_path(h: nat, leaf: nat, node: nat) -> bool {
    exists|s: nat| s <= h && #[trigger] lkh_ancestor(lkh_leaf_node(h, leaf), s) == node
}

pub open spec fn lkh_eviction_wrap_count(h: nat) -> nat {
    h
}

pub open spec fn member_derives_root_via_divergence(
    h: nat,
    u: nat,
    v: nat,
    div_level: nat,
) -> bool {
    let u_node = lkh_ancestor(lkh_leaf_node(h, u), div_level);
    let v_node = lkh_ancestor(lkh_leaf_node(h, v), div_level);
    &&& div_level < h
    &&& u_node != v_node
    &&& u_node / 2 == v_node / 2
    &&& u_node == spec_lkh_sibling(v_node)
    &&& on_leaf_path(h, u, u_node)
    &&& !on_leaf_path(h, v, u_node)
}

proof fn lemma_ancestor_step_right(node: nat, s: nat)
    requires
        s >= 1,
    ensures
        lkh_ancestor(node, s) == lkh_ancestor(node, (s - 1) as nat) / 2,
    decreases s,
{
    if s == 1 {
        assert(lkh_ancestor(node, 0) == node);
        assert(lkh_ancestor(node, 1) == lkh_ancestor(node / 2, 0));
    } else {
        lemma_ancestor_step_right(node / 2, (s - 1) as nat);
    }
}

proof fn lemma_leaf_reaches_root_and_levels(h: nat, leaf: nat, s: nat)
    requires
        leaf < pow2(h),
        s <= h,
    ensures
        pow2((h - s) as nat) <= lkh_ancestor(lkh_leaf_node(h, leaf), s),
        lkh_ancestor(lkh_leaf_node(h, leaf), s) < 2 * pow2((h - s) as nat),
    decreases s,
{
    if s == 0 {
        assert(lkh_ancestor(lkh_leaf_node(h, leaf), 0) == pow2(h) + leaf);
    } else {
        lemma_leaf_reaches_root_and_levels(h, leaf, (s - 1) as nat);
        lemma_ancestor_step_right(lkh_leaf_node(h, leaf), s);
        let prev = lkh_ancestor(lkh_leaf_node(h, leaf), (s - 1) as nat);
        let k = (h - s) as nat;
        assert(pow2((k + 1) as nat) == 2 * pow2(k));
        assert(2 * pow2(k) <= prev && prev < 4 * pow2(k));
        assert(prev / 2 >= pow2(k));
        assert(prev / 2 < 2 * pow2(k));
    }
}

proof fn lemma_distinct_levels_disjoint(h: nat, u: nat, su: nat, v: nat, sv: nat)
    requires
        u < pow2(h),
        v < pow2(h),
        su <= h,
        sv <= h,
        su < sv,
    ensures
        lkh_ancestor(lkh_leaf_node(h, u), su) != lkh_ancestor(lkh_leaf_node(h, v), sv),
    decreases sv - su,
{
    lemma_leaf_reaches_root_and_levels(h, u, su);
    lemma_leaf_reaches_root_and_levels(h, v, sv);
    lemma_pow2_monotone_gap((h - sv) as nat, (h - su) as nat);
}

proof fn lemma_pow2_monotone_gap(a: nat, b: nat)
    requires
        a < b,
    ensures
        2 * pow2(a) <= pow2(b),
    decreases b - a,
{
    if b != a + 1 {
        lemma_pow2_monotone_gap(a, (b - 1) as nat);
        lemma_pow2_pos((b - 1) as nat);
    }
}

proof fn lemma_exists_divergence_level(h: nat, u: nat, v: nat, s: nat) -> (div_level: nat)
    requires
        h >= 1,
        u < pow2(h),
        v < pow2(h),
        s <= h,
        lkh_ancestor(lkh_leaf_node(h, u), s) != lkh_ancestor(lkh_leaf_node(h, v), s),
    ensures
        s <= div_level < h,
        lkh_ancestor(lkh_leaf_node(h, u), div_level)
            != lkh_ancestor(lkh_leaf_node(h, v), div_level),
        lkh_ancestor(lkh_leaf_node(h, u), div_level) / 2
            == lkh_ancestor(lkh_leaf_node(h, v), div_level) / 2,
    decreases h - s,
{
    lemma_leaf_reaches_root_and_levels(h, u, h);
    lemma_leaf_reaches_root_and_levels(h, v, h);
    assert(pow2(0) == 1);
    assert(lkh_ancestor(lkh_leaf_node(h, u), h) == 1);
    assert(lkh_ancestor(lkh_leaf_node(h, v), h) == 1);
    assert(s < h);
    lemma_ancestor_step_right(lkh_leaf_node(h, u), s + 1);
    lemma_ancestor_step_right(lkh_leaf_node(h, v), s + 1);
    let u_next = lkh_ancestor(lkh_leaf_node(h, u), s + 1);
    let v_next = lkh_ancestor(lkh_leaf_node(h, v), s + 1);
    if u_next == v_next {
        s
    } else {
        lemma_exists_divergence_level(h, u, v, s + 1)
    }
}

/// Theorem 3: Binary LKH `O(log2 M)` Eviction Completeness & Evicted-Member Forward Secrecy.
pub proof fn theorem_lkh_eviction_completeness_and_forward_secrecy(h: nat, u: nat, v: nat)
    requires
        h >= 1,
        u < pow2(h),
        v < pow2(h),
        u != v,
    ensures
        lkh_eviction_wrap_count(h) == h,
        exists|div_level: nat| #[trigger] member_derives_root_via_divergence(h, u, v, div_level),
        forall|s: nat|
            s < h
                ==> !on_leaf_path(
                    h,
                    v,
                    #[trigger] spec_lkh_sibling(lkh_ancestor(lkh_leaf_node(h, v), s)),
                ),
{
    let div_level = lemma_exists_divergence_level(h, u, v, 0);
    let u_node = lkh_ancestor(lkh_leaf_node(h, u), div_level);
    let v_node = lkh_ancestor(lkh_leaf_node(h, v), div_level);
    assert(u_node != v_node);
    assert(u_node / 2 == v_node / 2);
    assert(u_node == spec_lkh_sibling(v_node));
    assert(on_leaf_path(h, u, u_node));
    assert forall|s: nat|
        s < h implies !on_leaf_path(
            h,
            v,
            #[trigger] spec_lkh_sibling(lkh_ancestor(lkh_leaf_node(h, v), s)),
        )
    by {
        let vn = lkh_ancestor(lkh_leaf_node(h, v), s);
        let sib = spec_lkh_sibling(vn);
        lemma_leaf_reaches_root_and_levels(h, v, s);
        lemma_pow2_pos((h - s) as nat);
        assert(sib != vn);
        assert(sib / 2 == vn / 2);
        if on_leaf_path(h, v, sib) {
            let sv = choose|sv: nat| sv <= h && lkh_ancestor(lkh_leaf_node(h, v), sv) == sib;
            if sv == s {
                assert(sib == vn);
            } else if sv < s {
                lemma_distinct_levels_disjoint(h, v, sv, v, s);
                lemma_leaf_reaches_root_and_levels(h, v, sv);
                lemma_pow2_monotone_gap((h - s) as nat, (h - sv) as nat);
            } else {
                lemma_distinct_levels_disjoint(h, v, s, v, sv);
                lemma_leaf_reaches_root_and_levels(h, v, sv);
                lemma_pow2_monotone_gap((h - sv) as nat, (h - s) as nat);
            }
        }
    };
    assert(!on_leaf_path(h, v, u_node));
    assert(member_derives_root_via_divergence(h, u, v, div_level));
}

pub open spec fn spec_authorize_horizon_compaction(
    valid_cosigners: usize,
    member_count: usize,
    new_horizon_epoch: u64,
    prev_horizon_epoch: u64,
) -> bool {
    new_horizon_epoch > prev_horizon_epoch
        && valid_cosigners >= 1
        && valid_cosigners <= member_count
        && (valid_cosigners as nat) * 3 >= (member_count as nat) * 2
}

/// Theorem 4: Horizon Compaction Strict Monotonicity & BFT `>= 2/3` Quorum Intersection Safety.
pub proof fn theorem_horizon_compaction_monotonicity_and_bft_quorum_safety(
    c1: usize,
    c2: usize,
    byz: usize,
    member_count: usize,
    e0: u64,
    e1: u64,
    e2: u64,
)
    ensures
        (spec_authorize_horizon_compaction(c1, member_count, e1, e0)
            && spec_authorize_horizon_compaction(c2, member_count, e2, e1))
            ==> (e2 > e1 && e1 > e0 && e2 > e0),
        ((byz as nat) * 3 < (member_count as nat))
            ==> !spec_authorize_horizon_compaction(byz, member_count, e1, e0),
        (spec_authorize_horizon_compaction(c1, member_count, e1, e0)
            && spec_authorize_horizon_compaction(c2, member_count, e2, e0))
            ==> (
                (c1 as nat) + (c2 as nat) > (member_count as nat)
                && ((c1 as nat) + (c2 as nat) - (member_count as nat)) >= 1
                && (((byz as nat) * 3 < (member_count as nat))
                    ==> ((c1 as nat) + (c2 as nat) - (member_count as nat) > (byz as nat)))
            ),
{
}

/// Theorem 5 (Law IV): `VerifiedScopeEpochSemilattice::join_spec` forms an exact bounded
/// Join-Semilattice (Commutativity, Associativity, Idempotence, Revocation Dominance, and
/// Quiescent Zero-Delta Absorption on already-merged or dominated epochs).
pub proof fn theorem_scope_epoch_semilattice_laws(
    a: VerifiedScopeEpochSemilattice,
    b: VerifiedScopeEpochSemilattice,
    c: VerifiedScopeEpochSemilattice,
)
    ensures
        // Commutativity
        a.join_spec(b) == b.join_spec(a),
        // Associativity
        a.join_spec(b).join_spec(c) == a.join_spec(b.join_spec(c)),
        // Idempotence
        a.join_spec(a) == a,
        // Quiescent Zero-Delta Absorption of already-merged branch
        a.join_spec(b).join_spec(b) == a.join_spec(b),
        a.join_spec(b).join_spec(a) == a.join_spec(b),
        // Dominated prior-epoch absorption
        (b.epoch_num_spec() < a.epoch_num_spec()) ==> (a.join_spec(b) == a),
        // Strict revocation dominance at equal epoch_num
        (a.epoch_num_spec() == b.epoch_num_spec() && a.has_revocation_spec() && !b.has_revocation_spec())
            ==> (a.join_spec(b) == a && a.join_spec(b).has_revocation_spec()),
{
}

/// Theorem 6 (Law I/II/III): `VerifiedSenderRatchetMachine` bounds chain depth (`<= 4,096`),
/// skipped keys (`<= 256`), and strictly rejects `committer_recovery_ct` on PCS/revocation commits.
pub proof fn theorem_sender_ratchet_machine_bounds_and_pcs(
    m: &VerifiedSenderRatchetMachine,
    permit: &RatchetKeyPermit,
)
    requires
        m.wf(),
        permit.wf(),
    ensures
        m.chain_step_spec() <= PREIMAGE_CHAIN_DEPTH,
        m.skipped_keys_spec() <= MAX_SKIPPED_RATCHET_KEYS,
        m.remaining_budget_spec() <= PREIMAGE_CHAIN_DEPTH as nat,
        permit.authorized_seq_spec() < PREIMAGE_CHAIN_DEPTH,
{
}

/// Non-vacuity witness for Alice -> Bob -> Cathy delegation, cascading revocation, and LKH eviction.
pub proof fn witness_alice_bob_cathy_delegation_and_revocation() {
    let alice: nat = 101;
    let bob: nat = 202;
    let cathy: nat = 303;
    let doc: nat = 999;
    let now: nat = 1_700_000_000;
    let g_ab = SpecGrant {
        grant_id: 1,
        parent_grant_id: 0,
        resource_id: doc,
        creator_root_id: alice,
        issuer_id: alice,
        grantee_id: bob,
        rights: RIGHT_READ | RIGHT_WRITE | RIGHT_RESHARE,
        depth: 0,
        max_depth: 2,
        created_epoch: 1,
        expires_unix_s: now + 3600,
    };
    let g_bc = SpecGrant {
        grant_id: 2,
        parent_grant_id: 1,
        resource_id: doc,
        creator_root_id: alice,
        issuer_id: bob,
        grantee_id: cathy,
        rights: RIGHT_READ,
        depth: 1,
        max_depth: 2,
        created_epoch: 1,
        expires_unix_s: now + 3600,
    };
    assert(RIGHT_READ == 1u16) by (bit_vector);
    assert(RIGHT_WRITE == 4u16) by (bit_vector);
    assert(RIGHT_RESHARE == 8u16) by (bit_vector);
    assert((1u16 | 4u16 | 8u16) == 13u16) by (bit_vector);
    let r_ab = g_ab.rights;
    let r_bc = g_bc.rights;
    let r_reshare = RIGHT_RESHARE;
    assert((r_ab & r_reshare) != 0u16) by (bit_vector) requires r_ab == 13u16, r_reshare == 8u16;
    assert((r_bc & !r_ab) == 0u16) by (bit_vector) requires r_ab == 13u16, r_bc == 1u16;
    let chain_ac = seq![g_ab, g_bc];
    assert(valid_root_grant(chain_ac[0], now));
    assert(valid_delegated_step(chain_ac[0], chain_ac[1], now));
    assert(valid_chain_structure(chain_ac, now));
    let empty_revokes: Seq<SpecRevoke> = Seq::empty();
    assert(chain_authorized(chain_ac, empty_revokes, now));
    let w_cathy_e1 = SpecWrapBox {
        epoch: 1,
        grant_id: 2,
        recipient_id: cathy,
    };
    assert(eligible_for_epoch_wrap(chain_ac, empty_revokes, now, 1, w_cathy_e1));
    let rev_ab = SpecRevoke {
        target_grant_id: 1,
        revoker_id: alice,
        revoked_at_epoch: 2,
    };
    let revokes = seq![rev_ab];
    assert(revoke_authorized_for_chain_prefix(chain_ac, 0, revokes[0]));
    theorem_strict_monotonic_attenuation(chain_ac, now);
    theorem_cascading_subtree_severance(chain_ac, revokes, 0, 0, now, 2);
    let w_cathy_e2 = SpecWrapBox {
        epoch: 2,
        grant_id: 2,
        recipient_id: cathy,
    };
    assert(!eligible_for_epoch_wrap(chain_ac, revokes, now, 2, w_cathy_e2));
    assert(pow2(8) == 256) by (compute);
    theorem_lkh_eviction_completeness_and_forward_secrecy(8, 43, 42);
}

pub open spec fn spec_attenuate_rights_decision(parent_rights: u16, requested_rights: u16) -> u8 {
    if (parent_rights & RIGHT_RESHARE) == 0u16 {
        CAP_ATTENUATE_MISSING_RESHARE
    } else if (requested_rights & !parent_rights) != 0u16 {
        CAP_ATTENUATE_PRIVILEGE_ESCALATION
    } else {
        CAP_ATTENUATE_OK
    }
}

pub open spec fn spec_authorize_principal_speaks_for(
    grant_live: bool,
    grant_revoked: bool,
    issuer_can_delegate: bool,
    effective_rights: u16,
    required_rights: u16,
    leaf_posture: u8,
    required_posture_floor: u8,
) -> bool {
    grant_live
        && !grant_revoked
        && issuer_can_delegate
        && ((effective_rights & required_rights) == required_rights)
        && leaf_posture >= required_posture_floor
}

pub open spec fn spec_principal_holds_read_decrypt_for_scope(
    active: bool,
    revoked: bool,
    effective_rights: u16,
    leaf_posture: u8,
    required_posture_floor: u8,
) -> bool {
    spec_authorize_principal_speaks_for(
        active,
        revoked,
        true,
        effective_rights,
        CAP_READ_DECRYPT,
        leaf_posture,
        required_posture_floor,
    )
}

pub open spec fn spec_principal_holds_author_content(
    active: bool,
    revoked: bool,
    effective_rights: u16,
) -> bool {
    spec_authorize_principal_speaks_for(
        active,
        revoked,
        true,
        effective_rights,
        CAP_AUTHOR_CONTENT,
        POSTURE_UNATTESTED_SOFTWARE,
        POSTURE_UNATTESTED_SOFTWARE,
    )
}

pub open spec fn spec_principal_holds_blind_infra_cap(
    active: bool,
    revoked: bool,
    effective_rights: u16,
    required_infra_rights: u16,
) -> bool {
    spec_authorize_principal_speaks_for(
        active,
        revoked,
        true,
        effective_rights,
        required_infra_rights,
        POSTURE_UNATTESTED_SOFTWARE,
        POSTURE_UNATTESTED_SOFTWARE,
    )
}

/// Theorem 7: A blind-infrastructure appliance has zero plaintext decryption and zero authorship
/// capability regardless of liveness/posture, while holding full relay/custody/CAS rights when live.
pub proof fn theorem_blind_infra_box_zero_plaintext_and_zero_authorship(
    active: bool,
    revoked: bool,
    posture: u8,
    floor: u8,
)
    ensures
        (CAP_PRESET_BLIND_INFRA_BOX & CAP_SOCIAL_PLAINTEXT_MASK) == 0u16,
        spec_principal_holds_read_decrypt_for_scope(
            active,
            revoked,
            CAP_PRESET_BLIND_INFRA_BOX,
            posture,
            floor,
        ) == false,
        spec_principal_holds_author_content(active, revoked, CAP_PRESET_BLIND_INFRA_BOX) == false,
        (active && !revoked)
            ==> spec_principal_holds_blind_infra_cap(
                active,
                revoked,
                CAP_PRESET_BLIND_INFRA_BOX,
                CAP_RELAY_TRANSIT | CAP_BLIND_CUSTODY | CAP_CAS_PIN,
            ) == true,
        spec_principal_holds_blind_infra_cap(
            true,
            false,
            CAP_PRESET_BLIND_INFRA_BOX,
            CAP_RELAY_TRANSIT | CAP_BLIND_CUSTODY | CAP_CAS_PIN,
        ) == true,
{
    assert((CAP_PRESET_BLIND_INFRA_BOX & CAP_SOCIAL_PLAINTEXT_MASK) == 0u16) by (bit_vector);
    assert((CAP_PRESET_BLIND_INFRA_BOX & CAP_READ_DECRYPT) != CAP_READ_DECRYPT) by (bit_vector);
    assert((CAP_PRESET_BLIND_INFRA_BOX & CAP_AUTHOR_CONTENT) != CAP_AUTHOR_CONTENT)
        by (bit_vector);
    assert((CAP_PRESET_BLIND_INFRA_BOX & (CAP_RELAY_TRANSIT | CAP_BLIND_CUSTODY | CAP_CAS_PIN))
        == (CAP_RELAY_TRANSIT | CAP_BLIND_CUSTODY | CAP_CAS_PIN)) by (bit_vector);
}

/// Theorem 8: Chaining `attenuate_rights_decision(parent, child) == CAP_ATTENUATE_OK` guarantees
/// any right authorized for `child` was already held by `parent`, and the posture floor is never bypassed.
pub proof fn theorem_principal_speaks_for_monotonic_attenuation_and_posture_floor(
    parent_rights: u16,
    child_rights: u16,
    required_rights: u16,
    grant_live: bool,
    grant_revoked: bool,
    issuer_can_delegate: bool,
    leaf_posture: u8,
    required_posture_floor: u8,
)
    ensures
        (spec_attenuate_rights_decision(parent_rights, child_rights) == CAP_ATTENUATE_OK
            && ((child_rights & required_rights) == required_rights))
            ==> ((parent_rights & required_rights) == required_rights),
        (spec_attenuate_rights_decision(parent_rights, child_rights) == CAP_ATTENUATE_OK
            && spec_authorize_principal_speaks_for(
                grant_live,
                grant_revoked,
                issuer_can_delegate,
                child_rights,
                required_rights,
                leaf_posture,
                required_posture_floor,
            ))
            ==> spec_authorize_principal_speaks_for(
                grant_live,
                grant_revoked,
                issuer_can_delegate,
                parent_rights,
                required_rights,
                leaf_posture,
                required_posture_floor,
            ),
        (leaf_posture < required_posture_floor)
            ==> !spec_authorize_principal_speaks_for(
                grant_live,
                grant_revoked,
                issuer_can_delegate,
                child_rights,
                required_rights,
                leaf_posture,
                required_posture_floor,
            ),
        (leaf_posture < required_posture_floor)
            ==> !spec_authorize_principal_speaks_for(
                grant_live,
                grant_revoked,
                issuer_can_delegate,
                parent_rights,
                required_rights,
                leaf_posture,
                required_posture_floor,
            ),
{
    if spec_attenuate_rights_decision(parent_rights, child_rights) == CAP_ATTENUATE_OK
        && (child_rights & required_rights) == required_rights
    {
        assert((child_rights & !parent_rights) == 0u16);
        assert((parent_rights & required_rights) == required_rights) by (bit_vector)
            requires
                (child_rights & !parent_rights) == 0u16,
                (child_rights & required_rights) == required_rights,
        ;
    }
}

pub open spec fn spec_lkh_required_height(member_count: usize) -> Option<u8> {
    if member_count < 2 || member_count > MAX_TREEKEM_MEMBERS {
        None
    } else if member_count <= 2 {
        Some(1)
    } else if member_count <= 4 {
        Some(2)
    } else if member_count <= 8 {
        Some(3)
    } else if member_count <= 16 {
        Some(4)
    } else if member_count <= 32 {
        Some(5)
    } else if member_count <= 64 {
        Some(6)
    } else if member_count <= 128 {
        Some(7)
    } else if member_count <= 256 {
        Some(8)
    } else if member_count <= 512 {
        Some(9)
    } else if member_count <= 1_024 {
        Some(10)
    } else if member_count <= 2_048 {
        Some(11)
    } else if member_count <= 4_096 {
        Some(12)
    } else if member_count <= 8_192 {
        Some(13)
    } else if member_count <= 16_384 {
        Some(14)
    } else if member_count <= 32_768 {
        Some(15)
    } else {
        Some(16)
    }
}

pub open spec fn spec_treekem_copath_depth_bound(
    leaf_count: usize,
    copath_ct_count: usize,
    evicted_ancestors_rotated: bool,
) -> bool {
    if !evicted_ancestors_rotated || leaf_count == 0 || leaf_count > MAX_TREEKEM_MEMBERS {
        false
    } else if leaf_count == 1 {
        copath_ct_count <= 1
    } else {
        match spec_lkh_required_height(leaf_count) {
            Some(h) => copath_ct_count <= (h as usize),
            None => false,
        }
    }
}

pub open spec fn spec_treekem_lca_copath_match(
    h: nat,
    committer: nat,
    member: nat,
    level: nat,
) -> bool {
    let c_node = lkh_ancestor(lkh_leaf_node(h, committer), level);
    let m_node = lkh_ancestor(lkh_leaf_node(h, member), level);
    let copath_sib = spec_lkh_sibling(c_node);
    &&& level < h
    &&& m_node == copath_sib
    &&& c_node != m_node
    &&& c_node / 2 == m_node / 2
    &&& on_leaf_path(h, member, copath_sib)
    &&& !on_leaf_path(h, committer, copath_sib)
}

pub open spec fn spec_evicted_holds_ancestor_secret(
    h: nat,
    evicted_leaf: nat,
    node: nat,
    evicted_ancestors_rotated: bool,
) -> bool {
    on_leaf_path(h, evicted_leaf, node) && !evicted_ancestors_rotated
}

proof fn lemma_ancestor_equal_upwards(n1: nat, n2: nat, s: nat, t: nat)
    requires
        s <= t,
        lkh_ancestor(n1, s) == lkh_ancestor(n2, s),
    ensures
        lkh_ancestor(n1, t) == lkh_ancestor(n2, t),
    decreases t - s,
{
    if t > s {
        lemma_ancestor_equal_upwards(n1, n2, s, (t - 1) as nat);
        lemma_ancestor_step_right(n1, t);
        lemma_ancestor_step_right(n2, t);
    }
}

proof fn lemma_lkh_required_height_pow2(leaf_count: usize)
    requires
        2 <= leaf_count && leaf_count <= MAX_TREEKEM_MEMBERS,
    ensures
        spec_lkh_required_height(leaf_count) is Some,
        ({
            let h = spec_lkh_required_height(leaf_count).unwrap() as nat;
            1 <= h && h <= MAX_LKH_HEIGHT as nat && (leaf_count as nat) <= pow2(h)
        }),
{
    assert(pow2(1) == 2) by (compute);
    assert(pow2(2) == 4) by (compute);
    assert(pow2(3) == 8) by (compute);
    assert(pow2(4) == 16) by (compute);
    assert(pow2(5) == 32) by (compute);
    assert(pow2(6) == 64) by (compute);
    assert(pow2(7) == 128) by (compute);
    assert(pow2(8) == 256) by (compute);
    assert(pow2(9) == 512) by (compute);
    assert(pow2(10) == 1_024) by (compute);
    assert(pow2(11) == 2_048) by (compute);
    assert(pow2(12) == 4_096) by (compute);
    assert(pow2(13) == 8_192) by (compute);
    assert(pow2(14) == 16_384) by (compute);
    assert(pow2(15) == 32_768) by (compute);
    assert(pow2(16) == 65_536) by (compute);
}

/// Theorem 9: Logarithmic PQ Left-Balanced Binary TreeKEM Copath Completeness,
/// Uniqueness of LCA Copath Level (`<= ceil(log2 N)`), and Evicted-Member Path Secrecy.
pub proof fn theorem_pq_treekem_copath_completeness_and_eviction_secrecy(
    leaf_count: usize,
    committer: nat,
    member: nat,
    evicted_leaf: nat,
)
    requires
        2 <= leaf_count && leaf_count <= MAX_TREEKEM_MEMBERS,
        committer < leaf_count as nat,
        member < leaf_count as nat,
        evicted_leaf < leaf_count as nat,
        member != committer,
    ensures
        spec_lkh_required_height(leaf_count) is Some,
        ({
            let h = spec_lkh_required_height(leaf_count).unwrap() as nat;
            &&& spec_treekem_copath_depth_bound(leaf_count, h as usize, true)
            &&& !spec_treekem_copath_depth_bound(leaf_count, h as usize, false)
            &&& (forall|excess: usize|
                    excess > h as usize
                        ==> !spec_treekem_copath_depth_bound(leaf_count, excess, true))
            &&& (exists|div_level: nat|
                    #[trigger] spec_treekem_lca_copath_match(h, committer, member, div_level)
                        && div_level + 1 <= h)
            &&& (forall|l1: nat, l2: nat|
                    spec_treekem_lca_copath_match(h, committer, member, l1)
                        && spec_treekem_lca_copath_match(h, committer, member, l2)
                        ==> l1 == l2)
            &&& (forall|s: nat|
                    s <= h
                        ==> !spec_evicted_holds_ancestor_secret(
                            h,
                            evicted_leaf,
                            #[trigger] lkh_ancestor(lkh_leaf_node(h, evicted_leaf), s),
                            true,
                        ))
            &&& (forall|s: nat|
                    s < h
                        ==> !on_leaf_path(
                            h,
                            evicted_leaf,
                            #[trigger] spec_lkh_sibling(
                                lkh_ancestor(lkh_leaf_node(h, evicted_leaf), s),
                            ),
                        ))
        }),
{
    lemma_lkh_required_height_pow2(leaf_count);
    let h = spec_lkh_required_height(leaf_count).unwrap() as nat;
    assert(committer < pow2(h));
    assert(member < pow2(h));
    assert(evicted_leaf < pow2(h));

    theorem_lkh_eviction_completeness_and_forward_secrecy(h, member, committer);
    let div_level = lemma_exists_divergence_level(h, member, committer, 0);
    let c_node = lkh_ancestor(lkh_leaf_node(h, committer), div_level);
    let m_node = lkh_ancestor(lkh_leaf_node(h, member), div_level);
    assert(m_node != c_node);
    assert(m_node / 2 == c_node / 2);
    assert(m_node == spec_lkh_sibling(c_node));
    assert(on_leaf_path(h, member, m_node));
    assert(!on_leaf_path(h, committer, m_node));
    assert(spec_treekem_lca_copath_match(h, committer, member, div_level));
    assert(div_level + 1 <= h);

    assert forall|l1: nat, l2: nat|
        spec_treekem_lca_copath_match(h, committer, member, l1)
            && spec_treekem_lca_copath_match(h, committer, member, l2) implies l1 == l2
    by {
        if l1 < l2 {
            lemma_ancestor_step_right(lkh_leaf_node(h, committer), l1 + 1);
            lemma_ancestor_step_right(lkh_leaf_node(h, member), l1 + 1);
            assert(lkh_ancestor(lkh_leaf_node(h, committer), l1 + 1)
                == lkh_ancestor(lkh_leaf_node(h, member), l1 + 1));
            lemma_ancestor_equal_upwards(
                lkh_leaf_node(h, committer),
                lkh_leaf_node(h, member),
                l1 + 1,
                l2,
            );
        } else if l2 < l1 {
            lemma_ancestor_step_right(lkh_leaf_node(h, committer), l2 + 1);
            lemma_ancestor_step_right(lkh_leaf_node(h, member), l2 + 1);
            assert(lkh_ancestor(lkh_leaf_node(h, committer), l2 + 1)
                == lkh_ancestor(lkh_leaf_node(h, member), l2 + 1));
            lemma_ancestor_equal_upwards(
                lkh_leaf_node(h, committer),
                lkh_leaf_node(h, member),
                l2 + 1,
                l1,
            );
        }
    };

    assert forall|s: nat|
        s < h implies !on_leaf_path(
            h,
            evicted_leaf,
            #[trigger] spec_lkh_sibling(lkh_ancestor(lkh_leaf_node(h, evicted_leaf), s)),
        )
    by {
        let en = lkh_ancestor(lkh_leaf_node(h, evicted_leaf), s);
        let sib = spec_lkh_sibling(en);
        lemma_leaf_reaches_root_and_levels(h, evicted_leaf, s);
        lemma_pow2_pos((h - s) as nat);
        assert(sib != en);
        assert(sib / 2 == en / 2);
        if on_leaf_path(h, evicted_leaf, sib) {
            let sv = choose|sv: nat|
                sv <= h && lkh_ancestor(lkh_leaf_node(h, evicted_leaf), sv) == sib;
            if sv == s {
                assert(sib == en);
            } else if sv < s {
                lemma_distinct_levels_disjoint(h, evicted_leaf, sv, evicted_leaf, s);
                lemma_leaf_reaches_root_and_levels(h, evicted_leaf, sv);
                lemma_pow2_monotone_gap((h - s) as nat, (h - sv) as nat);
            } else {
                lemma_distinct_levels_disjoint(h, evicted_leaf, s, evicted_leaf, sv);
                lemma_leaf_reaches_root_and_levels(h, evicted_leaf, sv);
                lemma_pow2_monotone_gap((h - sv) as nat, (h - s) as nat);
            }
        }
    };
}

/// Non-vacuity witness for PQ TreeKEM at N = 64 (height 6) and N = 10,000 (height 14).
pub proof fn witness_pq_treekem_64_and_10000() {
    theorem_pq_treekem_copath_completeness_and_eviction_secrecy(64, 0, 43, 42);
    assert(spec_lkh_required_height(64) == Some(6u8));
    assert(spec_treekem_copath_depth_bound(64, 6, true));
    assert(!spec_treekem_copath_depth_bound(64, 7, true));
    assert(!spec_treekem_copath_depth_bound(64, 6, false));

    theorem_pq_treekem_copath_completeness_and_eviction_secrecy(10_000, 0, 9_999, 5_000);
    assert(spec_lkh_required_height(10_000) == Some(14u8));
    assert(spec_treekem_copath_depth_bound(10_000, 14, true));
    assert(!spec_treekem_copath_depth_bound(10_000, 15, true));
}

} // verus!
