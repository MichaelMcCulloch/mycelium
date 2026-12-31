// SPDX-License-Identifier: AGPL-3.0-or-later
#![cfg_attr(not(verus_keep_ghost), forbid(unsafe_code))]
#![allow(
    unexpected_cfgs,
    clippy::manual_range_contains,
    clippy::manual_clamp,
    clippy::new_without_default
)]
//! Single-AST Verus-Verified Production Execution Kernels (`mycelium-data::verified_frontier_data`).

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
    ($($(#[$meta:meta])* $vis:vis const $name:ident : $ty:ty = $val:expr ;)*) => {
        #[cfg(verus_keep_ghost)]
        verus_ghost_block! { $($(#[$meta])* $vis const $name : $ty = $val ;)* }
        $(#[cfg(not(verus_keep_ghost))] $(#[$meta])* $vis const $name : $ty = $val ;)*
    };
}

dual_consts! {
    pub const MAX_HLC_FUTURE_DRIFT_MS: u64 = 300_000;
    pub const MAX_RADAR_RTT_MS: u64 = 10_000;
    pub const MAX_PROPER_TIME_OFFSET_MS: i64 = 300_000;
    pub const CAPSULE_HEADER_BYTES: usize = 96;
    pub const RATELESS_INITIAL_PREFIX_CELLS: usize = 64;
    pub const CAPSULE_JOIN_KEEP_LOCAL: u8 = 0;
    pub const CAPSULE_JOIN_ACCEPT_REMOTE: u8 = 1;

    pub const SCOPE_POLICY_SELF_ONLY: u8 = 0;
    pub const SCOPE_POLICY_PAIR: u8 = 1;
    pub const SCOPE_POLICY_CLOSE_CONTACTS: u8 = 2;
    pub const SCOPE_POLICY_AUTHOR_CONTACTS_1HOP: u8 = 3;
    pub const SCOPE_POLICY_CONTACTS_2HOP_FOAF: u8 = 4;
    pub const SCOPE_POLICY_CONTACTS_OR_SOFT_BRIDGE: u8 = 5;
    pub const SCOPE_POLICY_EXPLICIT_RATCHET_MEMBERS: u8 = 6;
    pub const SCOPE_POLICY_EXPLICIT_ROOTS: u8 = 7;
    pub const SCOPE_POLICY_SYSTEM_CONTROL: u8 = 8;
    pub const SCOPE_POLICY_BLIND_CUSTODY: u8 = 9;
    pub const SCOPE_POLICY_PROXIMITY_ISLAND: u8 = 10;
    pub const SCOPE_POLICY_PROXIMITY_BLIND_CUSTODY: u8 = 11;
    pub const SCOPE_POLICY_UNKNOWN: u8 = 255;

    pub const LINK_MEDIUM_BLE_PROXIMITY: u8 = 1;
    pub const LINK_MEDIUM_WIFI_PROXIMITY: u8 = 2;
    pub const LINK_MEDIUM_LAN_MULTICAST: u8 = 3;
    pub const LINK_MEDIUM_WAN_OVERLAY: u8 = 4;

    pub const PROXIMITY_BASE_LOSS_Q16: u16 = 8_192;
    pub const PROXIMITY_DENSITY_ALPHA_Q16: u16 = 2_048;
    pub const PROXIMITY_CORROBORATION_BETA_Q16: u16 = 4_096;

    pub const Q16_UNIT: u64 = 65_536;
    pub const Q16_SQUARED: u64 = 4_294_967_296;
    pub const MBML_UTIL_CLAMP: u32 = 62_259;
    pub const MBML_PI_P_WEIGHT: u64 = 4;
    pub const MBML_STRICT_HOPS: u8 = 1;
    pub const MBML_HIBERNATION_MAX_SECS: u64 = 86_400;
    pub const MBML_EVICTION_ROUNDS_R: u32 = 5;

    pub const GATHERING_TTL_SECONDS: u64 = 86_400;

    pub const DEFAULT_BLOB_OSMOTIC_EQUILIBRIUM_BYTES: u64 = 268_435_456;

    pub const GROUP_INDUCTION_STATUS_PENDING: u8 = 0;
    pub const GROUP_INDUCTION_STATUS_ACCEPTED: u8 = 1;
    pub const GROUP_INDUCTION_STATUS_REJECTED: u8 = 2;

    pub const RSVP_CODE_GOING: u8 = 1;
    pub const RSVP_CODE_MAYBE: u8 = 2;
    pub const RSVP_CODE_NOT_GOING: u8 = 3;

    pub const REL_LATTICE_IMMUTABLE: u8 = 0;
    pub const REL_LATTICE_LWW_HLC: u8 = 1;
    pub const REL_LATTICE_MONOTONIC_MAX_U64: u8 = 2;
    pub const REL_LATTICE_ABSORBING_TOMBSTONE: u8 = 3;
    pub const MAX_ZSET_ABS_WEIGHT: i64 = 1_000_000_000;

    pub const MAX_REL_STORE_RECORDS: usize = 131_072;
    pub const MAX_REL_DOMINATED_ENTITIES: usize = 32_768;
    pub const MAX_REL_INDICTED_ENTITIES: usize = 16_384;
    pub const MAX_REL_CID_REFCOUNTS: usize = 16_384;
    pub const MAX_REL_ATTR_LAWS: usize = 4_096;
    pub const MAX_REL_TOMBSTONE_AUTHORS_PER_ENTITY: usize = 16;

    pub const TOMBSTONE_AUTHORITY_UNVERIFIED: u8 = 0;
    pub const TOMBSTONE_AUTHORITY_AUTHORITATIVE: u8 = 1;

    pub const MAX_RATELESS_DIGESTS: usize = 65_536;

    pub const MAX_SYMBIOSOME_CONTRACTS: usize = 1_024;
    pub const MAX_SYMBIOSOME_BALANCES: usize = 1_024;
    pub const MAX_SYMBIOSOME_HIBERNATIONS: usize = 1_024;
    pub const MAX_SYMBIOSOME_TRACKED_MISS_CONTRACTS: usize = 1_024;
    pub const MAX_SYMBIOSOME_CONSECUTIVE_MISSES_PER_CONTRACT: usize = 64;
    pub const MAX_SYMBIOSOME_LAST_AUDITED_EPOCHS: usize = 1_024;

    pub const MAX_EXODUS_CONTACTS: usize = 16_384;
    pub const MAX_EXODUS_POSTS: usize = 65_536;
    pub const MAX_EXODUS_MEDIA_TOTAL_BYTES: usize = 67_108_864;

    pub const MAX_ENTANGLED_HLC_PROPER_MS: u64 = 18_446_744_073_709_251_607;
    pub const MAX_ENTANGLED_HLC_PHYS_MS: u64 = 18_446_744_073_709_551_607;

    pub const CAPSULE_AUTH_ENVELOPE_BYTES: usize = 56;
    pub const CAPSULE_TOMBSTONE_WIRE_BYTES: usize = 152;
    pub const TRIBUNAL_CAUSAL_CONTEXT_RADIUS: usize = 5;
    pub const MAX_TRIBUNAL_BUNDLE_ENTRIES: usize = 11;

    pub const REPORT_TRACK_A_STATUTORY_CONTRABAND: u8 = 1;
    pub const REPORT_TRACK_B_VICTIM_PRIVACY_CRISIS: u8 = 2;
    pub const REPORT_TRACK_C_LABELING_AND_FLOOD: u8 = 3;
    pub const REPORT_TRACK_D_BLIND_TRIBUNAL: u8 = 4;

    pub const REPORT_CAT_CHILD_SAFETY: u8 = 1;
    pub const REPORT_CAT_TERRORISM_EXTREME_GORE: u8 = 2;
    pub const REPORT_CAT_PRIVATE_NON_CONSENSUAL_CONTENT: u8 = 3;
    pub const REPORT_CAT_UNALIVING_SELF_HARM: u8 = 4;
    pub const REPORT_CAT_PERSONAL_INFO_DOXXING: u8 = 5;
    pub const REPORT_CAT_EXPLICIT_ADULT_MEDIA: u8 = 6;
    pub const REPORT_CAT_SPAM_BOT_FLOOD: u8 = 7;
    pub const REPORT_CAT_SCAM_AND_FRAUD: u8 = 8;
    pub const REPORT_CAT_IMPERSONATION: u8 = 9;
    pub const REPORT_CAT_NOT_A_HUMAN: u8 = 10;
    pub const REPORT_CAT_ABUSE_HARASSMENT_HATE: u8 = 11;
    pub const REPORT_CAT_ILLEGAL_REGULATED_BEHAVIOR: u8 = 12;
    pub const REPORT_CAT_SELF_HARM_ENCOURAGEMENT: u8 = 13;
}

macro_rules! dual_structs {
    ($(
        $(#[$meta:meta])*
        $vis:vis struct $name:ident {
            $( $fvis:vis $fname:ident : $fty:ty ),* $(,)?
        }
    )*) => {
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
            $(#[$meta])*
            $vis struct $name {
                $( $fvis $fname : $fty, )*
            }
        )*
    };
}

dual_structs! {
    /// Verus-verified statutory & trauma firewall admission decision (`18 U.S.C. § 2252A` / GPCSSP).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct EvidenceFirewallDecision {
        pub egress_media_bytes: u64,
        pub egress_blob_key_present: bool,
        pub emit_intentional_absence_stub: bool,
        pub register_indictment_nuke_target: bool,
    }

    /// Verus-verified storage & network purge action upon finalizing a tribunal verdict.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct VerdictStorageAction {
        pub tombstone_dossier_152b: bool,
        pub tombstone_wire_bytes: usize,
        pub retained_payload_bytes: usize,
        pub network_purge_count: u32,
        pub emit_user_toast: bool,
    }
}

macro_rules! dual_linear_structs {
    ($(
        $(#[$meta:meta])*
        $vis:vis struct $name:ident {
            $( $fvis:vis $fname:ident : $fty:ty ),* $(,)?
        }
    )*) => {
        #[cfg(verus_keep_ghost)]
        verus_ghost_block! {
            $(
                #[must_use]
                #[derive(Debug, PartialEq, Eq)]
                $(#[$meta])*
                $vis struct $name {
                    $( pub $fname : $fty, )*
                }
            )*
        }
        $(
            #[cfg(not(verus_keep_ghost))]
            #[must_use]
            #[derive(Debug, PartialEq, Eq)]
            $(#[$meta])*
            $vis struct $name {
                $( $fvis $fname : $fty, )*
            }
        )*
    };
}

macro_rules! dual_impl_verified {
    ($(
        impl $ty:ident {
            $($methods:tt)*
        }
    )*) => {
        $(
            dual_impl_verified!(@impl_block $ty [ ] [ ] $($methods)*);
        )*
    };

    (@impl_block $ty:ident [ $($verus_items:tt)* ] [ $($rust_items:tt)* ]) => {
        #[cfg(verus_keep_ghost)]
        verus_ghost_block! {
            impl $ty {
                $($verus_items)*
            }
        }
        #[cfg(not(verus_keep_ghost))]
        impl $ty {
            $($rust_items)*
        }
    };

    (@impl_block $ty:ident [ $($v:tt)* ] [ $($r:tt)* ]
        $(#[$meta:meta])*
        $vis:vis open spec fn $name:ident ( & $self_tok:ident ) -> $ret_ty:ty
        $body:block
        $($rest:tt)*
    ) => {
        dual_impl_verified!(
            @impl_block $ty
            [
                $($v)*
                $(#[$meta])*
                $vis open spec fn $name ( & $self_tok ) -> $ret_ty
                $body
            ]
            [
                $($r)*
            ]
            $($rest)*
        );
    };

    (@impl_block $ty:ident [ $($v:tt)* ] [ $($r:tt)* ]
        $(#[$meta:meta])*
        $vis:vis const fn $name:ident ( & $self_tok:ident $(, $arg:ident : $arg_ty:ty )* $(,)? ) -> ( $ret_name:ident : $ret_ty:ty )
            requires [ $($req:tt)+ ]
            ensures [ $($ens:tt)+ ]
        $body:block
        $($rest:tt)*
    ) => {
        dual_impl_verified!(
            @impl_block $ty
            [
                $($v)*
                $(#[$meta])*
                $vis fn $name ( & $self_tok $(, $arg : $arg_ty )* ) -> ( $ret_name : $ret_ty )
                    requires $($req)+
                    ensures $($ens)+
                $body
            ]
            [
                $($r)*
                $(#[$meta])*
                $vis const fn $name ( & $self_tok $(, $arg : $arg_ty )* ) -> $ret_ty
                $body
            ]
            $($rest)*
        );
    };

    (@impl_block $ty:ident [ $($v:tt)* ] [ $($r:tt)* ]
        $(#[$meta:meta])*
        $vis:vis const fn $name:ident ( $self_tok:ident $(, $arg:ident : $arg_ty:ty )* $(,)? ) -> ( $ret_name:ident : $ret_ty:ty )
            requires [ $($req:tt)+ ]
            ensures [ $($ens:tt)+ ]
        $body:block
        $($rest:tt)*
    ) => {
        dual_impl_verified!(
            @impl_block $ty
            [
                $($v)*
                $(#[$meta])*
                $vis fn $name ( $self_tok $(, $arg : $arg_ty )* ) -> ( $ret_name : $ret_ty )
                    requires $($req)+
                    ensures $($ens)+
                $body
            ]
            [
                $($r)*
                $(#[$meta])*
                $vis const fn $name ( $self_tok $(, $arg : $arg_ty )* ) -> $ret_ty
                $body
            ]
            $($rest)*
        );
    };

    (@impl_block $ty:ident [ $($v:tt)* ] [ $($r:tt)* ]
        $(#[$meta:meta])*
        $vis:vis const fn $name:ident ( $( $arg:ident : $arg_ty:ty ),* $(,)? ) -> ( $ret_name:ident : $ret_ty:ty )
            requires [ $($req:tt)+ ]
            ensures [ $($ens:tt)+ ]
        $body:block
        $($rest:tt)*
    ) => {
        dual_impl_verified!(
            @impl_block $ty
            [
                $($v)*
                $(#[$meta])*
                $vis fn $name ( $( $arg : $arg_ty ),* ) -> ( $ret_name : $ret_ty )
                    requires $($req)+
                    ensures $($ens)+
                $body
            ]
            [
                $($r)*
                $(#[$meta])*
                $vis const fn $name ( $( $arg : $arg_ty ),* ) -> $ret_ty
                $body
            ]
            $($rest)*
        );
    };
}

dual_linear_structs! {
    /// Linear capability witness attesting verified author, dual-authority owner, or tribunal
    /// indictment authority (`TombstoneAuthority::Authoritative`) for entity anchor domination.
    pub struct AuthorizedTombstoneOwnerWitness {
        authority_code: u8,
        by_indictment: bool,
    }

    /// Single-AST Verus-verified Factorized-6NF Relational-Lattice Mealy machine enforcing:
    /// - Law I (`wf`): bounded record/tombstone/indictment/CID counts & 4-index cardinality invariants,
    /// - Law II: quiescent zero-delta passivity (`!accepted ==> emitted_zset_deltas == 0`),
    /// - Law III: cross-author entity domination requires a linear [`AuthorizedTombstoneOwnerWitness`].
    pub struct VerifiedRelStoreSemilattice {
        record_count: usize,
        live_count: usize,
        tombstone_count: usize,
        eav_count: usize,
        ave_count: usize,
        tea_count: usize,
        dominated_entity_count: usize,
        indicted_entity_count: usize,
        cid_refcount_entries: usize,
        mutation_seq: u64,
    }

    /// Single-AST Verus-verified 1-hop MBML Symbiosome Ledger Mealy machine enforcing hard
    /// finite bounds across `contracts`, `balances`, `hibernations`, `consecutive_misses`
    /// (`<= 1,024` outer, `<= 64` misses per contract), and `last_audited_epoch_h`.
    pub struct VerifiedSymbiosomeMachine {
        contract_count: usize,
        balance_count: usize,
        hibernation_count: usize,
        tracked_miss_contracts: usize,
        max_misses_per_contract: usize,
        audited_epoch_entries: usize,
    }

    /// Single-AST Verus-verified causal `EntangledHlc` Mealy machine enforcing strict monotonic
    /// advancement (`tick_local` / `observe_remote`) and bounded Einstein-Poincare radar clamp.
    pub struct VerifiedEntangledHlcMachine {
        physical_ms: u64,
        logical: u32,
        radar_offset_ms: i64,
    }

    /// Linear `18 U.S.C. § 2252A` firewall attestation permit required to seal any
    /// `TribunalEvidenceBundle`, proving `0` bytes of contraband/media and `0` blob keys egress
    /// while attesting required `IntentionalAbsenceStub` causal markers.
    pub struct Firewall2252aCleanPermit {
        category_code: u8,
        track_code: u8,
        window_entries: u32,
        intentional_absence_stubs_emitted: u32,
        indictment_nuke_targets: u32,
        egress_contraband_media_bytes: u64,
        egress_blob_key_present: bool,
    }

    /// Single-AST Verus-verified `18 U.S.C. § 2252A` statutory & trauma firewall Mealy machine
    /// inspecting every primary and `±5` causal context slot before minting [`Firewall2252aCleanPermit`].
    pub struct Verified2252aFirewall {
        bundle_category_code: u8,
        bundle_track_code: u8,
        inspected_entries: u32,
        saw_primary_item: bool,
        intentional_absence_stubs_emitted: u32,
        indictment_nuke_targets: u32,
        egress_contraband_media_bytes: u64,
        egress_blob_key_present: bool,
    }
}

macro_rules! dual_verified {
    ($(
        $(#[$meta:meta])*
        $vis:vis fn $name:ident ( $( $arg:ident : $arg_ty:ty ),* $(,)? ) -> ( $ret_name:ident : $ret_ty:ty )
            requires [ $($req:expr),* $(,)? ]
            ensures [ $($ens:tt)+ ]
        $body:block
    )*) => {
        #[cfg(verus_keep_ghost)]
        verus_ghost_block! {
            $(
                $(#[$meta])*
                $vis fn $name ( $( $arg : $arg_ty ),* ) -> ( $ret_name : $ret_ty )
                    requires $( $req, )* true,
                    ensures $($ens)+
                $body
            )*
        }
        $(
            #[cfg(not(verus_keep_ghost))]
            $(#[$meta])*
            $vis fn $name ( $( $arg : $arg_ty ),* ) -> $ret_ty $body
        )*
    };
}

macro_rules! dual_const_verified {
    ($(
        $(#[$meta:meta])*
        $vis:vis const fn $name:ident ( $( $arg:ident : $arg_ty:ty ),* $(,)? ) -> ( $ret_name:ident : $ret_ty:ty )
            requires [ $($req:expr),* $(,)? ]
            ensures [ $($ens:tt)+ ]
        $body:block
    )*) => {
        #[cfg(verus_keep_ghost)]
        verus_ghost_block! {
            $(
                $(#[$meta])*
                $vis fn $name ( $( $arg : $arg_ty ),* ) -> ( $ret_name : $ret_ty )
                    requires $( $req, )* true,
                    ensures $($ens)+
                $body
            )*
        }
        $(
            #[cfg(not(verus_keep_ghost))]
            $(#[$meta])*
            $vis const fn $name ( $( $arg : $arg_ty ),* ) -> $ret_ty $body
        )*
    };
}

dual_const_verified! {
    #[allow(clippy::too_many_arguments)]
    #[inline] #[must_use]
    pub const fn authorize_scope_policy_kernel(
        policy_tag: u8,
        peer_is_blocked_or_revoked: bool,
        peer_is_sibling_device: bool,
        peer_is_pair_endpoint: bool,
        local_is_author: bool,
        peer_is_author: bool,
        peer_is_standing_contact: bool,
        peer_is_close_contact: bool,
        peer_is_author_attested_contact: bool,
        peer_is_foaf_2hop: bool,
        peer_is_soft_bridge: bool,
        peer_in_explicit_ratchet: bool,
        peer_in_explicit_roots: bool,
    ) -> (allow: bool)
        requires []
        ensures [
            peer_is_blocked_or_revoked ==> !allow,
            (peer_is_sibling_device && !peer_is_blocked_or_revoked && policy_tag != SCOPE_POLICY_BLIND_CUSTODY) ==> allow,
            (policy_tag == SCOPE_POLICY_SELF_ONLY) ==> (allow == (!peer_is_blocked_or_revoked && peer_is_sibling_device)),
            (policy_tag == SCOPE_POLICY_PAIR) ==> (allow == (!peer_is_blocked_or_revoked && (peer_is_sibling_device || peer_is_pair_endpoint))),
            (policy_tag == SCOPE_POLICY_CLOSE_CONTACTS) ==> (allow == (!peer_is_blocked_or_revoked && (peer_is_sibling_device || (local_is_author && peer_is_standing_contact && peer_is_close_contact)))),
            (policy_tag == SCOPE_POLICY_AUTHOR_CONTACTS_1HOP) ==> (allow == (!peer_is_blocked_or_revoked && (peer_is_sibling_device || peer_is_author || (local_is_author && peer_is_standing_contact) || (!local_is_author && peer_is_author_attested_contact)))),
            (policy_tag == SCOPE_POLICY_CONTACTS_2HOP_FOAF) ==> (allow == (!peer_is_blocked_or_revoked && (peer_is_sibling_device || peer_is_standing_contact || peer_is_foaf_2hop))),
            (policy_tag == SCOPE_POLICY_CONTACTS_OR_SOFT_BRIDGE) ==> (allow == (!peer_is_blocked_or_revoked && (peer_is_sibling_device || peer_is_standing_contact || peer_is_soft_bridge))),
            (policy_tag == SCOPE_POLICY_EXPLICIT_RATCHET_MEMBERS) ==> (allow == (!peer_is_blocked_or_revoked && (peer_is_sibling_device || peer_in_explicit_ratchet))),
            (policy_tag == SCOPE_POLICY_EXPLICIT_ROOTS) ==> (allow == (!peer_is_blocked_or_revoked && (peer_is_sibling_device || peer_in_explicit_roots))),
            (policy_tag == SCOPE_POLICY_SYSTEM_CONTROL) ==> (allow == (!peer_is_blocked_or_revoked && (peer_is_sibling_device || peer_is_standing_contact || peer_is_soft_bridge))),
            (policy_tag == SCOPE_POLICY_BLIND_CUSTODY) ==> (allow == !peer_is_blocked_or_revoked),
            (policy_tag == SCOPE_POLICY_PROXIMITY_ISLAND) ==> (allow == !peer_is_blocked_or_revoked),
            (policy_tag == SCOPE_POLICY_PROXIMITY_BLIND_CUSTODY) ==> (allow == !peer_is_blocked_or_revoked),
            (policy_tag == SCOPE_POLICY_UNKNOWN) ==> (allow == (!peer_is_blocked_or_revoked && peer_is_sibling_device)),
        ]
    {
        if peer_is_blocked_or_revoked {
            return false;
        }
        if policy_tag == SCOPE_POLICY_BLIND_CUSTODY
            || policy_tag == SCOPE_POLICY_PROXIMITY_ISLAND
            || policy_tag == SCOPE_POLICY_PROXIMITY_BLIND_CUSTODY
        {
            return true;
        }
        if peer_is_sibling_device {
            return true;
        }
        if policy_tag == SCOPE_POLICY_SELF_ONLY {
            false
        } else if policy_tag == SCOPE_POLICY_PAIR {
            peer_is_pair_endpoint
        } else if policy_tag == SCOPE_POLICY_CLOSE_CONTACTS {
            local_is_author && peer_is_standing_contact && peer_is_close_contact
        } else if policy_tag == SCOPE_POLICY_AUTHOR_CONTACTS_1HOP {
            peer_is_author
                || (local_is_author && peer_is_standing_contact)
                || (!local_is_author && peer_is_author_attested_contact)
        } else if policy_tag == SCOPE_POLICY_CONTACTS_2HOP_FOAF {
            peer_is_standing_contact || peer_is_foaf_2hop
        } else if policy_tag == SCOPE_POLICY_CONTACTS_OR_SOFT_BRIDGE {
            peer_is_standing_contact || peer_is_soft_bridge
        } else if policy_tag == SCOPE_POLICY_EXPLICIT_RATCHET_MEMBERS {
            peer_in_explicit_ratchet
        } else if policy_tag == SCOPE_POLICY_EXPLICIT_ROOTS {
            peer_in_explicit_roots
        } else if policy_tag == SCOPE_POLICY_SYSTEM_CONTROL {
            peer_is_standing_contact || peer_is_soft_bridge
        } else {
            false
        }
    }

    #[inline] #[must_use]
    pub const fn mbml_pi_carbon_kernel(u_q16: u32) -> (pi_c: u64)
        requires []
        ensures [
            pi_c == mbml_pi_carbon_spec(u_q16),
            pi_c >= Q16_UNIT,
            pi_c <= MBML_PI_C_CEIL,
            pi_c <= 20u64 * Q16_UNIT,
            u_q16 == 0u32 ==> pi_c == Q16_UNIT,
            u_q16 >= MBML_UTIL_CLAMP ==> pi_c == MBML_PI_C_CEIL,
        ]
    {
        let u: u64 = if u_q16 > MBML_UTIL_CLAMP { MBML_UTIL_CLAMP as u64 } else { u_q16 as u64 };
        let denom: u64 = Q16_UNIT - u;
        verus_proof_stmt! {
            lemma_mbml_pi_carbon_bounds(denom);
        }
        Q16_SQUARED / denom
    }

    #[inline] #[must_use]
    pub const fn mbml_pi_phosphorus_kernel(u_q16: u32) -> (pi_p: u64)
        requires []
        ensures [
            pi_p == mbml_pi_phosphorus_spec(u_q16),
            pi_p == 4u64 * mbml_pi_carbon_spec(u_q16),
            pi_p >= 4u64 * Q16_UNIT,
            pi_p <= 4u64 * MBML_PI_C_CEIL,
            pi_p <= 80u64 * Q16_UNIT,
        ]
    {
        MBML_PI_P_WEIGHT * mbml_pi_carbon_kernel(u_q16)
    }

    #[inline] #[must_use]
    pub const fn compute_bilateral_credit_kernel(
        delta_carbon: u64,
        u_c_q16: u32,
        delta_phosphorus: u64,
        u_p_q16: u32,
    ) -> (credit: u128)
        requires []
        ensures [
            credit as nat == mbml_bilateral_credit_spec(delta_carbon, u_c_q16, delta_phosphorus, u_p_q16),
        ]
    {
        let pi_c = mbml_pi_carbon_kernel(u_c_q16) as u128;
        let pi_p = mbml_pi_phosphorus_kernel(u_p_q16) as u128;
        verus_proof_stmt! {
            lemma_mbml_bilateral_no_overflow(delta_carbon, pi_c, delta_phosphorus, pi_p);
        }
        (delta_carbon as u128) * pi_c + (delta_phosphorus as u128) * pi_p
    }

    #[cfg_attr(verus_keep_ghost, verifier::nonlinear)]
    #[inline] #[must_use]
    pub const fn progressive_eviction_prob_q16_kernel(missed_round_i: u32) -> (prob_q16: u32)
        requires []
        ensures [
            prob_q16 <= (Q16_UNIT as u32),
            missed_round_i == 0u32 ==> prob_q16 == 0u32,
            missed_round_i >= MBML_EVICTION_ROUNDS_R ==> prob_q16 == (Q16_UNIT as u32),
            prob_q16 == spec_progressive_eviction_prob_q16(missed_round_i),
        ]
    {
        if missed_round_i == 0 {
            0
        } else if missed_round_i >= MBML_EVICTION_ROUNDS_R {
            Q16_UNIT as u32
        } else {
            (Q16_UNIT / ((MBML_EVICTION_ROUNDS_R - missed_round_i + 1) as u64)) as u32
        }
    }

    #[inline] #[must_use]
    pub const fn can_reveal_gathering_venue_kernel(rsvp_status_code: u8, cap_valid: bool) -> (released: bool)
        requires []
        ensures [
            released == (cap_valid && rsvp_status_code == RSVP_CODE_GOING),
            !cap_valid ==> !released,
            rsvp_status_code != RSVP_CODE_GOING ==> !released,
        ]
    {
        cap_valid && rsvp_status_code == RSVP_CODE_GOING
    }

    #[inline] #[must_use]
    pub const fn gathering_expiry_unix_s_kernel(created_unix_s: u64) -> (expires_unix_s: u64)
        requires []
        ensures [
            expires_unix_s >= created_unix_s,
            !(created_unix_s <= u64::MAX - GATHERING_TTL_SECONDS) || expires_unix_s == created_unix_s + GATHERING_TTL_SECONDS,
        ]
    {
        if created_unix_s <= u64::MAX - GATHERING_TTL_SECONDS {
            created_unix_s + GATHERING_TTL_SECONDS
        } else {
            u64::MAX
        }
    }

    #[inline] #[must_use]
    pub const fn gathering_key_must_erase(honest: bool, expires_unix_s: u64, now_unix_s: u64) -> (erase: bool)
        requires []
        ensures [
            erase == (honest && now_unix_s >= expires_unix_s),
            !(honest && now_unix_s >= expires_unix_s) || erase,
        ]
    {
        honest && now_unix_s >= expires_unix_s
    }

    #[inline] #[must_use]
    pub const fn is_forbidden_jpeg_marker_kernel(marker: u8) -> (forbidden: bool)
        requires []
        ensures [
            forbidden == ((marker >= 0xE1u8 && marker <= 0xEFu8) || marker == 0xFEu8),
        ]
    {
        (marker >= 0xE1 && marker <= 0xEF) || marker == 0xFE
    }

    #[inline] #[must_use]
    pub const fn is_forbidden_png_chunk_kernel(tag: u32) -> (forbidden: bool)
        requires []
        ensures [
            forbidden == (tag == 0x6558_4966u32
                || tag == 0x7445_5874u32
                || tag == 0x7A54_5874u32
                || tag == 0x6954_5874u32
                || tag == 0x7449_4D45u32
                || tag == 0x6943_4350u32),
        ]
    {
        tag == 0x6558_4966 // b"eXIf"
            || tag == 0x7445_5874 // b"tEXt"
            || tag == 0x7A54_5874 // b"zTXt"
            || tag == 0x6954_5874 // b"iTXt"
            || tag == 0x7449_4D45 // b"tIME"
            || tag == 0x6943_4350 // b"iCCP"
    }

    #[inline] #[must_use]
    pub const fn is_forbidden_webp_chunk_kernel(tag: u32) -> (forbidden: bool)
        requires []
        ensures [
            forbidden == (tag == 0x4558_4946u32 || tag == 0x584D_5020u32),
        ]
    {
        tag == 0x4558_4946 // b"EXIF"
            || tag == 0x584D_5020 // b"XMP "
    }

    #[inline] #[must_use]
    pub const fn exodus_blob_egress_safe_kernel(
        has_exif_gps: bool,
        has_device_serial_exif: bool,
        has_tracking_query_params: bool,
        uploaded_to_third_party: bool,
        local_airgapped_parse: bool,
        scrubbed_byte_len: usize,
    ) -> (admitted: bool)
        requires []
        ensures [
            admitted == (!has_exif_gps
                && !has_device_serial_exif
                && !has_tracking_query_params
                && !uploaded_to_third_party
                && local_airgapped_parse
                && scrubbed_byte_len > 0usize),
        ]
    {
        !has_exif_gps
            && !has_device_serial_exif
            && !has_tracking_query_params
            && !uploaded_to_third_party
            && local_airgapped_parse
            && scrubbed_byte_len > 0
    }

    #[inline] #[must_use]
    pub const fn authorize_capsule_link_egress_kernel(
        policy_tag: u8,
        link_medium_tag: u8,
    ) -> (allow: bool)
        requires []
        ensures [
            allow == spec_authorize_capsule_link_egress(policy_tag, link_medium_tag),
            (policy_tag == SCOPE_POLICY_PROXIMITY_ISLAND
                || policy_tag == SCOPE_POLICY_PROXIMITY_BLIND_CUSTODY) ==> (
                allow == (link_medium_tag == LINK_MEDIUM_BLE_PROXIMITY
                    || link_medium_tag == LINK_MEDIUM_WIFI_PROXIMITY
                    || link_medium_tag == LINK_MEDIUM_LAN_MULTICAST)
            ),
            ((policy_tag == SCOPE_POLICY_PROXIMITY_ISLAND
                || policy_tag == SCOPE_POLICY_PROXIMITY_BLIND_CUSTODY)
                && link_medium_tag == LINK_MEDIUM_WAN_OVERLAY) ==> !allow,
            (link_medium_tag != LINK_MEDIUM_BLE_PROXIMITY
                && link_medium_tag != LINK_MEDIUM_WIFI_PROXIMITY
                && link_medium_tag != LINK_MEDIUM_LAN_MULTICAST
                && link_medium_tag != LINK_MEDIUM_WAN_OVERLAY) ==> !allow,
        ]
    {
        let is_proximity_link = link_medium_tag == LINK_MEDIUM_BLE_PROXIMITY
            || link_medium_tag == LINK_MEDIUM_WIFI_PROXIMITY
            || link_medium_tag == LINK_MEDIUM_LAN_MULTICAST;
        let is_valid_link = is_proximity_link || link_medium_tag == LINK_MEDIUM_WAN_OVERLAY;
        if !is_valid_link {
            return false;
        }
        if policy_tag == SCOPE_POLICY_PROXIMITY_ISLAND
            || policy_tag == SCOPE_POLICY_PROXIMITY_BLIND_CUSTODY
        {
            is_proximity_link
        } else {
            true
        }
    }

    #[inline] #[must_use]
    pub const fn attenuate_proximity_conductance_kernel(
        remaining_q16: u16,
        base_loss_q16: u16,
        density_log2: u16,
        alpha_q16: u16,
        fresh_corroborations: u16,
        beta_q16: u16,
    ) -> (next_q16: u16)
        requires []
        ensures [
            next_q16 == spec_attenuate_proximity_conductance(
                remaining_q16,
                base_loss_q16,
                density_log2,
                alpha_q16,
                fresh_corroborations,
                beta_q16,
            ),
            remaining_q16 == 0u16 ==> next_q16 == 0u16,
            (base_loss_q16 >= 1u16 && fresh_corroborations == 0u16 && remaining_q16 > 0u16)
                ==> next_q16 < remaining_q16,
            (fresh_corroborations == 0u16) ==> next_q16 <= remaining_q16,
            (base_loss_q16 >= 1u16 && fresh_corroborations == 0u16 && remaining_q16 <= base_loss_q16)
                ==> next_q16 == 0u16,
        ]
    {
        if remaining_q16 == 0u16 {
            return 0u16;
        }
        verus_proof_stmt! {
            lemma_u16_mul_bounds(density_log2, alpha_q16);
            lemma_u16_mul_bounds(fresh_corroborations, beta_q16);
        }
        let rem: u64 = remaining_q16 as u64;
        let density_loss: u64 = (density_log2 as u64) * (alpha_q16 as u64);
        let total_loss: u64 = (base_loss_q16 as u64) + density_loss;
        let boost: u64 = (fresh_corroborations as u64) * (beta_q16 as u64);
        if rem + boost <= total_loss {
            0u16
        } else {
            let next: u64 = (rem + boost) - total_loss;
            if next > (u16::MAX as u64) {
                u16::MAX
            } else {
                next as u16
            }
        }
    }

    #[inline] #[must_use]
    pub const fn media_slice_range_valid(pt_start: u64, pt_end: u64, total_plaintext_len: u64) -> (valid: bool)
        requires []
        ensures [valid == (pt_start <= pt_end && pt_end <= total_plaintext_len)]
    {
        pt_start <= pt_end && pt_end <= total_plaintext_len
    }

    #[inline] #[must_use]
    pub const fn verify_spacetime_header_well_formed(
        flags: u32,
        is_tombstone: bool,
        is_cloaked: bool,
        is_nullifier: bool,
        payload_len: usize,
        max_payload_len: usize,
    ) -> (ok: bool)
        requires []
        ensures [
            ok ==> (
                (is_nullifier ==> (is_cloaked && is_tombstone))
                && (is_tombstone && !is_cloaked ==> payload_len == 0usize)
                && (is_tombstone ==> payload_len == 0usize)
                && payload_len <= max_payload_len
                && ((((flags & 0x0Fu32) as u8) & 0x01u8) != 0u8) == is_tombstone
                && ((((flags & 0x0Fu32) as u8) & 0x04u8) != 0u8) == is_cloaked
                && ((((flags & 0x0Fu32) as u8) & 0x08u8) != 0u8) == is_nullifier
            ),
            (is_nullifier && !is_cloaked) ==> !ok,
            (is_nullifier && !is_tombstone) ==> !ok,
            (is_tombstone && !is_cloaked && payload_len != 0usize) ==> !ok,
            (is_tombstone && payload_len != 0usize) ==> !ok,
            (payload_len > max_payload_len) ==> !ok,
        ]
    {
        let core_flags: u8 = (flags & 0x0Fu32) as u8;
        let flags_ok = ((core_flags & 0x01u8) != 0u8) == is_tombstone
            && ((core_flags & 0x04u8) != 0u8) == is_cloaked
            && ((core_flags & 0x08u8) != 0u8) == is_nullifier;
        let nullifier_ok = !is_nullifier || (is_cloaked && is_tombstone);
        let tombstone_ok = !is_tombstone || payload_len == 0usize;
        let len_ok = payload_len <= max_payload_len;
        flags_ok && nullifier_ok && tombstone_ok && len_ok
    }

    #[inline] #[must_use]
    pub const fn rateless_store_can_admit_digest(
        current_len: usize,
        already_present: bool,
    ) -> (admit: bool)
        requires []
        ensures [
            admit == (!already_present && current_len < MAX_RATELESS_DIGESTS),
            admit ==> current_len + 1usize <= MAX_RATELESS_DIGESTS,
            already_present ==> !admit,
            current_len >= MAX_RATELESS_DIGESTS ==> !admit,
        ]
    {
        !already_present && current_len < MAX_RATELESS_DIGESTS
    }

    #[inline] #[must_use]
    pub const fn exodus_streaming_limits_ok(
        contacts_after: usize,
        posts_after: usize,
        media_bytes_after: usize,
    ) -> (ok: bool)
        requires []
        ensures [
            ok == (contacts_after <= MAX_EXODUS_CONTACTS
                && posts_after <= MAX_EXODUS_POSTS
                && media_bytes_after <= MAX_EXODUS_MEDIA_TOTAL_BYTES),
            contacts_after > MAX_EXODUS_CONTACTS ==> !ok,
            posts_after > MAX_EXODUS_POSTS ==> !ok,
            media_bytes_after > MAX_EXODUS_MEDIA_TOTAL_BYTES ==> !ok,
        ]
    {
        contacts_after <= MAX_EXODUS_CONTACTS
            && posts_after <= MAX_EXODUS_POSTS
            && media_bytes_after <= MAX_EXODUS_MEDIA_TOTAL_BYTES
    }

    #[inline] #[must_use]
    pub const fn hlc_causal_tick_and_observe(
        local_ms: u64,
        local_log: u32,
        wall_ms: u64,
        remote_ms: u64,
        remote_log: u32,
        is_remote: bool,
    ) -> (next: (u64, u32))
        requires []
        ensures [
            next.0 >= local_ms,
            next.0 >= wall_ms,
            is_remote ==> next.0 >= remote_ms,
            (next.0 > local_ms) || (next.0 == local_ms && next.1 >= local_log),
            is_remote ==> ((next.0 > remote_ms) || (next.0 == remote_ms && next.1 >= remote_log)),
            (local_ms < u64::MAX || local_log < u32::MAX) ==> ((next.0 > local_ms) || (next.0 == local_ms && next.1 > local_log)),
            (is_remote && (remote_ms < u64::MAX || remote_log < u32::MAX)) ==> ((next.0 > remote_ms) || (next.0 == remote_ms && next.1 > remote_log)),
        ]
    {
        let eff_rem_ms: u64 = if is_remote { remote_ms } else { 0u64 };
        let phys_lw: u64 = if local_ms >= wall_ms { local_ms } else { wall_ms };
        let max_phys: u64 = if phys_lw >= eff_rem_ms { phys_lw } else { eff_rem_ms };
        if max_phys > local_ms && (!is_remote || max_phys > remote_ms) {
            (max_phys, 0u32)
        } else {
            let base_log: u32 = if local_ms == max_phys && is_remote && remote_ms == max_phys {
                if local_log >= remote_log { local_log } else { remote_log }
            } else if local_ms == max_phys {
                local_log
            } else {
                remote_log
            };
            if base_log < u32::MAX {
                (max_phys, base_log + 1u32)
            } else if max_phys < u64::MAX {
                (max_phys + 1u64, 0u32)
            } else {
                (u64::MAX, u32::MAX)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    #[inline] #[must_use]
    pub const fn verify_capsule_join_commutativity_step(
        local_valid_nullifier: bool,
        local_tombstone: bool,
        local_hlc_ms: u64,
        local_hlc_logical: u32,
        local_tiebreak: u64,
        remote_valid_nullifier: bool,
        remote_tombstone: bool,
        remote_hlc_ms: u64,
        remote_hlc_logical: u32,
        remote_tiebreak: u64,
    ) -> (decision: u8)
        requires []
        ensures [
            decision == CAPSULE_JOIN_KEEP_LOCAL || decision == CAPSULE_JOIN_ACCEPT_REMOTE,
            (local_valid_nullifier && !remote_valid_nullifier) ==> decision == CAPSULE_JOIN_KEEP_LOCAL,
            (!local_valid_nullifier && remote_valid_nullifier) ==> decision == CAPSULE_JOIN_ACCEPT_REMOTE,
            (local_valid_nullifier == remote_valid_nullifier && local_tombstone && !remote_tombstone) ==> decision == CAPSULE_JOIN_KEEP_LOCAL,
            (local_valid_nullifier == remote_valid_nullifier && !local_tombstone && remote_tombstone) ==> decision == CAPSULE_JOIN_ACCEPT_REMOTE,
            (local_valid_nullifier == remote_valid_nullifier
                && local_tombstone == remote_tombstone
                && local_hlc_ms == remote_hlc_ms
                && local_hlc_logical == remote_hlc_logical
                && local_tiebreak == remote_tiebreak) ==> decision == CAPSULE_JOIN_KEEP_LOCAL,
            decision == spec_capsule_crdt_join_decision(
                local_valid_nullifier, local_tombstone, local_hlc_ms, local_hlc_logical, local_tiebreak,
                remote_valid_nullifier, remote_tombstone, remote_hlc_ms, remote_hlc_logical, remote_tiebreak,
            ),
        ]
    {
        let accept_remote = (!local_valid_nullifier && remote_valid_nullifier)
            || (local_valid_nullifier == remote_valid_nullifier
                && ((!local_tombstone && remote_tombstone)
                    || (local_tombstone == remote_tombstone
                        && (remote_hlc_ms > local_hlc_ms
                            || (remote_hlc_ms == local_hlc_ms && remote_hlc_logical > local_hlc_logical)
                            || (remote_hlc_ms == local_hlc_ms
                                && remote_hlc_logical == local_hlc_logical
                                && remote_tiebreak > local_tiebreak)))));
        if accept_remote {
            CAPSULE_JOIN_ACCEPT_REMOTE
        } else {
            CAPSULE_JOIN_KEEP_LOCAL
        }
    }
}

dual_verified! {
    #[inline] #[must_use]
    pub fn entangled_hlc_tick_send(prev_phys_ms: u64, prev_logical: u32, proper_now_ms: u64) -> (out: (u64, u32))
        requires [prev_phys_ms <= u64::MAX - 2, proper_now_ms <= u64::MAX - 2]
        ensures [out.0 >= proper_now_ms, out.0 >= prev_phys_ms, (out.0 > prev_phys_ms) || (out.0 == prev_phys_ms && out.1 > prev_logical)]
    {
        if proper_now_ms > prev_phys_ms { (proper_now_ms, 0) }
        else if prev_logical < u32::MAX { (prev_phys_ms, prev_logical + 1) }
        else { (prev_phys_ms + 1, 0) }
    }

    #[inline] #[must_use]
    pub fn entangled_hlc_observe_remote(
        local_phys_ms: u64, local_logical: u32, remote_phys_ms: u64, remote_logical: u32, proper_now_ms: u64, max_drift_ms: u64,
    ) -> (out: (u64, u32))
        requires [local_phys_ms <= u64::MAX - 4, proper_now_ms <= u64::MAX - 4, max_drift_ms <= 86_400_000, proper_now_ms <= u64::MAX - max_drift_ms - 4]
        ensures [
            out.0 >= proper_now_ms,
            (out.0 > local_phys_ms) || (out.0 == local_phys_ms && out.1 > local_logical),
            !(remote_phys_ms <= proper_now_ms + max_drift_ms) || ((out.0 > remote_phys_ms) || (out.0 == remote_phys_ms && out.1 > remote_logical)),
            !(local_phys_ms <= proper_now_ms + max_drift_ms) || out.0 <= proper_now_ms + max_drift_ms + 1,
        ]
    {
        let max_allowed = proper_now_ms + max_drift_ms;
        let cr_phys = if remote_phys_ms > max_allowed { max_allowed } else { remote_phys_ms };
        let cr_log = if remote_phys_ms > max_allowed { 0u32 } else { remote_logical };
        let phys_ab = if local_phys_ms >= cr_phys { local_phys_ms } else { cr_phys };
        let max_phys = if proper_now_ms >= phys_ab { proper_now_ms } else { phys_ab };
        if max_phys > local_phys_ms && max_phys > cr_phys { (max_phys, 0) }
        else {
            let base_log = if local_phys_ms == max_phys && cr_phys == max_phys {
                if local_logical >= cr_log { local_logical } else { cr_log }
            } else if local_phys_ms == max_phys { local_logical } else { cr_log };
            if base_log < u32::MAX { (max_phys, base_log + 1) } else { (max_phys + 1, 0) }
        }
    }

    #[inline] #[must_use]
    pub fn einstein_poincare_radar_sample(t1_ms: u64, t3_ms: u64, hold_ms: u64, t4_ms: u64) -> (out: Option<(i64, u64)>)
        requires []
        ensures [match out { Some(res) => res.1 <= 10_000 && -300_000 <= res.0 && res.0 <= 300_000, None => true }]
    {
        if t1_ms > 9_000_000_000_000 || t3_ms > 9_000_000_000_000 || hold_ms > 600_000 || t4_ms < t1_ms { return None; }
        let elapsed = t4_ms - t1_ms;
        if elapsed < hold_ms { return None; }
        let rtt_ms = elapsed - hold_ms;
        if rtt_ms > MAX_RADAR_RTT_MS || t3_ms < hold_ms { return None; }
        let t2_ms = t3_ms - hold_ms;
        let raw_theta: i64 = ((t3_ms as i64) + (t2_ms as i64) - (t1_ms as i64) - (t4_ms as i64)) / 2;
        let clamped_theta = if raw_theta > MAX_PROPER_TIME_OFFSET_MS { MAX_PROPER_TIME_OFFSET_MS }
            else if raw_theta < -MAX_PROPER_TIME_OFFSET_MS { -MAX_PROPER_TIME_OFFSET_MS }
            else { raw_theta };
        Some((clamped_theta, rtt_ms))
    }

    #[cfg_attr(verus_keep_ghost, verifier::nonlinear)]
    #[inline] #[must_use]
    pub fn verified_sketch_indices(b0: u8, b1: u8, b2: u8) -> (out: (usize, usize, usize))
        requires []
        ensures [out.0 < 64 && out.1 < 64 && out.2 < 64, out.0 != out.1 && out.0 != out.2 && out.1 != out.2]
    {
        let i0: usize = (b0 as usize) % 64usize;
        let step1: usize = 1usize + ((b1 as usize) % 63usize);
        let i1: usize = (i0 + step1) % 64usize;
        let s2: usize = 1usize + ((b2 as usize) % 62usize);
        let step2: usize = if s2 >= step1 { s2 + 1usize } else { s2 };
        let i2: usize = (i0 + step2) % 64usize;
        (i0, i1, i2)
    }

    #[inline] #[must_use]
    pub fn retained_capsule_payload_bytes(is_tombstone: bool, raw_payload_len: usize) -> (retained: usize)
        requires []
        ensures [
            !(is_tombstone) || retained == 0usize,
            retained <= raw_payload_len,
        ]
    {
        if is_tombstone { 0 } else { raw_payload_len }
    }

    #[allow(clippy::too_many_arguments)]
    #[inline] #[must_use]
    pub fn decide_capsule_lattice_join(
        local_exists: bool,
        local_tombstone: bool,
        local_hlc_ms: u64,
        local_hlc_logical: u32,
        local_tiebreak: u64,
        remote_tombstone: bool,
        remote_hlc_ms: u64,
        remote_hlc_logical: u32,
        remote_tiebreak: u64,
    ) -> (decision: u8)
        requires []
        ensures [
            decision == CAPSULE_JOIN_KEEP_LOCAL || decision == CAPSULE_JOIN_ACCEPT_REMOTE,
            local_exists || decision == CAPSULE_JOIN_ACCEPT_REMOTE,
            !(local_exists && local_tombstone && !remote_tombstone) || decision == CAPSULE_JOIN_KEEP_LOCAL,
            !(!local_tombstone && remote_tombstone) || decision == CAPSULE_JOIN_ACCEPT_REMOTE,
            !(local_exists && local_tombstone == remote_tombstone && local_hlc_ms == remote_hlc_ms && local_hlc_logical == remote_hlc_logical && local_tiebreak == remote_tiebreak) || decision == CAPSULE_JOIN_KEEP_LOCAL,
            !(local_exists && local_tombstone == remote_tombstone && (remote_hlc_ms > local_hlc_ms || (remote_hlc_ms == local_hlc_ms && remote_hlc_logical > local_hlc_logical) || (remote_hlc_ms == local_hlc_ms && remote_hlc_logical == local_hlc_logical && remote_tiebreak > local_tiebreak))) || decision == CAPSULE_JOIN_ACCEPT_REMOTE,
            !(local_exists && local_tombstone == remote_tombstone && (local_hlc_ms > remote_hlc_ms || (local_hlc_ms == remote_hlc_ms && local_hlc_logical > remote_hlc_logical) || (local_hlc_ms == remote_hlc_ms && local_hlc_logical == remote_hlc_logical && local_tiebreak > remote_tiebreak))) || decision == CAPSULE_JOIN_KEEP_LOCAL,
        ]
    {
        let accept_remote = !local_exists
            || (!local_tombstone && remote_tombstone)
            || (local_tombstone == remote_tombstone
                && (remote_hlc_ms > local_hlc_ms
                    || (remote_hlc_ms == local_hlc_ms && remote_hlc_logical > local_hlc_logical)
                    || (remote_hlc_ms == local_hlc_ms
                        && remote_hlc_logical == local_hlc_logical
                        && remote_tiebreak > local_tiebreak)));
        if accept_remote {
            CAPSULE_JOIN_ACCEPT_REMOTE
        } else {
            CAPSULE_JOIN_KEEP_LOCAL
        }
    }

    #[inline] #[must_use]
    pub fn rateless_harmonic_density_params(symbol_idx: u32) -> (params: (u64, u64))
        requires []
        ensures [
            params.0 >= 1u64 && params.0 <= params.1,
            !(symbol_idx == 0u32) || (params.0 == 1u64 && params.1 == 1u64 && params.0 == params.1),
            !(symbol_idx > 0u32) || (params.0 == 4u64 && params.1 == 4u64 + (symbol_idx as u64)),
        ]
    {
        if symbol_idx == 0 {
            (1, 1)
        } else {
            (4, 4 + (symbol_idx as u64))
        }
    }

    #[inline] #[must_use]
    pub fn zset_coalesce_weights(w_prev: i64, w_delta: i64) -> (w_next: i64)
        requires []
        ensures [
            w_next >= -MAX_ZSET_ABS_WEIGHT && w_next <= MAX_ZSET_ABS_WEIGHT,
            w_next == spec_zset_coalesce_weights(w_prev, w_delta),
            (-MAX_ZSET_ABS_WEIGHT <= (w_prev as int) + (w_delta as int)
                && (w_prev as int) + (w_delta as int) <= MAX_ZSET_ABS_WEIGHT)
                ==> (w_next as int) == (w_prev as int) + (w_delta as int),
        ]
    {
        let sum: i128 = (w_prev as i128) + (w_delta as i128);
        let max_w: i128 = MAX_ZSET_ABS_WEIGHT as i128;
        let min_w: i128 = -max_w;
        if sum > max_w {
            MAX_ZSET_ABS_WEIGHT
        } else if sum < min_w {
            -MAX_ZSET_ABS_WEIGHT
        } else {
            sum as i64
        }
    }

    #[inline] #[must_use]
    pub fn zset_crossed_positive_threshold(w_prev: i64, w_next: i64) -> (fired: bool)
        requires []
        ensures [
            fired == (w_prev <= 0i64 && w_next > 0i64),
            (w_prev >= 1i64 && w_next >= 1i64) ==> !fired,
            (w_next <= 0i64) ==> !fired,
        ]
    {
        w_prev <= 0 && w_next > 0
    }

    #[inline] #[must_use]
    pub fn gallop_midpoint_index(lo: usize, hi: usize) -> (mid: usize)
        requires [lo < hi]
        ensures [
            lo <= mid && mid < hi,
            (mid as int) == (lo as int) + ((hi as int) - (lo as int)) / 2,
        ]
    {
        lo + (hi - lo) / 2usize
    }

    /// Group Induction Zero-Grace-Period Transition Gate:
    /// - Genesis (`has_existing == false`): requires `next_status == GROUP_INDUCTION_STATUS_PENDING`,
    ///   `actor_is_inductor`, `inductor_authorized`, `candidate_is_standing_friend`,
    ///   `candidate_not_blocked_or_revoked`, and `!candidate_already_active_member`.
    /// - Update (`has_existing == true`): requires `current_status == GROUP_INDUCTION_STATUS_PENDING`,
    ///   `actor_is_candidate`, `candidate_not_blocked_or_revoked`, and
    ///   `next_status == GROUP_INDUCTION_STATUS_ACCEPTED || next_status == GROUP_INDUCTION_STATUS_REJECTED`.
    /// - Returns `(transition_allowed, admit_to_group_ratchet_now)` where `admit_to_group_ratchet_now`
    ///   is `true` iff `transition_allowed && has_existing && next_status == GROUP_INDUCTION_STATUS_ACCEPTED`
    ///   (proving ZERO grace-period group access while Pending or Rejected!).
    #[cfg_attr(verus_keep_ghost, verifier::spinoff_prover)]
    #[allow(clippy::too_many_arguments)]
    #[inline]
    #[must_use]
    pub fn authorize_group_induction_transition_kernel(
        has_existing: bool,
        current_status: u8,
        next_status: u8,
        actor_is_inductor: bool,
        actor_is_candidate: bool,
        inductor_authorized: bool,
        candidate_is_standing_friend: bool,
        candidate_not_blocked_or_revoked: bool,
        candidate_already_active_member: bool,
    ) -> (out: (bool, bool))
        requires []
        ensures [
            out == spec_authorize_group_induction_transition(
                has_existing,
                current_status,
                next_status,
                actor_is_inductor,
                actor_is_candidate,
                inductor_authorized,
                candidate_is_standing_friend,
                candidate_not_blocked_or_revoked,
                candidate_already_active_member,
            ),
            !(next_status == GROUP_INDUCTION_STATUS_PENDING || next_status == GROUP_INDUCTION_STATUS_REJECTED) || !out.1,
            !has_existing ==> (!out.1 && (!out.0 || (actor_is_inductor && inductor_authorized && candidate_is_standing_friend && candidate_not_blocked_or_revoked && !candidate_already_active_member && next_status == GROUP_INDUCTION_STATUS_PENDING))),
            has_existing ==> (!out.0 || (current_status == GROUP_INDUCTION_STATUS_PENDING && actor_is_candidate && candidate_not_blocked_or_revoked && (next_status == GROUP_INDUCTION_STATUS_ACCEPTED || next_status == GROUP_INDUCTION_STATUS_REJECTED))),
            out.1 == (out.0 && has_existing && next_status == GROUP_INDUCTION_STATUS_ACCEPTED),
        ]
    {
        let allowed = if !has_existing {
            next_status == GROUP_INDUCTION_STATUS_PENDING
                && actor_is_inductor
                && inductor_authorized
                && candidate_is_standing_friend
                && candidate_not_blocked_or_revoked
                && !candidate_already_active_member
        } else {
            current_status == GROUP_INDUCTION_STATUS_PENDING
                && actor_is_candidate
                && candidate_not_blocked_or_revoked
                && (next_status == GROUP_INDUCTION_STATUS_ACCEPTED
                    || next_status == GROUP_INDUCTION_STATUS_REJECTED)
        };
        let admit_now = allowed && has_existing && next_status == GROUP_INDUCTION_STATUS_ACCEPTED;
        (allowed, admit_now)
    }
}

dual_impl_verified! {
    impl AuthorizedTombstoneOwnerWitness {
        pub open spec fn spec_wf(&self) -> bool {
            self.authority_code == TOMBSTONE_AUTHORITY_AUTHORITATIVE
        }

        #[cfg_attr(verus_keep_ghost, verifier::when_used_as_spec(spec_wf))]
        #[inline] #[must_use]
        pub const fn wf(&self) -> (ok: bool)
            requires [ true ]
            ensures [ ok == self.spec_wf(), ok == (self.authority_code == TOMBSTONE_AUTHORITY_AUTHORITATIVE) ]
        {
            self.authority_code == TOMBSTONE_AUTHORITY_AUTHORITATIVE
        }

        #[inline] #[must_use]
        pub const fn try_issue(
            actor_matches_anchor_author: bool,
            verified_dual_authority_owner: bool,
            is_indicted: bool,
        ) -> (out: Option<AuthorizedTombstoneOwnerWitness>)
            requires [ true ]
            ensures [
                out.is_some() == (actor_matches_anchor_author || verified_dual_authority_owner || is_indicted),
                match out {
                    Some(w) => w.wf() && w.by_indictment == is_indicted && w.authority_code == TOMBSTONE_AUTHORITY_AUTHORITATIVE,
                    None => !actor_matches_anchor_author && !verified_dual_authority_owner && !is_indicted,
                },
            ]
        {
            if actor_matches_anchor_author || verified_dual_authority_owner || is_indicted {
                Some(AuthorizedTombstoneOwnerWitness {
                    authority_code: TOMBSTONE_AUTHORITY_AUTHORITATIVE,
                    by_indictment: is_indicted,
                })
            } else {
                None
            }
        }

        #[inline] #[must_use]
        pub const fn is_by_indictment(&self) -> (ind: bool)
            requires [ self.wf() ]
            ensures [ ind == self.by_indictment ]
        {
            self.by_indictment
        }
    }

    impl VerifiedRelStoreSemilattice {
        pub open spec fn spec_wf(&self) -> bool {
            self.record_count <= MAX_REL_STORE_RECORDS
                && self.live_count <= self.record_count
                && self.tombstone_count <= self.record_count
                && self.record_count - self.live_count == self.tombstone_count
                && self.eav_count == self.live_count
                && self.ave_count == self.live_count
                && self.tea_count == self.live_count
                && self.dominated_entity_count <= MAX_REL_DOMINATED_ENTITIES
                && self.indicted_entity_count <= MAX_REL_INDICTED_ENTITIES
                && self.cid_refcount_entries <= MAX_REL_CID_REFCOUNTS
        }

        #[cfg_attr(verus_keep_ghost, verifier::when_used_as_spec(spec_wf))]
        #[inline] #[must_use]
        pub const fn wf(&self) -> (ok: bool)
            requires [ true ]
            ensures [ ok == self.spec_wf() ]
        {
            self.record_count <= MAX_REL_STORE_RECORDS
                && self.live_count <= self.record_count
                && self.tombstone_count <= self.record_count
                && self.record_count - self.live_count == self.tombstone_count
                && self.eav_count == self.live_count
                && self.ave_count == self.live_count
                && self.tea_count == self.live_count
                && self.dominated_entity_count <= MAX_REL_DOMINATED_ENTITIES
                && self.indicted_entity_count <= MAX_REL_INDICTED_ENTITIES
                && self.cid_refcount_entries <= MAX_REL_CID_REFCOUNTS
        }

        #[inline]
        pub const fn new() -> (out: VerifiedRelStoreSemilattice)
            requires [ true ]
            ensures [
                out.wf(),
                out.record_count == 0usize,
                out.live_count == 0usize,
                out.tombstone_count == 0usize,
                out.mutation_seq == 0u64,
            ]
        {
            VerifiedRelStoreSemilattice {
                record_count: 0,
                live_count: 0,
                tombstone_count: 0,
                eav_count: 0,
                ave_count: 0,
                tea_count: 0,
                dominated_entity_count: 0,
                indicted_entity_count: 0,
                cid_refcount_entries: 0,
                mutation_seq: 0,
            }
        }

        #[inline] #[must_use]
        pub const fn record_count(&self) -> (n: usize)
            requires [ self.wf() ]
            ensures [ n == self.record_count, n <= MAX_REL_STORE_RECORDS ]
        {
            self.record_count
        }

        #[inline] #[must_use]
        pub const fn live_count(&self) -> (n: usize)
            requires [ self.wf() ]
            ensures [ n == self.live_count, n <= self.record_count ]
        {
            self.live_count
        }

        #[inline] #[must_use]
        pub const fn tombstone_count(&self) -> (n: usize)
            requires [ self.wf() ]
            ensures [ n == self.tombstone_count, self.live_count + n == self.record_count ]
        {
            self.tombstone_count
        }

        #[inline] #[must_use]
        pub const fn dominated_entity_count(&self) -> (n: usize)
            requires [ self.wf() ]
            ensures [ n == self.dominated_entity_count, n <= MAX_REL_DOMINATED_ENTITIES ]
        {
            self.dominated_entity_count
        }

        #[inline] #[must_use]
        pub const fn indicted_entity_count(&self) -> (n: usize)
            requires [ self.wf() ]
            ensures [ n == self.indicted_entity_count, n <= MAX_REL_INDICTED_ENTITIES ]
        {
            self.indicted_entity_count
        }

        #[inline] #[must_use]
        pub const fn cid_refcount_entries(&self) -> (n: usize)
            requires [ self.wf() ]
            ensures [ n == self.cid_refcount_entries, n <= MAX_REL_CID_REFCOUNTS ]
        {
            self.cid_refcount_entries
        }

        #[inline] #[must_use]
        pub const fn mutation_seq(&self) -> (seq: u64)
            requires [ self.wf() ]
            ensures [ seq == self.mutation_seq ]
        {
            self.mutation_seq
        }

        #[allow(clippy::too_many_arguments)]
        #[inline] #[must_use]
        pub const fn from_verified_snapshot(
            record_count: usize,
            eav_count: usize,
            ave_count: usize,
            tea_count: usize,
            dominated_entity_count: usize,
            indicted_entity_count: usize,
            cid_refcount_entries: usize,
            mutation_seq: u64,
        ) -> (out: Option<VerifiedRelStoreSemilattice>)
            requires [ true ]
            ensures [
                match out {
                    Some(s) => s.wf()
                        && s.record_count == record_count
                        && s.live_count == eav_count
                        && s.mutation_seq == mutation_seq,
                    None => true,
                },
            ]
        {
            if record_count <= MAX_REL_STORE_RECORDS
                && eav_count <= record_count
                && ave_count == eav_count
                && tea_count == eav_count
                && dominated_entity_count <= MAX_REL_DOMINATED_ENTITIES
                && indicted_entity_count <= MAX_REL_INDICTED_ENTITIES
                && cid_refcount_entries <= MAX_REL_CID_REFCOUNTS
            {
                Some(VerifiedRelStoreSemilattice {
                    record_count,
                    live_count: eav_count,
                    tombstone_count: record_count - eav_count,
                    eav_count,
                    ave_count,
                    tea_count,
                    dominated_entity_count,
                    indicted_entity_count,
                    cid_refcount_entries,
                    mutation_seq,
                })
            } else {
                None
            }
        }

        #[inline] #[must_use]
        pub const fn resolve_effective_law(
            has_registered: bool,
            registered_law: u8,
            has_wire_law: bool,
            wire_law: u8,
        ) -> (law: u8)
            requires [ true ]
            ensures [
                law <= REL_LATTICE_ABSORBING_TOMBSTONE,
                (has_registered && registered_law <= REL_LATTICE_ABSORBING_TOMBSTONE)
                    ==> law == registered_law,
                ((!has_registered || registered_law > REL_LATTICE_ABSORBING_TOMBSTONE)
                    && has_wire_law
                    && wire_law <= REL_LATTICE_ABSORBING_TOMBSTONE)
                    ==> law == wire_law,
                ((!has_registered || registered_law > REL_LATTICE_ABSORBING_TOMBSTONE)
                    && (!has_wire_law || wire_law > REL_LATTICE_ABSORBING_TOMBSTONE))
                    ==> law == REL_LATTICE_LWW_HLC,
            ]
        {
            if has_registered && registered_law <= REL_LATTICE_ABSORBING_TOMBSTONE {
                registered_law
            } else if has_wire_law && wire_law <= REL_LATTICE_ABSORBING_TOMBSTONE {
                wire_law
            } else {
                REL_LATTICE_LWW_HLC
            }
        }

        /// Law III (`AuthorizedTombstoneOwnerWitness`): Cross-author entity domination requires
        /// consuming a linear [`AuthorizedTombstoneOwnerWitness`] (`TOMBSTONE_AUTHORITY_AUTHORITATIVE`).
        #[inline] #[must_use]
        pub const fn authorize_entity_domination(
            &self,
            witness: Option<AuthorizedTombstoneOwnerWitness>,
            actor_has_own_pending_tombstone: bool,
            is_entity_anchor_tombstone: bool,
        ) -> (dominated: bool)
            requires [
                self.wf(),
                match witness {
                    Some(w) => w.wf(),
                    None => true,
                },
            ]
            ensures [
                dominated == (!is_entity_anchor_tombstone && (witness.is_some() || actor_has_own_pending_tombstone)),
                is_entity_anchor_tombstone ==> !dominated,
                (!actor_has_own_pending_tombstone && witness.is_none()) ==> !dominated,
                (witness.is_some() && !is_entity_anchor_tombstone) ==> dominated,
            ]
        {
            let has_authority = match witness {
                Some(w) => w.authority_code == TOMBSTONE_AUTHORITY_AUTHORITATIVE,
                None => false,
            };
            !is_entity_anchor_tombstone && (has_authority || actor_has_own_pending_tombstone)
        }

        #[allow(clippy::too_many_arguments)]
        #[inline] #[must_use]
        pub const fn decide_fact_join(
            &self,
            law: u8,
            local_exists: bool,
            local_tombstone: bool,
            local_hlc_ms: u64,
            local_hlc_logical: u32,
            local_scalar_u64: u64,
            local_tiebreak: u64,
            remote_tombstone: bool,
            remote_hlc_ms: u64,
            remote_hlc_logical: u32,
            remote_scalar_u64: u64,
            remote_tiebreak: u64,
        ) -> (out: (u8, bool))
            requires [ self.wf() ]
            ensures [
                out.0 == CAPSULE_JOIN_KEEP_LOCAL || out.0 == CAPSULE_JOIN_ACCEPT_REMOTE,
                out.1 == (out.0 == CAPSULE_JOIN_ACCEPT_REMOTE),
                !local_exists ==> (out.0 == CAPSULE_JOIN_ACCEPT_REMOTE && out.1),
                (local_exists && local_tombstone && !remote_tombstone) ==> (out.0 == CAPSULE_JOIN_KEEP_LOCAL && !out.1),
                (local_exists && !local_tombstone && remote_tombstone) ==> (out.0 == CAPSULE_JOIN_ACCEPT_REMOTE && out.1),
                out.0 == spec_decide_rel_fact_join(
                    law,
                    local_exists,
                    local_tombstone,
                    local_hlc_ms,
                    local_hlc_logical,
                    local_scalar_u64,
                    local_tiebreak,
                    remote_tombstone,
                    remote_hlc_ms,
                    remote_hlc_logical,
                    remote_scalar_u64,
                    remote_tiebreak,
                ),
            ]
        {
            if !local_exists {
                return (CAPSULE_JOIN_ACCEPT_REMOTE, true);
            }
            if local_tombstone && !remote_tombstone {
                return (CAPSULE_JOIN_KEEP_LOCAL, false);
            }
            if !local_tombstone && remote_tombstone {
                return (CAPSULE_JOIN_ACCEPT_REMOTE, true);
            }
            let accept_remote = if local_tombstone && remote_tombstone {
                remote_hlc_ms > local_hlc_ms
                    || (remote_hlc_ms == local_hlc_ms && remote_hlc_logical > local_hlc_logical)
                    || (remote_hlc_ms == local_hlc_ms
                        && remote_hlc_logical == local_hlc_logical
                        && remote_tiebreak > local_tiebreak)
            } else if law == REL_LATTICE_IMMUTABLE {
                remote_hlc_ms < local_hlc_ms
                    || (remote_hlc_ms == local_hlc_ms && remote_hlc_logical < local_hlc_logical)
                    || (remote_hlc_ms == local_hlc_ms
                        && remote_hlc_logical == local_hlc_logical
                        && remote_tiebreak < local_tiebreak)
            } else if law == REL_LATTICE_MONOTONIC_MAX_U64 {
                remote_scalar_u64 > local_scalar_u64
                    || (remote_scalar_u64 == local_scalar_u64
                        && (remote_hlc_ms > local_hlc_ms
                            || (remote_hlc_ms == local_hlc_ms && remote_hlc_logical > local_hlc_logical)
                            || (remote_hlc_ms == local_hlc_ms
                                && remote_hlc_logical == local_hlc_logical
                                && remote_tiebreak > local_tiebreak)))
            } else {
                remote_hlc_ms > local_hlc_ms
                    || (remote_hlc_ms == local_hlc_ms && remote_hlc_logical > local_hlc_logical)
                    || (remote_hlc_ms == local_hlc_ms
                        && remote_hlc_logical == local_hlc_logical
                        && remote_tiebreak > local_tiebreak)
            };
            if accept_remote {
                (CAPSULE_JOIN_ACCEPT_REMOTE, true)
            } else {
                (CAPSULE_JOIN_KEEP_LOCAL, false)
            }
        }

        /// Law I + Law II Mealy transition commit: enforces all finite store/index cardinalities
        /// AND quiescent zero-delta passivity (`!accepted ==> emitted_zset_deltas == 0`).
        #[allow(clippy::too_many_arguments)]
        #[inline] #[must_use]
        pub const fn commit_step(
            self,
            record_count: usize,
            eav_count: usize,
            ave_count: usize,
            tea_count: usize,
            dominated_entity_count: usize,
            indicted_entity_count: usize,
            cid_refcount_entries: usize,
            accepted: bool,
            emitted_zset_deltas: usize,
        ) -> (out: Option<(VerifiedRelStoreSemilattice, usize)>)
            requires [ self.wf() ]
            ensures [
                (!accepted && emitted_zset_deltas != 0usize) ==> out.is_none(),
                match out {
                    Some((next, deltas_out)) => next.wf()
                        && deltas_out == emitted_zset_deltas
                        && (!accepted ==> (deltas_out == 0usize && next.mutation_seq == self.mutation_seq))
                        && (accepted ==> next.mutation_seq >= self.mutation_seq)
                        && next.record_count == record_count
                        && next.live_count == eav_count,
                    None => true,
                },
            ]
        {
            if !accepted && emitted_zset_deltas != 0usize {
                return None;
            }
            if record_count > MAX_REL_STORE_RECORDS
                || eav_count > record_count
                || ave_count != eav_count
                || tea_count != eav_count
                || dominated_entity_count > MAX_REL_DOMINATED_ENTITIES
                || indicted_entity_count > MAX_REL_INDICTED_ENTITIES
                || cid_refcount_entries > MAX_REL_CID_REFCOUNTS
            {
                return None;
            }
            let next_seq = if accepted {
                if self.mutation_seq < u64::MAX {
                    self.mutation_seq + 1u64
                } else {
                    u64::MAX
                }
            } else {
                self.mutation_seq
            };
            Some((
                VerifiedRelStoreSemilattice {
                    record_count,
                    live_count: eav_count,
                    tombstone_count: record_count - eav_count,
                    eav_count,
                    ave_count,
                    tea_count,
                    dominated_entity_count,
                    indicted_entity_count,
                    cid_refcount_entries,
                    mutation_seq: next_seq,
                },
                emitted_zset_deltas,
            ))
        }
    }

    impl VerifiedSymbiosomeMachine {
        pub open spec fn spec_wf(&self) -> bool {
            self.contract_count <= MAX_SYMBIOSOME_CONTRACTS
                && self.balance_count <= MAX_SYMBIOSOME_BALANCES
                && self.hibernation_count <= MAX_SYMBIOSOME_HIBERNATIONS
                && self.tracked_miss_contracts <= MAX_SYMBIOSOME_TRACKED_MISS_CONTRACTS
                && self.tracked_miss_contracts <= self.contract_count
                && self.max_misses_per_contract <= MAX_SYMBIOSOME_CONSECUTIVE_MISSES_PER_CONTRACT
                && self.audited_epoch_entries <= MAX_SYMBIOSOME_LAST_AUDITED_EPOCHS
                && self.audited_epoch_entries <= self.contract_count
        }

        #[cfg_attr(verus_keep_ghost, verifier::when_used_as_spec(spec_wf))]
        #[inline] #[must_use]
        pub const fn wf(&self) -> (ok: bool)
            requires [ true ]
            ensures [ ok == self.spec_wf() ]
        {
            self.contract_count <= MAX_SYMBIOSOME_CONTRACTS
                && self.balance_count <= MAX_SYMBIOSOME_BALANCES
                && self.hibernation_count <= MAX_SYMBIOSOME_HIBERNATIONS
                && self.tracked_miss_contracts <= MAX_SYMBIOSOME_TRACKED_MISS_CONTRACTS
                && self.tracked_miss_contracts <= self.contract_count
                && self.max_misses_per_contract <= MAX_SYMBIOSOME_CONSECUTIVE_MISSES_PER_CONTRACT
                && self.audited_epoch_entries <= MAX_SYMBIOSOME_LAST_AUDITED_EPOCHS
                && self.audited_epoch_entries <= self.contract_count
        }

        #[inline]
        pub const fn new() -> (out: VerifiedSymbiosomeMachine)
            requires [ true ]
            ensures [
                out.wf(),
                out.contract_count == 0usize,
                out.balance_count == 0usize,
                out.hibernation_count == 0usize,
                out.tracked_miss_contracts == 0usize,
                out.max_misses_per_contract == 0usize,
                out.audited_epoch_entries == 0usize,
            ]
        {
            VerifiedSymbiosomeMachine {
                contract_count: 0,
                balance_count: 0,
                hibernation_count: 0,
                tracked_miss_contracts: 0,
                max_misses_per_contract: 0,
                audited_epoch_entries: 0,
            }
        }

        #[inline] #[must_use]
        pub const fn contract_count(&self) -> (n: usize)
            requires [ self.wf() ]
            ensures [ n == self.contract_count, n <= MAX_SYMBIOSOME_CONTRACTS ]
        {
            self.contract_count
        }

        #[inline] #[must_use]
        pub const fn balance_count(&self) -> (n: usize)
            requires [ self.wf() ]
            ensures [ n == self.balance_count, n <= MAX_SYMBIOSOME_BALANCES ]
        {
            self.balance_count
        }

        #[inline] #[must_use]
        pub const fn hibernation_count(&self) -> (n: usize)
            requires [ self.wf() ]
            ensures [ n == self.hibernation_count, n <= MAX_SYMBIOSOME_HIBERNATIONS ]
        {
            self.hibernation_count
        }

        #[inline] #[must_use]
        pub const fn max_misses_per_contract(&self) -> (n: usize)
            requires [ self.wf() ]
            ensures [ n == self.max_misses_per_contract, n <= MAX_SYMBIOSOME_CONSECUTIVE_MISSES_PER_CONTRACT ]
        {
            self.max_misses_per_contract
        }

        #[inline] #[must_use]
        pub const fn from_verified_snapshot(
            contract_count: usize,
            balance_count: usize,
            hibernation_count: usize,
            tracked_miss_contracts: usize,
            max_misses_per_contract: usize,
            audited_epoch_entries: usize,
        ) -> (out: Option<VerifiedSymbiosomeMachine>)
            requires [ true ]
            ensures [
                match out {
                    Some(m) => m.wf()
                        && m.contract_count == contract_count
                        && m.balance_count == balance_count
                        && m.hibernation_count == hibernation_count
                        && m.tracked_miss_contracts == tracked_miss_contracts
                        && m.max_misses_per_contract == max_misses_per_contract
                        && m.audited_epoch_entries == audited_epoch_entries,
                    None => true,
                },
            ]
        {
            if contract_count <= MAX_SYMBIOSOME_CONTRACTS
                && balance_count <= MAX_SYMBIOSOME_BALANCES
                && hibernation_count <= MAX_SYMBIOSOME_HIBERNATIONS
                && tracked_miss_contracts <= MAX_SYMBIOSOME_TRACKED_MISS_CONTRACTS
                && tracked_miss_contracts <= contract_count
                && max_misses_per_contract <= MAX_SYMBIOSOME_CONSECUTIVE_MISSES_PER_CONTRACT
                && audited_epoch_entries <= MAX_SYMBIOSOME_LAST_AUDITED_EPOCHS
                && audited_epoch_entries <= contract_count
            {
                Some(VerifiedSymbiosomeMachine {
                    contract_count,
                    balance_count,
                    hibernation_count,
                    tracked_miss_contracts,
                    max_misses_per_contract,
                    audited_epoch_entries,
                })
            } else {
                None
            }
        }

        #[inline] #[must_use]
        pub const fn validate_1hop_custody(
            owner_distinct_from_custodian: bool,
            hops: u8,
        ) -> (valid: bool)
            requires [ true ]
            ensures [
                valid == (hops == MBML_STRICT_HOPS && owner_distinct_from_custodian),
                hops != 1u8 ==> !valid,
                !owner_distinct_from_custodian ==> !valid,
            ]
        {
            hops == MBML_STRICT_HOPS && owner_distinct_from_custodian
        }

        #[inline] #[must_use]
        pub const fn evaluate_good_standing_after_discard(
            owner_good_before: bool,
            custodian_good_before: bool,
            owner_distinct_from_custodian: bool,
            hops: u8,
            missed_audits: u32,
            hibernation_registered: bool,
            hibernation_elapsed_secs: u64,
        ) -> (res: (bool, bool, bool, bool))
            requires [ owner_good_before ]
            ensures [
                (missed_audits as usize) <= MAX_SYMBIOSOME_CONSECUTIVE_MISSES_PER_CONTRACT ==> (
                    (res.2 <==> justified_discard_valid_spec(
                        hops == MBML_STRICT_HOPS && owner_distinct_from_custodian,
                        missed_audits,
                        hibernation_registered,
                        hibernation_elapsed_secs,
                    ))
                    && (res.3 <==> damp_symbiosome_default_authorized_spec(
                        hops == MBML_STRICT_HOPS && owner_distinct_from_custodian,
                        missed_audits,
                        hibernation_registered,
                        hibernation_elapsed_secs,
                    ))
                ),
                (missed_audits as usize) > MAX_SYMBIOSOME_CONSECUTIVE_MISSES_PER_CONTRACT ==> (!res.2 && !res.3),
                res.2 ==> res.0,
                res.3 ==> !res.1,
            ]
        {
            let within_bound =
                (missed_audits as usize) <= MAX_SYMBIOSOME_CONSECUTIVE_MISSES_PER_CONTRACT;
            let contract_is_1hop =
                VerifiedSymbiosomeMachine::validate_1hop_custody(owner_distinct_from_custodian, hops);
            let hibernating =
                hibernation_registered && hibernation_elapsed_secs <= MBML_HIBERNATION_MAX_SECS;
            let discard_justified =
                within_bound && contract_is_1hop && missed_audits >= 1u32 && !hibernating;
            let damp_authorized = discard_justified && missed_audits >= MBML_EVICTION_ROUNDS_R;
            let owner_good_after = if discard_justified { owner_good_before } else { false };
            let custodian_good_after = if damp_authorized { false } else { custodian_good_before };
            (owner_good_after, custodian_good_after, discard_justified, damp_authorized)
        }

        #[allow(clippy::too_many_arguments)]
        #[inline] #[must_use]
        pub const fn evaluate_missed_audit_window(
            &self,
            epoch_h: u64,
            start_epoch_h: u64,
            end_epoch_h: u64,
            has_last_epoch: bool,
            last_epoch_h: u64,
            hibernating_exempt: bool,
            prev_contract_misses: usize,
        ) -> (out: Option<(usize, u32)>)
            requires [ self.wf(), prev_contract_misses <= MAX_SYMBIOSOME_CONSECUTIVE_MISSES_PER_CONTRACT ]
            ensures [
                (epoch_h < start_epoch_h || epoch_h > end_epoch_h) ==> out.is_none(),
                (has_last_epoch && epoch_h <= last_epoch_h) ==> out.is_none(),
                match out {
                    Some((next_misses, prob_q16)) =>
                        next_misses <= MAX_SYMBIOSOME_CONSECUTIVE_MISSES_PER_CONTRACT
                        && prob_q16 <= (Q16_UNIT as u32)
                        && (hibernating_exempt ==> (next_misses == 0usize && prob_q16 == 0u32))
                        && (!hibernating_exempt ==> next_misses >= 1usize),
                    None => true,
                },
            ]
        {
            if epoch_h < start_epoch_h || epoch_h > end_epoch_h {
                return None;
            }
            if has_last_epoch && epoch_h <= last_epoch_h {
                return None;
            }
            if hibernating_exempt {
                return Some((0usize, 0u32));
            }
            let next_misses = if prev_contract_misses < MAX_SYMBIOSOME_CONSECUTIVE_MISSES_PER_CONTRACT {
                prev_contract_misses + 1usize
            } else {
                MAX_SYMBIOSOME_CONSECUTIVE_MISSES_PER_CONTRACT
            };
            let prob_q16 = progressive_eviction_prob_q16_kernel(next_misses as u32);
            Some((next_misses, prob_q16))
        }

        #[inline] #[must_use]
        pub const fn commit_step(
            self,
            contract_count: usize,
            balance_count: usize,
            hibernation_count: usize,
            tracked_miss_contracts: usize,
            max_misses_per_contract: usize,
            audited_epoch_entries: usize,
        ) -> (out: Option<VerifiedSymbiosomeMachine>)
            requires [ self.wf() ]
            ensures [
                match out {
                    Some(next) => next.wf()
                        && next.contract_count == contract_count
                        && next.balance_count == balance_count
                        && next.hibernation_count == hibernation_count
                        && next.tracked_miss_contracts == tracked_miss_contracts
                        && next.max_misses_per_contract == max_misses_per_contract
                        && next.audited_epoch_entries == audited_epoch_entries,
                    None => true,
                },
            ]
        {
            VerifiedSymbiosomeMachine::from_verified_snapshot(
                contract_count,
                balance_count,
                hibernation_count,
                tracked_miss_contracts,
                max_misses_per_contract,
                audited_epoch_entries,
            )
        }
    }

    impl VerifiedEntangledHlcMachine {
        pub open spec fn spec_wf(&self) -> bool {
            self.physical_ms <= MAX_ENTANGLED_HLC_PHYS_MS
                && -MAX_PROPER_TIME_OFFSET_MS <= self.radar_offset_ms
                && self.radar_offset_ms <= MAX_PROPER_TIME_OFFSET_MS
        }

        #[cfg_attr(verus_keep_ghost, verifier::when_used_as_spec(spec_wf))]
        #[inline] #[must_use]
        pub const fn wf(&self) -> (ok: bool)
            requires [ true ]
            ensures [ ok == self.spec_wf() ]
        {
            self.physical_ms <= MAX_ENTANGLED_HLC_PHYS_MS
                && -MAX_PROPER_TIME_OFFSET_MS <= self.radar_offset_ms
                && self.radar_offset_ms <= MAX_PROPER_TIME_OFFSET_MS
        }

        #[inline]
        pub const fn new(
            physical_ms: u64,
            logical: u32,
            raw_radar_offset_ms: i64,
        ) -> (out: VerifiedEntangledHlcMachine)
            requires [ true ]
            ensures [
                out.wf(),
                -MAX_PROPER_TIME_OFFSET_MS <= out.radar_offset_ms && out.radar_offset_ms <= MAX_PROPER_TIME_OFFSET_MS,
                out.logical == logical,
            ]
        {
            let clamped_phys = if physical_ms > MAX_ENTANGLED_HLC_PHYS_MS {
                MAX_ENTANGLED_HLC_PHYS_MS
            } else {
                physical_ms
            };
            let clamped_radar = if raw_radar_offset_ms > MAX_PROPER_TIME_OFFSET_MS {
                MAX_PROPER_TIME_OFFSET_MS
            } else if raw_radar_offset_ms < -MAX_PROPER_TIME_OFFSET_MS {
                -MAX_PROPER_TIME_OFFSET_MS
            } else {
                raw_radar_offset_ms
            };
            VerifiedEntangledHlcMachine {
                physical_ms: clamped_phys,
                logical,
                radar_offset_ms: clamped_radar,
            }
        }

        #[inline] #[must_use]
        pub const fn physical_ms(&self) -> (ms: u64)
            requires [ self.wf() ]
            ensures [ ms == self.physical_ms, ms <= MAX_ENTANGLED_HLC_PHYS_MS ]
        {
            self.physical_ms
        }

        #[inline] #[must_use]
        pub const fn logical(&self) -> (log: u32)
            requires [ self.wf() ]
            ensures [ log == self.logical ]
        {
            self.logical
        }

        #[inline] #[must_use]
        pub const fn radar_offset_ms(&self) -> (off: i64)
            requires [ self.wf() ]
            ensures [
                off == self.radar_offset_ms,
                -MAX_PROPER_TIME_OFFSET_MS <= off && off <= MAX_PROPER_TIME_OFFSET_MS,
            ]
        {
            self.radar_offset_ms
        }

        #[inline]
        pub const fn set_clamped_radar_offset(
            self,
            raw_offset_ms: i64,
        ) -> (out: VerifiedEntangledHlcMachine)
            requires [ self.wf() ]
            ensures [
                out.wf(),
                out.physical_ms == self.physical_ms,
                out.logical == self.logical,
                -MAX_PROPER_TIME_OFFSET_MS <= out.radar_offset_ms && out.radar_offset_ms <= MAX_PROPER_TIME_OFFSET_MS,
            ]
        {
            let clamped = if raw_offset_ms > MAX_PROPER_TIME_OFFSET_MS {
                MAX_PROPER_TIME_OFFSET_MS
            } else if raw_offset_ms < -MAX_PROPER_TIME_OFFSET_MS {
                -MAX_PROPER_TIME_OFFSET_MS
            } else {
                raw_offset_ms
            };
            VerifiedEntangledHlcMachine {
                physical_ms: self.physical_ms,
                logical: self.logical,
                radar_offset_ms: clamped,
            }
        }

        #[inline] #[must_use]
        pub const fn proper_time_ms(
            &self,
            wall_now_ms: u64,
            simulated_skew_ms: i64,
        ) -> (proper: u64)
            requires [ self.wf() ]
            ensures [ proper <= MAX_ENTANGLED_HLC_PROPER_MS ]
        {
            let sum: i128 = (wall_now_ms as i128)
                + (self.radar_offset_ms as i128)
                + (simulated_skew_ms as i128);
            if sum <= 0i128 {
                0u64
            } else if sum > (MAX_ENTANGLED_HLC_PROPER_MS as i128) {
                MAX_ENTANGLED_HLC_PROPER_MS
            } else {
                sum as u64
            }
        }

        #[inline] #[must_use]
        pub const fn tick_local(
            self,
            wall_now_ms: u64,
            simulated_skew_ms: i64,
        ) -> (out: (VerifiedEntangledHlcMachine, (u64, u32)))
            requires [ self.wf() ]
            ensures [
                out.0.wf(),
                out.1 == (out.0.physical_ms, out.0.logical),
                out.0.radar_offset_ms == self.radar_offset_ms,
                out.0.physical_ms >= self.physical_ms,
                (out.0.physical_ms > self.physical_ms)
                    || (out.0.physical_ms == self.physical_ms && out.0.logical >= self.logical),
                (self.physical_ms < MAX_ENTANGLED_HLC_PHYS_MS || self.logical < u32::MAX)
                    ==> ((out.0.physical_ms > self.physical_ms)
                        || (out.0.physical_ms == self.physical_ms && out.0.logical > self.logical)),
            ]
        {
            let proper_now_ms = self.proper_time_ms(wall_now_ms, simulated_skew_ms);
            let (next_ms, next_log) = if proper_now_ms > self.physical_ms {
                (proper_now_ms, 0u32)
            } else if self.logical < u32::MAX {
                (self.physical_ms, self.logical + 1u32)
            } else if self.physical_ms < MAX_ENTANGLED_HLC_PHYS_MS {
                (self.physical_ms + 1u64, 0u32)
            } else {
                (MAX_ENTANGLED_HLC_PHYS_MS, u32::MAX)
            };
            let next = VerifiedEntangledHlcMachine {
                physical_ms: next_ms,
                logical: next_log,
                radar_offset_ms: self.radar_offset_ms,
            };
            (next, (next_ms, next_log))
        }

        #[inline] #[must_use]
        pub const fn observe_remote(
            self,
            wall_now_ms: u64,
            simulated_skew_ms: i64,
            remote_ms: u64,
            remote_logical: u32,
            rtt_ms: u32,
        ) -> (out: (VerifiedEntangledHlcMachine, (u64, u32)))
            requires [ self.wf() ]
            ensures [
                out.0.wf(),
                out.1 == (out.0.physical_ms, out.0.logical),
                out.0.radar_offset_ms == self.radar_offset_ms,
                out.0.physical_ms >= self.physical_ms,
                (out.0.physical_ms > self.physical_ms)
                    || (out.0.physical_ms == self.physical_ms && out.0.logical >= self.logical),
                (self.physical_ms < MAX_ENTANGLED_HLC_PHYS_MS || self.logical < u32::MAX)
                    ==> ((out.0.physical_ms > self.physical_ms)
                        || (out.0.physical_ms == self.physical_ms && out.0.logical > self.logical)),
            ]
        {
            let proper_now_ms = self.proper_time_ms(wall_now_ms, simulated_skew_ms);
            let half_rtt: u64 = if (rtt_ms as u64) <= MAX_RADAR_RTT_MS {
                (rtt_ms / 2u32) as u64
            } else {
                0u64
            };
            let adjusted_remote_ms: u64 = if remote_ms <= u64::MAX - half_rtt {
                remote_ms + half_rtt
            } else {
                u64::MAX
            };
            let max_allowed: u64 = proper_now_ms + MAX_HLC_FUTURE_DRIFT_MS;
            let cr_phys: u64 = if adjusted_remote_ms > max_allowed {
                max_allowed
            } else {
                adjusted_remote_ms
            };
            let cr_log: u32 = if adjusted_remote_ms > max_allowed {
                0u32
            } else {
                remote_logical
            };
            let phys_ab: u64 = if self.physical_ms >= cr_phys {
                self.physical_ms
            } else {
                cr_phys
            };
            let max_phys: u64 = if proper_now_ms >= phys_ab {
                proper_now_ms
            } else {
                phys_ab
            };
            let (next_ms, next_log) = if max_phys > self.physical_ms && max_phys > cr_phys {
                (max_phys, 0u32)
            } else {
                let base_log: u32 = if self.physical_ms == max_phys && cr_phys == max_phys {
                    if self.logical >= cr_log {
                        self.logical
                    } else {
                        cr_log
                    }
                } else if self.physical_ms == max_phys {
                    self.logical
                } else {
                    cr_log
                };
                if base_log < u32::MAX {
                    (max_phys, base_log + 1u32)
                } else if max_phys < MAX_ENTANGLED_HLC_PHYS_MS {
                    (max_phys + 1u64, 0u32)
                } else {
                    (MAX_ENTANGLED_HLC_PHYS_MS, u32::MAX)
                }
            };
            let next = VerifiedEntangledHlcMachine {
                physical_ms: next_ms,
                logical: next_log,
                radar_offset_ms: self.radar_offset_ms,
            };
            (next, (next_ms, next_log))
        }

        #[inline] #[must_use]
        pub const fn observe_radar_sample(
            self,
            t1_ms: u64,
            t3_ms: u64,
            hold_ms: u64,
            t4_ms: u64,
        ) -> (out: (VerifiedEntangledHlcMachine, Option<(i64, u64)>))
            requires [ self.wf() ]
            ensures [
                out.0.wf(),
                out.0.physical_ms == self.physical_ms,
                out.0.logical == self.logical,
                match out.1 {
                    Some(res) => res.0 == out.0.radar_offset_ms
                        && res.1 <= MAX_RADAR_RTT_MS
                        && -MAX_PROPER_TIME_OFFSET_MS <= res.0
                        && res.0 <= MAX_PROPER_TIME_OFFSET_MS,
                    None => out.0 == self,
                },
            ]
        {
            if t1_ms > 9_000_000_000_000u64
                || t3_ms > 9_000_000_000_000u64
                || hold_ms > 600_000u64
                || t4_ms < t1_ms
            {
                return (self, None);
            }
            let elapsed = t4_ms - t1_ms;
            if elapsed < hold_ms {
                return (self, None);
            }
            let rtt_ms = elapsed - hold_ms;
            if rtt_ms > MAX_RADAR_RTT_MS || t3_ms < hold_ms {
                return (self, None);
            }
            let t2_ms = t3_ms - hold_ms;
            let raw_theta: i64 =
                ((t3_ms as i64) + (t2_ms as i64) - (t1_ms as i64) - (t4_ms as i64)) / 2i64;
            let next = self.set_clamped_radar_offset(raw_theta);
            let clamped = next.radar_offset_ms;
            (next, Some((clamped, rtt_ms)))
        }

        #[inline] #[must_use]
        pub const fn advance_causal_slot(
            self,
            slot_ms: u64,
            slot_logical: u32,
            is_first_slot: bool,
        ) -> (out: Option<VerifiedEntangledHlcMachine>)
            requires [ self.wf() ]
            ensures [
                match out {
                    Some(next) => next.wf()
                        && next.physical_ms == slot_ms
                        && next.logical == slot_logical
                        && (!is_first_slot ==> (
                            slot_ms > self.physical_ms
                            || (slot_ms == self.physical_ms && slot_logical >= self.logical)
                        )),
                    None => true,
                },
            ]
        {
            if slot_ms > MAX_ENTANGLED_HLC_PHYS_MS {
                return None;
            }
            if !is_first_slot
                && (slot_ms < self.physical_ms
                    || (slot_ms == self.physical_ms && slot_logical < self.logical))
            {
                return None;
            }
            Some(VerifiedEntangledHlcMachine {
                physical_ms: slot_ms,
                logical: slot_logical,
                radar_offset_ms: self.radar_offset_ms,
            })
        }
    }

    impl Firewall2252aCleanPermit {
        pub open spec fn spec_wf(&self) -> bool {
            self.category_code >= REPORT_CAT_CHILD_SAFETY
                && self.category_code <= REPORT_CAT_SELF_HARM_ENCOURAGEMENT
                && self.track_code >= REPORT_TRACK_A_STATUTORY_CONTRABAND
                && self.track_code <= REPORT_TRACK_D_BLIND_TRIBUNAL
                && self.window_entries >= 1u32
                && (self.window_entries as usize) <= MAX_TRIBUNAL_BUNDLE_ENTRIES
                && self.intentional_absence_stubs_emitted <= self.window_entries
                && self.indictment_nuke_targets <= self.window_entries
                && self.egress_contraband_media_bytes == 0u64
                && !self.egress_blob_key_present
                && (!(self.category_code >= REPORT_CAT_CHILD_SAFETY
                    && self.category_code <= REPORT_CAT_UNALIVING_SELF_HARM)
                    || (self.intentional_absence_stubs_emitted >= 1u32
                        && self.indictment_nuke_targets >= 1u32))
        }

        #[cfg_attr(verus_keep_ghost, verifier::when_used_as_spec(spec_wf))]
        #[inline] #[must_use]
        pub const fn wf(&self) -> (ok: bool)
            requires [ true ]
            ensures [ ok == self.spec_wf() ]
        {
            self.category_code >= REPORT_CAT_CHILD_SAFETY
                && self.category_code <= REPORT_CAT_SELF_HARM_ENCOURAGEMENT
                && self.track_code >= REPORT_TRACK_A_STATUTORY_CONTRABAND
                && self.track_code <= REPORT_TRACK_D_BLIND_TRIBUNAL
                && self.window_entries >= 1u32
                && (self.window_entries as usize) <= MAX_TRIBUNAL_BUNDLE_ENTRIES
                && self.intentional_absence_stubs_emitted <= self.window_entries
                && self.indictment_nuke_targets <= self.window_entries
                && self.egress_contraband_media_bytes == 0u64
                && !self.egress_blob_key_present
                && (!(self.category_code >= REPORT_CAT_CHILD_SAFETY
                    && self.category_code <= REPORT_CAT_UNALIVING_SELF_HARM)
                    || (self.intentional_absence_stubs_emitted >= 1u32
                        && self.indictment_nuke_targets >= 1u32))
        }

        #[inline] #[must_use]
        pub const fn category_code(&self) -> (c: u8)
            requires [ self.wf() ]
            ensures [ c == self.category_code ]
        {
            self.category_code
        }

        #[inline] #[must_use]
        pub const fn track_code(&self) -> (t: u8)
            requires [ self.wf() ]
            ensures [ t == self.track_code ]
        {
            self.track_code
        }

        #[inline] #[must_use]
        pub const fn window_entries(&self) -> (n: u32)
            requires [ self.wf() ]
            ensures [ n == self.window_entries, n >= 1u32, (n as usize) <= MAX_TRIBUNAL_BUNDLE_ENTRIES ]
        {
            self.window_entries
        }

        #[inline] #[must_use]
        pub const fn intentional_absence_stubs_emitted(&self) -> (n: u32)
            requires [ self.wf() ]
            ensures [
                n == self.intentional_absence_stubs_emitted,
                (self.category_code >= REPORT_CAT_CHILD_SAFETY
                    && self.category_code <= REPORT_CAT_UNALIVING_SELF_HARM) ==> n >= 1u32,
            ]
        {
            self.intentional_absence_stubs_emitted
        }

        #[inline] #[must_use]
        pub const fn indictment_nuke_targets(&self) -> (n: u32)
            requires [ self.wf() ]
            ensures [ n == self.indictment_nuke_targets ]
        {
            self.indictment_nuke_targets
        }

        #[inline] #[must_use]
        pub const fn egress_contraband_media_bytes(&self) -> (bytes: u64)
            requires [ self.wf() ]
            ensures [ bytes == 0u64, bytes == self.egress_contraband_media_bytes ]
        {
            self.egress_contraband_media_bytes
        }
    }

    impl Verified2252aFirewall {
        pub open spec fn spec_wf(&self) -> bool {
            self.bundle_category_code >= REPORT_CAT_CHILD_SAFETY
                && self.bundle_category_code <= REPORT_CAT_SELF_HARM_ENCOURAGEMENT
                && self.bundle_track_code >= REPORT_TRACK_A_STATUTORY_CONTRABAND
                && self.bundle_track_code <= REPORT_TRACK_D_BLIND_TRIBUNAL
                && (self.inspected_entries as usize) <= MAX_TRIBUNAL_BUNDLE_ENTRIES
                && (!self.saw_primary_item || self.inspected_entries >= 1u32)
                && self.intentional_absence_stubs_emitted <= self.inspected_entries
                && self.indictment_nuke_targets <= self.inspected_entries
                && self.egress_contraband_media_bytes == 0u64
                && !self.egress_blob_key_present
                && (!(self.saw_primary_item
                    && self.bundle_category_code >= REPORT_CAT_CHILD_SAFETY
                    && self.bundle_category_code <= REPORT_CAT_UNALIVING_SELF_HARM)
                    || (self.intentional_absence_stubs_emitted >= 1u32
                        && self.indictment_nuke_targets >= 1u32))
        }

        #[cfg_attr(verus_keep_ghost, verifier::when_used_as_spec(spec_wf))]
        #[inline] #[must_use]
        pub const fn wf(&self) -> (ok: bool)
            requires [ true ]
            ensures [ ok == self.spec_wf() ]
        {
            self.bundle_category_code >= REPORT_CAT_CHILD_SAFETY
                && self.bundle_category_code <= REPORT_CAT_SELF_HARM_ENCOURAGEMENT
                && self.bundle_track_code >= REPORT_TRACK_A_STATUTORY_CONTRABAND
                && self.bundle_track_code <= REPORT_TRACK_D_BLIND_TRIBUNAL
                && (self.inspected_entries as usize) <= MAX_TRIBUNAL_BUNDLE_ENTRIES
                && (!self.saw_primary_item || self.inspected_entries >= 1u32)
                && self.intentional_absence_stubs_emitted <= self.inspected_entries
                && self.indictment_nuke_targets <= self.inspected_entries
                && self.egress_contraband_media_bytes == 0u64
                && !self.egress_blob_key_present
                && (!(self.saw_primary_item
                    && self.bundle_category_code >= REPORT_CAT_CHILD_SAFETY
                    && self.bundle_category_code <= REPORT_CAT_UNALIVING_SELF_HARM)
                    || (self.intentional_absence_stubs_emitted >= 1u32
                        && self.indictment_nuke_targets >= 1u32))
        }

        #[inline] #[must_use]
        pub const fn is_named_2252a_or_trauma_channel(category_code: u8) -> (is_named: bool)
            requires [ true ]
            ensures [
                is_named == spec_is_named_2252a_or_trauma_channel(category_code),
                is_named == (category_code >= REPORT_CAT_CHILD_SAFETY && category_code <= REPORT_CAT_UNALIVING_SELF_HARM),
                (category_code == REPORT_CAT_CHILD_SAFETY
                    || category_code == REPORT_CAT_TERRORISM_EXTREME_GORE
                    || category_code == REPORT_CAT_PRIVATE_NON_CONSENSUAL_CONTENT
                    || category_code == REPORT_CAT_UNALIVING_SELF_HARM) ==> is_named,
                (category_code == 0u8 || category_code >= REPORT_CAT_PERSONAL_INFO_DOXXING) ==> !is_named,
            ]
        {
            category_code >= REPORT_CAT_CHILD_SAFETY && category_code <= REPORT_CAT_UNALIVING_SELF_HARM
        }

        #[inline] #[must_use]
        pub const fn report_category_track(category_code: u8) -> (track_code: u8)
            requires [ true ]
            ensures [
                track_code == spec_report_category_track(category_code),
                (category_code == 1u8 || category_code == 2u8) ==> track_code == REPORT_TRACK_A_STATUTORY_CONTRABAND,
                (category_code >= 3u8 && category_code <= 5u8) ==> track_code == REPORT_TRACK_B_VICTIM_PRIVACY_CRISIS,
                (category_code == 6u8 || category_code == 7u8) ==> track_code == REPORT_TRACK_C_LABELING_AND_FLOOD,
                (category_code >= 8u8 && category_code <= 13u8) ==> track_code == REPORT_TRACK_D_BLIND_TRIBUNAL,
                (category_code == 0u8 || category_code > 13u8) ==> track_code == 0u8,
            ]
        {
            if category_code == 1u8 || category_code == 2u8 {
                REPORT_TRACK_A_STATUTORY_CONTRABAND
            } else if category_code >= 3u8 && category_code <= 5u8 {
                REPORT_TRACK_B_VICTIM_PRIVACY_CRISIS
            } else if category_code == 6u8 || category_code == 7u8 {
                REPORT_TRACK_C_LABELING_AND_FLOOD
            } else if category_code >= 8u8 && category_code <= 13u8 {
                REPORT_TRACK_D_BLIND_TRIBUNAL
            } else {
                0u8
            }
        }

        #[inline] #[must_use]
        pub const fn is_civilian_presentable_category(category_code: u8) -> (presentable: bool)
            requires [ true ]
            ensures [
                presentable == spec_is_civilian_presentable_tribunal_category(category_code),
                spec_is_named_2252a_or_trauma_channel(category_code) ==> !presentable,
                (category_code == REPORT_CAT_EXPLICIT_ADULT_MEDIA
                    || category_code == REPORT_CAT_SPAM_BOT_FLOOD) ==> !presentable,
                (category_code == 0u8 || category_code > REPORT_CAT_SELF_HARM_ENCOURAGEMENT) ==> !presentable,
                (category_code == REPORT_CAT_PERSONAL_INFO_DOXXING
                    || (category_code >= REPORT_CAT_SCAM_AND_FRAUD
                        && category_code <= REPORT_CAT_SELF_HARM_ENCOURAGEMENT)) ==> presentable,
            ]
        {
            category_code == REPORT_CAT_PERSONAL_INFO_DOXXING
                || (category_code >= REPORT_CAT_SCAM_AND_FRAUD
                    && category_code <= REPORT_CAT_SELF_HARM_ENCOURAGEMENT)
        }

        #[inline] #[must_use]
        pub const fn classify_evidence_admission(
            category_code: u8,
            item_is_named_contraband: bool,
            item_media_bytes: u64,
            item_has_blob_key: bool,
        ) -> (dec: EvidenceFirewallDecision)
            requires [ true ]
            ensures [
                dec == spec_classify_2252a_evidence_admission(
                    category_code,
                    item_is_named_contraband,
                    item_media_bytes,
                    item_has_blob_key,
                ),
                dec.egress_media_bytes == 0u64,
                !dec.egress_blob_key_present,
                (spec_is_named_2252a_or_trauma_channel(category_code)
                    || item_is_named_contraband
                    || item_media_bytes > 0u64
                    || item_has_blob_key) ==> dec.emit_intentional_absence_stub,
                dec.emit_intentional_absence_stub == (
                    spec_is_named_2252a_or_trauma_channel(category_code)
                    || item_is_named_contraband
                    || item_media_bytes > 0u64
                    || item_has_blob_key
                ),
                dec.register_indictment_nuke_target
                    == (spec_is_named_2252a_or_trauma_channel(category_code) || item_is_named_contraband),
            ]
        {
            let is_named =
                Verified2252aFirewall::is_named_2252a_or_trauma_channel(category_code)
                    || item_is_named_contraband;
            let has_media_or_key = item_media_bytes > 0u64 || item_has_blob_key;
            EvidenceFirewallDecision {
                egress_media_bytes: 0u64,
                egress_blob_key_present: false,
                emit_intentional_absence_stub: is_named || has_media_or_key,
                register_indictment_nuke_target: is_named,
            }
        }

        #[allow(clippy::too_many_arguments)]
        #[inline] #[must_use]
        pub const fn authorize_civilian_bundle_admissibility(
            category_code: u8,
            egress_media_bytes: u64,
            egress_blob_key_present: bool,
            causal_chain_valid: bool,
            is_account_level_target: bool,
            primary_has_authenticated_nonempty_respondent_text: bool,
            authenticated_nonempty_respondent_excerpt_count: u32,
        ) -> (admissible: bool)
            requires [ true ]
            ensures [
                admissible == spec_authorize_civilian_tribunal_bundle_admissibility(
                    category_code,
                    egress_media_bytes,
                    egress_blob_key_present,
                    causal_chain_valid,
                    is_account_level_target,
                    primary_has_authenticated_nonempty_respondent_text,
                    authenticated_nonempty_respondent_excerpt_count,
                ),
                (egress_media_bytes > 0u64 || egress_blob_key_present) ==> !admissible,
                spec_is_named_2252a_or_trauma_channel(category_code) ==> !admissible,
                !spec_is_civilian_presentable_tribunal_category(category_code) ==> !admissible,
                !causal_chain_valid ==> !admissible,
                (authenticated_nonempty_respondent_excerpt_count == 0u32
                    || (!is_account_level_target && !primary_has_authenticated_nonempty_respondent_text))
                    ==> !admissible,
            ]
        {
            Verified2252aFirewall::is_civilian_presentable_category(category_code)
                && egress_media_bytes == 0u64
                && !egress_blob_key_present
                && causal_chain_valid
                && authenticated_nonempty_respondent_excerpt_count > 0u32
                && (is_account_level_target || primary_has_authenticated_nonempty_respondent_text)
        }

        #[inline] #[must_use]
        pub const fn finalize_verdict_storage_action(
            is_indicted: bool,
            is_exonerated: bool,
            flagged_target_count: u32,
        ) -> (act: VerdictStorageAction)
            requires [ true ]
            ensures [
                act == spec_finalize_tribunal_verdict_storage_action(
                    is_indicted,
                    is_exonerated,
                    flagged_target_count,
                ),
                !act.emit_user_toast,
                act.retained_payload_bytes == 0usize,
                (is_exonerated && !is_indicted) ==> (
                    act.tombstone_dossier_152b
                    && act.tombstone_wire_bytes == CAPSULE_HEADER_BYTES + CAPSULE_AUTH_ENVELOPE_BYTES
                    && act.tombstone_wire_bytes == CAPSULE_TOMBSTONE_WIRE_BYTES
                    && act.network_purge_count == 0u32
                ),
                is_indicted ==> (
                    !act.tombstone_dossier_152b
                    && act.tombstone_wire_bytes == 0usize
                    && act.network_purge_count == flagged_target_count
                ),
            ]
        {
            if is_indicted {
                VerdictStorageAction {
                    tombstone_dossier_152b: false,
                    tombstone_wire_bytes: 0usize,
                    retained_payload_bytes: 0usize,
                    network_purge_count: flagged_target_count,
                    emit_user_toast: false,
                }
            } else if is_exonerated {
                VerdictStorageAction {
                    tombstone_dossier_152b: true,
                    tombstone_wire_bytes: CAPSULE_HEADER_BYTES + CAPSULE_AUTH_ENVELOPE_BYTES,
                    retained_payload_bytes: 0usize,
                    network_purge_count: 0u32,
                    emit_user_toast: false,
                }
            } else {
                VerdictStorageAction {
                    tombstone_dossier_152b: false,
                    tombstone_wire_bytes: 0usize,
                    retained_payload_bytes: 0usize,
                    network_purge_count: 0u32,
                    emit_user_toast: false,
                }
            }
        }

        #[inline] #[must_use]
        pub const fn new(bundle_category_code: u8) -> (out: Option<Verified2252aFirewall>)
            requires [ true ]
            ensures [
                (bundle_category_code == 0u8 || bundle_category_code > REPORT_CAT_SELF_HARM_ENCOURAGEMENT)
                    ==> out.is_none(),
                match out {
                    Some(fw) => fw.wf()
                        && fw.bundle_category_code == bundle_category_code
                        && fw.egress_contraband_media_bytes == 0u64
                        && !fw.egress_blob_key_present
                        && fw.inspected_entries == 0u32
                        && !fw.saw_primary_item,
                    None => true,
                },
            ]
        {
            let track = Verified2252aFirewall::report_category_track(bundle_category_code);
            if track == 0u8 {
                None
            } else {
                Some(Verified2252aFirewall {
                    bundle_category_code,
                    bundle_track_code: track,
                    inspected_entries: 0,
                    saw_primary_item: false,
                    intentional_absence_stubs_emitted: 0,
                    indictment_nuke_targets: 0,
                    egress_contraband_media_bytes: 0,
                    egress_blob_key_present: false,
                })
            }
        }

        #[inline] #[must_use]
        pub const fn inspect_candidate_item(
            self,
            is_primary: bool,
            item_category_code: u8,
            item_is_named_contraband: bool,
            item_media_bytes: u64,
            item_has_blob_key: bool,
        ) -> (out: Option<(Verified2252aFirewall, EvidenceFirewallDecision)>)
            requires [ self.wf() ]
            ensures [
                (self.inspected_entries as usize >= MAX_TRIBUNAL_BUNDLE_ENTRIES) ==> out.is_none(),
                (is_primary && self.saw_primary_item) ==> out.is_none(),
                match out {
                    Some((next, dec)) => next.wf()
                        && dec.egress_media_bytes == 0u64
                        && !dec.egress_blob_key_present
                        && next.egress_contraband_media_bytes == 0u64
                        && !next.egress_blob_key_present
                        && next.inspected_entries == self.inspected_entries + 1u32
                        && (is_primary ==> next.saw_primary_item),
                    None => true,
                },
            ]
        {
            if (self.inspected_entries as usize) >= MAX_TRIBUNAL_BUNDLE_ENTRIES {
                return None;
            }
            if is_primary && self.saw_primary_item {
                return None;
            }
            let effective_cat = if is_primary {
                self.bundle_category_code
            } else {
                item_category_code
            };
            let dec = Verified2252aFirewall::classify_evidence_admission(
                effective_cat,
                item_is_named_contraband,
                item_media_bytes,
                item_has_blob_key,
            );
            let next_stubs = if dec.emit_intentional_absence_stub {
                self.intentional_absence_stubs_emitted + 1u32
            } else {
                self.intentional_absence_stubs_emitted
            };
            let next_nukes = if dec.register_indictment_nuke_target {
                self.indictment_nuke_targets + 1u32
            } else {
                self.indictment_nuke_targets
            };
            let next = Verified2252aFirewall {
                bundle_category_code: self.bundle_category_code,
                bundle_track_code: self.bundle_track_code,
                inspected_entries: self.inspected_entries + 1u32,
                saw_primary_item: self.saw_primary_item || is_primary,
                intentional_absence_stubs_emitted: next_stubs,
                indictment_nuke_targets: next_nukes,
                egress_contraband_media_bytes: self.egress_contraband_media_bytes + dec.egress_media_bytes,
                egress_blob_key_present: self.egress_blob_key_present || dec.egress_blob_key_present,
            };
            Some((next, dec))
        }

        #[inline] #[must_use]
        pub const fn seal_clean_permit(self) -> (out: Option<Firewall2252aCleanPermit>)
            requires [ self.wf() ]
            ensures [
                (!self.saw_primary_item || self.inspected_entries == 0u32) ==> out.is_none(),
                match out {
                    Some(permit) => permit.wf()
                        && permit.egress_contraband_media_bytes == 0u64
                        && !permit.egress_blob_key_present
                        && permit.category_code == self.bundle_category_code
                        && permit.track_code == self.bundle_track_code
                        && permit.window_entries == self.inspected_entries
                        && permit.intentional_absence_stubs_emitted == self.intentional_absence_stubs_emitted
                        && ((self.bundle_category_code >= REPORT_CAT_CHILD_SAFETY
                            && self.bundle_category_code <= REPORT_CAT_UNALIVING_SELF_HARM)
                            ==> (permit.intentional_absence_stubs_emitted >= 1u32
                                && permit.indictment_nuke_targets >= 1u32)),
                    None => true,
                },
            ]
        {
            if !self.saw_primary_item || self.inspected_entries == 0u32 {
                None
            } else {
                Some(Firewall2252aCleanPermit {
                    category_code: self.bundle_category_code,
                    track_code: self.bundle_track_code,
                    window_entries: self.inspected_entries,
                    intentional_absence_stubs_emitted: self.intentional_absence_stubs_emitted,
                    indictment_nuke_targets: self.indictment_nuke_targets,
                    egress_contraband_media_bytes: self.egress_contraband_media_bytes,
                    egress_blob_key_present: self.egress_blob_key_present,
                })
            }
        }
    }
}

#[cfg(verus_keep_ghost)]
verus! {

pub const CAP_RIGHT_READ: u16 = 1u16 << 0;
pub const CAP_RIGHT_WRITE: u16 = 1u16 << 2;
pub const MBML_CEIL_DENOM: u64 = 3_277;
pub const MBML_PI_C_CEIL: u64 = 1_310_640;
pub const PSI_DOMAIN_SEPARATOR: u64 = 0x4D59_4350_5349_3031;
pub const ISO_QR_MIN_VERSION: u8 = 1;
pub const ISO_QR_MAX_VERSION: u8 = 20;
pub const ISO_QR_QUIET_ZONE: usize = 4;
pub const ISO_QR_V7_L_BYTE_CAP: usize = 154;
pub const ISO_QR_V14_L_BYTE_CAP: usize = 458;
pub const ISO_QR_V20_L_BYTE_CAP: usize = 858;
pub const LIVE_UDP_PAIRING_URI_MAX_BYTES: usize = 140;

// ---------------------------------------------------------------------------
// 1. Einstein-Poincare Spacetime, Rateless IBLT & GF(2^64) Proofs
// ---------------------------------------------------------------------------
pub proof fn lemma_einstein_poincare_two_peer_symmetry(t_true: int, t_a0: int, t_b0: int, delta: int, d: int, hold_a: int, hold_b: int)
    requires -300_000 <= delta && delta <= 300_000, 0 <= d && d <= 5_000, 0 <= hold_a && hold_a <= 600_000, 0 <= hold_b && hold_b <= 600_000,
    ensures
        ((t_a0 + d + hold_b + delta) + (t_a0 + d + delta) - t_a0 - (t_a0 + 2 * d + hold_b)) / 2 == delta,
        (t_a0 + 2 * d + hold_b) - t_a0 - hold_b == 2 * d,
        ((t_b0 + d + hold_a) + (t_b0 + d) - (t_b0 + delta) - (t_b0 + 2 * d + hold_a + delta)) / 2 == -delta,
        (t_b0 + 2 * d + hold_a + delta) - (t_b0 + delta) - hold_a == 2 * d,
        (t_true + (delta / 2)) - ((t_true + delta) + ((-delta) / 2)) == 0,
{
    assert(((t_a0 + d + hold_b + delta) + (t_a0 + d + delta) - t_a0 - (t_a0 + 2 * d + hold_b)) == 2 * delta);
    assert(((t_b0 + d + hold_a) + (t_b0 + d) - (t_b0 + delta) - (t_b0 + 2 * d + hold_a + delta)) == -2 * delta);
    assert((t_true + (delta / 2)) - ((t_true + delta) + ((-delta) / 2)) == 0) by(nonlinear_arith);
}

pub open spec fn spec_key_matches_coset(key: u64, depth: u8, prefix: u64) -> bool {
    if depth == 0 { prefix == 0 } else if depth <= 64 { (key >> ((64u8 - depth) as u64)) == prefix } else { false }
}

#[verifier::bit_vector]
proof fn bv_xor_cancel(a: u64, b: u64, x: u64)
    ensures ((a ^ x) ^ (b ^ x)) == (a ^ b),
{}

pub proof fn lemma_sketch_cell_abelian_cancellation(
    l_cnt: int, r_cnt: int,
    l_id0: u64, l_id1: u64, l_id2: u64, l_id3: u64, l_chk: u64,
    r_id0: u64, r_id1: u64, r_id2: u64, r_id3: u64, r_chk: u64,
    id0: u64, id1: u64, id2: u64, id3: u64, tag: u64,
)
    ensures
        (l_cnt + 1) - (r_cnt + 1) == l_cnt - r_cnt,
        ((l_id0 ^ id0) ^ (r_id0 ^ id0)) == (l_id0 ^ r_id0),
        ((l_id1 ^ id1) ^ (r_id1 ^ id1)) == (l_id1 ^ r_id1),
        ((l_id2 ^ id2) ^ (r_id2 ^ id2)) == (l_id2 ^ r_id2),
        ((l_id3 ^ id3) ^ (r_id3 ^ id3)) == (l_id3 ^ r_id3),
        ((l_chk ^ tag) ^ (r_chk ^ tag)) == (l_chk ^ r_chk),
{
    bv_xor_cancel(l_id0, r_id0, id0);
    bv_xor_cancel(l_id1, r_id1, id1);
    bv_xor_cancel(l_id2, r_id2, id2);
    bv_xor_cancel(l_id3, r_id3, id3);
    bv_xor_cancel(l_chk, r_chk, tag);
}

pub open spec fn spec_xor_fold_u64(base: u64, items: Seq<u64>) -> u64
    decreases items.len(),
{
    if items.len() == 0 { base } else { spec_xor_fold_u64(base ^ items[0], items.subrange(1, items.len() as int)) }
}

pub proof fn lemma_sketch_cell_universe_cancellation(l: u64, r: u64, common: Seq<u64>)
    ensures (spec_xor_fold_u64(l, common) ^ spec_xor_fold_u64(r, common)) == (l ^ r),
    decreases common.len(),
{
    if common.len() > 0 {
        let head = common[0];
        lemma_sketch_cell_universe_cancellation(l ^ head, r ^ head, common.subrange(1, common.len() as int));
        bv_xor_cancel(l, r, head);
    }
}

#[verifier::bit_vector]
proof fn bv_coset_split_step(depth: u8, prefix: u64, key: u64)
    requires
        depth < 64u8, depth == 0u8 ==> prefix == 0u64,
        (depth == 0u8 && prefix == 0u64) || (depth > 0u8 && (key >> ((64u8 - depth) as u64)) == prefix),
    ensures
        ((key >> ((64u8 - (depth + 1u8)) as u64)) == (prefix << 1u64))
            != ((key >> ((64u8 - (depth + 1u8)) as u64)) == ((prefix << 1u64) | 1u64)),
{}

pub proof fn lemma_coset_binary_split_partitions(depth: u8, prefix: u64, key: u64)
    requires depth < 64u8, depth == 0u8 ==> prefix == 0u64, spec_key_matches_coset(key, depth, prefix),
    ensures spec_key_matches_coset(key, (depth + 1u8) as u8, prefix << 1u64) != spec_key_matches_coset(key, (depth + 1u8) as u8, (prefix << 1u64) | 1u64),
{
    bv_coset_split_step(depth, prefix, key);
}

pub open spec fn spec_gf64_xtime(a: u64) -> u64 {
    let red_mask: u64 = 0u64.wrapping_sub(a >> 63u64);
    (a << 1u64) ^ (0x1Bu64 & red_mask)
}

pub open spec fn spec_gf64_mul_acc(acc: u64, a: u64, b: u64, rem: nat) -> u64
    decreases rem,
{
    if rem == 0 {
        acc
    } else {
        let mask: u64 = 0u64.wrapping_sub(b & 1u64);
        spec_gf64_mul_acc(acc ^ (a & mask), spec_gf64_xtime(a), b >> 1u64, (rem - 1) as nat)
    }
}

pub open spec fn spec_gf64_mul(a: u64, b: u64) -> u64 {
    spec_gf64_mul_acc(0u64, a, b, 64)
}

#[verifier::bit_vector]
proof fn bv_gf64_xtime_linear(x: u64, y: u64)
    ensures spec_gf64_xtime(x ^ y) == (spec_gf64_xtime(x) ^ spec_gf64_xtime(y)),
{}

#[verifier::bit_vector]
proof fn bv_gf64_step_right(acc1: u64, acc2: u64, a: u64, b1: u64, b2: u64)
    ensures
        ((acc1 ^ acc2) ^ (a & 0u64.wrapping_sub((b1 ^ b2) & 1u64)))
            == ((acc1 ^ (a & 0u64.wrapping_sub(b1 & 1u64))) ^ (acc2 ^ (a & 0u64.wrapping_sub(b2 & 1u64)))),
        ((b1 ^ b2) >> 1u64) == ((b1 >> 1u64) ^ (b2 >> 1u64)),
{}

#[verifier::bit_vector]
proof fn bv_gf64_step_left(acc1: u64, acc2: u64, a1: u64, a2: u64, c: u64)
    ensures
        ((acc1 ^ acc2) ^ ((a1 ^ a2) & 0u64.wrapping_sub(c & 1u64)))
            == ((acc1 ^ (a1 & 0u64.wrapping_sub(c & 1u64))) ^ (acc2 ^ (a2 & 0u64.wrapping_sub(c & 1u64)))),
{}

#[verifier::bit_vector]
proof fn bv_gf64_base_identities(acc: u64, a: u64)
    ensures
        (0u64 ^ 0u64) == 0u64,
        (acc ^ (a & 0u64.wrapping_sub(0u64 & 1u64))) == acc,
        (0u64 >> 1u64) == 0u64,
        (0u64 ^ (a & 0u64.wrapping_sub(1u64 & 1u64))) == a,
        (1u64 >> 1u64) == 0u64,
{}

proof fn lemma_gf64_mul_acc_right_dist(acc1: u64, acc2: u64, a: u64, b1: u64, b2: u64, rem: nat)
    ensures spec_gf64_mul_acc(acc1 ^ acc2, a, b1 ^ b2, rem)
        == (spec_gf64_mul_acc(acc1, a, b1, rem) ^ spec_gf64_mul_acc(acc2, a, b2, rem)),
    decreases rem,
{
    if rem > 0 {
        bv_gf64_step_right(acc1, acc2, a, b1, b2);
        lemma_gf64_mul_acc_right_dist(
            acc1 ^ (a & 0u64.wrapping_sub(b1 & 1u64)),
            acc2 ^ (a & 0u64.wrapping_sub(b2 & 1u64)),
            spec_gf64_xtime(a), b1 >> 1u64, b2 >> 1u64, (rem - 1) as nat,
        );
    }
}

proof fn lemma_gf64_mul_acc_left_dist(acc1: u64, acc2: u64, a1: u64, a2: u64, c: u64, rem: nat)
    ensures spec_gf64_mul_acc(acc1 ^ acc2, a1 ^ a2, c, rem)
        == (spec_gf64_mul_acc(acc1, a1, c, rem) ^ spec_gf64_mul_acc(acc2, a2, c, rem)),
    decreases rem,
{
    if rem > 0 {
        bv_gf64_step_left(acc1, acc2, a1, a2, c);
        bv_gf64_xtime_linear(a1, a2);
        lemma_gf64_mul_acc_left_dist(
            acc1 ^ (a1 & 0u64.wrapping_sub(c & 1u64)),
            acc2 ^ (a2 & 0u64.wrapping_sub(c & 1u64)),
            spec_gf64_xtime(a1), spec_gf64_xtime(a2), c >> 1u64, (rem - 1) as nat,
        );
    }
}

proof fn lemma_gf64_mul_acc_zero_rhs(acc: u64, a: u64, rem: nat)
    ensures spec_gf64_mul_acc(acc, a, 0u64, rem) == acc,
    decreases rem,
{
    if rem > 0 {
        bv_gf64_base_identities(acc, a);
        lemma_gf64_mul_acc_zero_rhs(acc, spec_gf64_xtime(a), (rem - 1) as nat);
    }
}

pub proof fn lemma_gf64_mul_bilinearity(a: u64, b: u64, c: u64)
    ensures
        spec_gf64_mul(a, b ^ c) == (spec_gf64_mul(a, b) ^ spec_gf64_mul(a, c)),
        spec_gf64_mul(a ^ b, c) == (spec_gf64_mul(a, c) ^ spec_gf64_mul(b, c)),
        spec_gf64_mul(a, 1u64) == a,
        spec_gf64_mul(a, 0u64) == 0u64,
{
    bv_gf64_base_identities(0u64, a);
    lemma_gf64_mul_acc_right_dist(0u64, 0u64, a, b, c, 64);
    lemma_gf64_mul_acc_left_dist(0u64, 0u64, a, b, c, 64);
    lemma_gf64_mul_acc_zero_rhs(a, spec_gf64_xtime(a), 63);
    lemma_gf64_mul_acc_zero_rhs(0u64, a, 64);
}

pub open spec fn spec_decide_capsule_lattice_join(
    local_exists: bool,
    local_tombstone: bool,
    local_hlc_ms: u64,
    local_hlc_logical: u32,
    local_tiebreak: u64,
    remote_tombstone: bool,
    remote_hlc_ms: u64,
    remote_hlc_logical: u32,
    remote_tiebreak: u64,
) -> u8 {
    if !local_exists {
        CAPSULE_JOIN_ACCEPT_REMOTE
    } else if local_tombstone && !remote_tombstone {
        CAPSULE_JOIN_KEEP_LOCAL
    } else if remote_tombstone && !local_tombstone {
        CAPSULE_JOIN_ACCEPT_REMOTE
    } else if remote_hlc_ms > local_hlc_ms
        || (remote_hlc_ms == local_hlc_ms && remote_hlc_logical > local_hlc_logical)
        || (remote_hlc_ms == local_hlc_ms
            && remote_hlc_logical == local_hlc_logical
            && remote_tiebreak > local_tiebreak)
    {
        CAPSULE_JOIN_ACCEPT_REMOTE
    } else {
        CAPSULE_JOIN_KEEP_LOCAL
    }
}

pub proof fn theorem_capsule_lattice_join_laws(
    a_tomb: bool,
    a_ms: u64,
    a_log: u32,
    a_tb: u64,
    b_tomb: bool,
    b_ms: u64,
    b_log: u32,
    b_tb: u64,
)
    ensures
        (a_tomb && !b_tomb) ==> spec_decide_capsule_lattice_join(true, a_tomb, a_ms, a_log, a_tb, b_tomb, b_ms, b_log, b_tb) == CAPSULE_JOIN_KEEP_LOCAL,
        (!a_tomb && b_tomb) ==> spec_decide_capsule_lattice_join(true, a_tomb, a_ms, a_log, a_tb, b_tomb, b_ms, b_log, b_tb) == CAPSULE_JOIN_ACCEPT_REMOTE,
        spec_decide_capsule_lattice_join(true, a_tomb, a_ms, a_log, a_tb, a_tomb, a_ms, a_log, a_tb) == CAPSULE_JOIN_KEEP_LOCAL,
        (a_tomb != b_tomb || a_ms != b_ms || a_log != b_log || a_tb != b_tb) ==> (
            (spec_decide_capsule_lattice_join(true, a_tomb, a_ms, a_log, a_tb, b_tomb, b_ms, b_log, b_tb) == CAPSULE_JOIN_ACCEPT_REMOTE)
            == (spec_decide_capsule_lattice_join(true, b_tomb, b_ms, b_log, b_tb, a_tomb, a_ms, a_log, a_tb) == CAPSULE_JOIN_KEEP_LOCAL)
        ),
{}

#[derive(Copy, Clone, PartialEq, Eq)]
pub struct CapsuleCrdtKey {
    pub valid_nullifier: bool,
    pub tombstone: bool,
    pub hlc_ms: u64,
    pub hlc_logical: u32,
    pub tiebreak: u64,
}

pub open spec fn spec_capsule_crdt_join_decision(
    local_valid_nullifier: bool,
    local_tombstone: bool,
    local_hlc_ms: u64,
    local_hlc_logical: u32,
    local_tiebreak: u64,
    remote_valid_nullifier: bool,
    remote_tombstone: bool,
    remote_hlc_ms: u64,
    remote_hlc_logical: u32,
    remote_tiebreak: u64,
) -> u8 {
    let accept_remote = (!local_valid_nullifier && remote_valid_nullifier)
        || (local_valid_nullifier == remote_valid_nullifier
            && ((!local_tombstone && remote_tombstone)
                || (local_tombstone == remote_tombstone
                    && (remote_hlc_ms > local_hlc_ms
                        || (remote_hlc_ms == local_hlc_ms && remote_hlc_logical > local_hlc_logical)
                        || (remote_hlc_ms == local_hlc_ms
                            && remote_hlc_logical == local_hlc_logical
                            && remote_tiebreak > local_tiebreak)))));
    if accept_remote { CAPSULE_JOIN_ACCEPT_REMOTE } else { CAPSULE_JOIN_KEEP_LOCAL }
}

pub open spec fn spec_capsule_crdt_join(a: CapsuleCrdtKey, b: CapsuleCrdtKey) -> CapsuleCrdtKey {
    if spec_capsule_crdt_join_decision(
        a.valid_nullifier, a.tombstone, a.hlc_ms, a.hlc_logical, a.tiebreak,
        b.valid_nullifier, b.tombstone, b.hlc_ms, b.hlc_logical, b.tiebreak,
    ) == CAPSULE_JOIN_ACCEPT_REMOTE {
        b
    } else {
        a
    }
}

pub proof fn theorem_capsule_crdt_join_semilattice_laws(
    a: CapsuleCrdtKey,
    b: CapsuleCrdtKey,
    c: CapsuleCrdtKey,
)
    ensures
        spec_capsule_crdt_join(a, a) == a,
        spec_capsule_crdt_join(a, b) == spec_capsule_crdt_join(b, a),
        spec_capsule_crdt_join(spec_capsule_crdt_join(a, b), c) == spec_capsule_crdt_join(a, spec_capsule_crdt_join(b, c)),
        (b.valid_nullifier && !a.valid_nullifier) ==> spec_capsule_crdt_join(a, b) == b,
        (a.valid_nullifier == b.valid_nullifier && b.tombstone && !a.tombstone) ==> spec_capsule_crdt_join(a, b) == b,
{}

// ---------------------------------------------------------------------------
// 3. 1-Hop MBML Custody, Q16.16 Hyperbolic Pricing, Credit Cutoff & Good-Standing Proofs
// ---------------------------------------------------------------------------
pub open spec fn symbiosome_contract_is_strict_1hop_spec(owner_id: u64, custodian_id: u64, hops: u8) -> bool {
    hops == MBML_STRICT_HOPS && owner_id != custodian_id
}

pub open spec fn mbml_pi_carbon_spec(u_q16: u32) -> u64 {
    let u = if u_q16 > MBML_UTIL_CLAMP { MBML_UTIL_CLAMP as u64 } else { u_q16 as u64 };
    (Q16_SQUARED / ((Q16_UNIT - u) as u64)) as u64
}

pub open spec fn mbml_pi_phosphorus_spec(u_q16: u32) -> u64 {
    (MBML_PI_P_WEIGHT * mbml_pi_carbon_spec(u_q16)) as u64
}

proof fn lemma_mbml_pi_carbon_bounds(denom: u64)
    requires MBML_CEIL_DENOM <= denom && denom <= Q16_UNIT,
    ensures
        Q16_SQUARED / denom <= MBML_PI_C_CEIL,
        Q16_SQUARED / denom >= Q16_UNIT,
        Q16_SQUARED / MBML_CEIL_DENOM == MBML_PI_C_CEIL,
        Q16_SQUARED / Q16_UNIT == Q16_UNIT,
{
    assert(Q16_SQUARED / MBML_CEIL_DENOM == MBML_PI_C_CEIL) by (compute);
    assert(Q16_SQUARED / Q16_UNIT == Q16_UNIT) by (compute);
    assert(Q16_SQUARED / denom <= Q16_SQUARED / MBML_CEIL_DENOM) by (nonlinear_arith)
        requires denom >= MBML_CEIL_DENOM, MBML_CEIL_DENOM == 3_277u64, Q16_SQUARED == 4_294_967_296u64;
    assert(Q16_SQUARED / denom >= Q16_SQUARED / Q16_UNIT) by (nonlinear_arith)
        requires denom <= Q16_UNIT, denom >= 3_277u64, Q16_UNIT == 65_536u64, Q16_SQUARED == 4_294_967_296u64;
}

proof fn lemma_mbml_bilateral_no_overflow(delta_carbon: u64, pi_c: u128, delta_phosphorus: u64, pi_p: u128)
    requires pi_c <= 1_310_640u128, pi_p <= 5_242_560u128,
    ensures
        (delta_carbon as u128) * pi_c <= (u64::MAX as u128) * 1_310_640u128,
        (delta_phosphorus as u128) * pi_p <= (u64::MAX as u128) * 5_242_560u128,
{
    assert((delta_carbon as u128) * pi_c <= (u64::MAX as u128) * 1_310_640u128) by (nonlinear_arith) requires pi_c <= 1_310_640u128;
    assert((delta_phosphorus as u128) * pi_p <= (u64::MAX as u128) * 5_242_560u128) by (nonlinear_arith) requires pi_p <= 5_242_560u128;
}

pub proof fn lemma_mbml_pricing_monotone(u1: u32, u2: u32)
    requires u1 <= u2,
    ensures mbml_pi_carbon_spec(u1) <= mbml_pi_carbon_spec(u2), mbml_pi_phosphorus_spec(u1) <= mbml_pi_phosphorus_spec(u2),
{
    let d1: u64 = (Q16_UNIT - (if u1 > MBML_UTIL_CLAMP { MBML_UTIL_CLAMP as u64 } else { u1 as u64 })) as u64;
    let d2: u64 = (Q16_UNIT - (if u2 > MBML_UTIL_CLAMP { MBML_UTIL_CLAMP as u64 } else { u2 as u64 })) as u64;
    assert(Q16_SQUARED / d1 <= Q16_SQUARED / d2) by (nonlinear_arith)
        requires d2 <= d1, d2 >= MBML_CEIL_DENOM, MBML_CEIL_DENOM == 3_277u64, Q16_SQUARED == 4_294_967_296u64;
}

pub open spec fn mbml_bilateral_credit_spec(delta_carbon: u64, u_c_q16: u32, delta_phosphorus: u64, u_p_q16: u32) -> nat {
    (delta_carbon as nat) * (mbml_pi_carbon_spec(u_c_q16) as nat) + (delta_phosphorus as nat) * (mbml_pi_phosphorus_spec(u_p_q16) as nat)
}

pub open spec fn spec_progressive_eviction_prob_q16(missed_round_i: u32) -> u32 {
    if missed_round_i == 0u32 { 0u32 }
    else if missed_round_i >= MBML_EVICTION_ROUNDS_R { Q16_UNIT as u32 }
    else { (Q16_UNIT / ((MBML_EVICTION_ROUNDS_R - missed_round_i + 1u32) as u64)) as u32 }
}

pub proof fn lemma_mbml_eviction_prob_monotone(r1: u32, r2: u32)
    requires r1 <= r2,
    ensures spec_progressive_eviction_prob_q16(r1) <= spec_progressive_eviction_prob_q16(r2),
        spec_progressive_eviction_prob_q16(5u32) == (Q16_UNIT as u32),
{
    assert(spec_progressive_eviction_prob_q16(5u32) == (Q16_UNIT as u32)) by (compute);
    if r1 >= 1u32 && r2 < 5u32 {
        assert(spec_progressive_eviction_prob_q16(r1) <= spec_progressive_eviction_prob_q16(r2)) by (nonlinear_arith)
            requires 1u32 <= r1 && r1 <= r2 && r2 < 5u32,
                Q16_UNIT == 65_536u64, MBML_EVICTION_ROUNDS_R == 5u32;
    }
}

pub open spec fn is_hibernating_exempt_spec(hibernation_registered: bool, hibernation_elapsed_secs: u64) -> bool {
    hibernation_registered && hibernation_elapsed_secs <= MBML_HIBERNATION_MAX_SECS
}

pub open spec fn justified_discard_valid_spec(contract_is_1hop: bool, missed_audits: u32, hibernation_registered: bool, hibernation_elapsed_secs: u64) -> bool {
    contract_is_1hop && missed_audits >= 1u32 && !is_hibernating_exempt_spec(hibernation_registered, hibernation_elapsed_secs)
}

pub open spec fn damp_symbiosome_default_authorized_spec(contract_is_1hop: bool, missed_audits: u32, hibernation_registered: bool, hibernation_elapsed_secs: u64) -> bool {
    justified_discard_valid_spec(contract_is_1hop, missed_audits, hibernation_registered, hibernation_elapsed_secs) && missed_audits >= MBML_EVICTION_ROUNDS_R
}

pub proof fn inhabited_l5_gates_and_mbml()
    ensures
        exists|u: u32| #[trigger] mbml_pi_carbon_spec(u) >= Q16_UNIT && mbml_pi_phosphorus_spec(u) == 4u64 * mbml_pi_carbon_spec(u),
{
    assert(mbml_pi_carbon_spec(0u32) == Q16_UNIT) by (compute);
    assert(mbml_pi_phosphorus_spec(0u32) == 4u64 * mbml_pi_carbon_spec(0u32)) by (compute);
}

pub proof fn witness_l5_data_and_mbml_lifecycle()
    ensures
        symbiosome_contract_is_strict_1hop_spec(1u64, 2u64, 1u8),
        !symbiosome_contract_is_strict_1hop_spec(1u64, 2u64, 2u8),
        mbml_pi_carbon_spec(0u32) == Q16_UNIT,
        mbml_pi_phosphorus_spec(MBML_UTIL_CLAMP) == 4u64 * MBML_PI_C_CEIL,
        justified_discard_valid_spec(true, 1u32, false, 0u64),
        damp_symbiosome_default_authorized_spec(true, 5u32, false, 0u64),
{
    assert(mbml_pi_carbon_spec(0u32) == Q16_UNIT) by (compute);
    assert(mbml_pi_carbon_spec(MBML_UTIL_CLAMP) == MBML_PI_C_CEIL) by (compute);
    assert(mbml_pi_phosphorus_spec(MBML_UTIL_CLAMP) == 4u64 * MBML_PI_C_CEIL) by (compute);
}

// ---------------------------------------------------------------------------
// 6. Exodus Media Scrubbing, 4-Tier Visibility, 24h Gathering Key Erasure & Gatherings
// ---------------------------------------------------------------------------
#[derive(Copy, Clone, PartialEq, Eq)]
pub enum SegmentKind { JpegApp1ExifGpsXmp, JpegApp13Iptc, JpegCom, PngExifTextTime, WebpExifXmp, PixelEntropyScan, SafeContainerHeader }

#[derive(Copy, Clone, PartialEq, Eq)]
pub struct MediaSegment { pub kind: SegmentKind, pub byte_len: u64 }

pub open spec fn is_forbidden_segment_spec(kind: SegmentKind) -> bool {
    !matches!(kind, SegmentKind::PixelEntropyScan | SegmentKind::SafeContainerHeader)
}

pub open spec fn filter_scrub_spec(segs: Seq<MediaSegment>) -> Seq<MediaSegment>
    decreases segs.len(),
{
    if segs.len() == 0 { Seq::empty() }
    else {
        let rest = filter_scrub_spec(segs.subrange(1, segs.len() as int));
        if is_forbidden_segment_spec(segs[0].kind) { rest } else { seq![segs[0]] + rest }
    }
}

pub open spec fn pixel_segments_only_spec(segs: Seq<MediaSegment>) -> Seq<MediaSegment>
    decreases segs.len(),
{
    if segs.len() == 0 { Seq::empty() }
    else {
        let rest = pixel_segments_only_spec(segs.subrange(1, segs.len() as int));
        if segs[0].kind == SegmentKind::PixelEntropyScan { seq![segs[0]] + rest } else { rest }
    }
}

pub open spec fn total_bytes_spec(segs: Seq<MediaSegment>) -> nat
    decreases segs.len(),
{
    if segs.len() == 0 { 0nat } else { (segs[0].byte_len as nat) + total_bytes_spec(segs.subrange(1, segs.len() as int)) }
}

pub open spec fn no_forbidden_segments_spec(segs: Seq<MediaSegment>) -> bool {
    forall|i: int| 0 <= i < segs.len() ==> !is_forbidden_segment_spec(#[trigger] segs[i].kind)
}

pub proof fn lemma_filter_scrub_soundness(segs: Seq<MediaSegment>)
    ensures
        no_forbidden_segments_spec(filter_scrub_spec(segs)),
        pixel_segments_only_spec(filter_scrub_spec(segs)) == pixel_segments_only_spec(segs),
        total_bytes_spec(filter_scrub_spec(segs)) <= total_bytes_spec(segs),
    decreases segs.len(),
{
    if segs.len() > 0 {
        let head = segs[0];
        let tail = segs.subrange(1, segs.len() as int);
        lemma_filter_scrub_soundness(tail);
        let f_tail = filter_scrub_spec(tail);
        if !is_forbidden_segment_spec(head.kind) {
            let f_segs = seq![head] + f_tail;
            let sub = f_segs.subrange(1, f_segs.len() as int);
            assert(sub.len() == f_tail.len());
            vstd::assert_seqs_equal!(sub == f_tail);
        }
    }
}

#[derive(Copy, Clone, PartialEq, Eq)]
pub enum ArchiveSource {
    MetaFacebookZip,
    InstagramZip,
    LocalExportZip,
}

#[derive(Copy, Clone, PartialEq, Eq)]
pub struct RawArchiveBlob {
    pub source: ArchiveSource,
    pub content_digest: u64,
    pub has_exif_gps: bool,
    pub has_device_serial_exif: bool,
    pub has_tracking_query_params: bool,
    pub raw_byte_len: usize,
}

#[derive(Copy, Clone, PartialEq, Eq)]
pub struct ScrubbedCasBlob {
    pub cas_digest: u64,
    pub has_exif_gps: bool,
    pub has_device_serial_exif: bool,
    pub has_tracking_query_params: bool,
    pub uploaded_to_third_party: bool,
    pub local_airgapped_parse: bool,
    pub scrubbed_byte_len: usize,
}

pub struct Zone2CasAndGossipAdmission {
    pub admitted_to_zone2_cas: bool,
    pub admitted_to_l5_gossip: bool,
    pub blob: ScrubbedCasBlob,
}

pub open spec fn scrub_archive_blob_spec(raw: RawArchiveBlob) -> ScrubbedCasBlob {
    ScrubbedCasBlob { cas_digest: raw.content_digest, has_exif_gps: false, has_device_serial_exif: false,
        has_tracking_query_params: false, uploaded_to_third_party: false, local_airgapped_parse: true,
        scrubbed_byte_len: raw.raw_byte_len, }
}

pub open spec fn blob_egress_safe_spec(blob: ScrubbedCasBlob) -> bool {
    !blob.has_exif_gps && !blob.has_device_serial_exif && !blob.has_tracking_query_params
        && !blob.uploaded_to_third_party && blob.local_airgapped_parse
}

pub open spec fn admit_to_zone2_cas_and_gossip_spec(blob: ScrubbedCasBlob,
    want_gossip: bool) -> Zone2CasAndGossipAdmission {
    if blob_egress_safe_spec(blob) && blob.scrubbed_byte_len > 0usize {
        Zone2CasAndGossipAdmission { admitted_to_zone2_cas: true, admitted_to_l5_gossip: want_gossip, blob }
    } else { Zone2CasAndGossipAdmission { admitted_to_zone2_cas: false, admitted_to_l5_gossip: false, blob } }
}

pub proof fn theorem_exodus_zero_cloud_and_zero_exif_egress(raw: RawArchiveBlob, candidate: ScrubbedCasBlob,
    want_gossip: bool)
    ensures
        ({
            let scrubbed = scrub_archive_blob_spec(raw);
            scrubbed.has_exif_gps == false && scrubbed.has_tracking_query_params == false
                && scrubbed.uploaded_to_third_party == false
        }),
        ({
            let adm = admit_to_zone2_cas_and_gossip_spec(candidate, want_gossip);
            (adm.admitted_to_zone2_cas || adm.admitted_to_l5_gossip) ==> (adm.blob.has_exif_gps == false && adm.blob.has_tracking_query_params == false
                && adm.blob.uploaded_to_third_party == false)
        }),
{ }

pub proof fn witness_exodus_zero_cloud_and_zero_exif_egress()
    ensures exists|raw: RawArchiveBlob, adm: Zone2CasAndGossipAdmission|
        raw.has_exif_gps && raw.has_tracking_query_params
        && adm == admit_to_zone2_cas_and_gossip_spec(#[trigger] scrub_archive_blob_spec(raw), true)
        && #[trigger] adm.admitted_to_zone2_cas && adm.admitted_to_l5_gossip
        && !adm.blob.has_exif_gps && !adm.blob.has_tracking_query_params && !adm.blob.uploaded_to_third_party,
{
    let raw = RawArchiveBlob { source: ArchiveSource::InstagramZip, content_digest: 0xDEAD_BEEF_CAFE_BABEu64,
        has_exif_gps: true, has_device_serial_exif: true, has_tracking_query_params: true,
        raw_byte_len: 4096usize, };
    let scrubbed = scrub_archive_blob_spec(raw);
    let adm = admit_to_zone2_cas_and_gossip_spec(scrubbed, true);
    assert(adm.admitted_to_zone2_cas);
    assert(adm.admitted_to_l5_gossip);
    assert(!adm.blob.has_exif_gps);
    assert(!adm.blob.has_tracking_query_params);
    assert(!adm.blob.uploaded_to_third_party);
}

#[derive(Copy, Clone, PartialEq, Eq)]
pub struct RawContact {
    pub raw_case_fold_id: u64,
    pub whitespace_noise: u16,
}

#[derive(Copy, Clone, PartialEq, Eq)]
pub struct PsiToken {
    pub cohort_tag: u64,
    pub blinded_contact_tag: u64,
}

#[derive(Copy, Clone, PartialEq, Eq)]
pub struct OutsiderTranscript {
    pub known_cohort_key: Option<u64>,
    pub intercepted_token: PsiToken,
}

pub open spec fn normalize_contact(c: RawContact) -> u64 {
    c.raw_case_fold_id
}

pub open spec fn psi_token_spec(k_cohort: u64, contact: RawContact) -> PsiToken {
    let norm = normalize_contact(contact);
    PsiToken { cohort_tag: k_cohort ^ PSI_DOMAIN_SEPARATOR, blinded_contact_tag: norm ^ k_cohort }
}

pub open spec fn outsider_can_test_contact_spec(outsider: OutsiderTranscript, k_cohort: u64,
    guess_contact: RawContact) -> bool {
    match outsider.known_cohort_key {
        Some(k_held) => psi_token_spec(k_held, guess_contact) == psi_token_spec(k_cohort, guess_contact),
        None => false,
    }
}

proof fn lemma_psi_token_injective(k_a: u64, c_a: RawContact, k_b: u64, c_b: RawContact)
    ensures (psi_token_spec(k_a, c_a) == psi_token_spec(k_b, c_b)) <==> (
        k_a == k_b && normalize_contact(c_a) == normalize_contact(c_b) ),
{
    let n_a = normalize_contact(c_a);
    let n_b = normalize_contact(c_b);
    assert(((k_a ^ PSI_DOMAIN_SEPARATOR == k_b ^ PSI_DOMAIN_SEPARATOR) && ((n_a ^ k_a) == (n_b ^ k_b)))
            <==> (k_a == k_b && n_a == n_b)
    ) by (bit_vector);
}

pub proof fn theorem_blinded_cohort_psi_privacy(k_a: u64, c_a: RawContact, k_b: u64, c_b: RawContact,
    outsider: OutsiderTranscript, target_contact: RawContact)
    ensures (psi_token_spec(k_a, c_a) == psi_token_spec(k_b, c_b)) <==> (
        k_a == k_b && normalize_contact(c_a) == normalize_contact(c_b) ),
        (k_a != k_b) ==> (psi_token_spec(k_a, c_a) != psi_token_spec(k_b, c_b)),
        (outsider.known_cohort_key != Some(k_a)) ==> !outsider_can_test_contact_spec(outsider, k_a, target_contact),
{
    lemma_psi_token_injective(k_a, c_a, k_b, c_b);
    if let Some(k_held) = outsider.known_cohort_key {
        if k_held != k_a { lemma_psi_token_injective(k_held, target_contact, k_a, target_contact); }
    }
}

pub proof fn witness_blinded_cohort_psi_privacy()
    ensures
        exists|k_shared: u64, k_other: u64, c_a: RawContact, c_b: RawContact, outsider: OutsiderTranscript|
            k_shared != k_other && c_a.whitespace_noise != c_b.whitespace_noise
                && #[trigger] psi_token_spec(k_shared, c_a) == #[trigger] psi_token_spec(k_shared, c_b)
                && psi_token_spec(k_shared, c_a) != #[trigger] psi_token_spec(k_other, c_b)
                && outsider.known_cohort_key == None::<u64>
                && !#[trigger] outsider_can_test_contact_spec(outsider, k_shared, c_a),
{
    let k_shared: u64 = 0x1122_3344_5566_7788u64;
    let k_other: u64 = 0x99AA_BBCC_DDEE_FF00u64;
    let c_a = RawContact { raw_case_fold_id: 0x0102_0304_0506_0708u64, whitespace_noise: 0u16 };
    let c_b = RawContact { raw_case_fold_id: 0x0102_0304_0506_0708u64, whitespace_noise: 2u16 };
    let tok = psi_token_spec(k_shared, c_a);
    let outsider = OutsiderTranscript { known_cohort_key: None, intercepted_token: tok };
    theorem_blinded_cohort_psi_privacy(k_shared, c_a, k_shared, c_b, outsider, c_a);
    theorem_blinded_cohort_psi_privacy(k_shared, c_a, k_other, c_b, outsider, c_a);
}

#[derive(Copy, Clone, PartialEq, Eq)]
pub enum KeyState {
    Active { key_material: u64 },
    Zeroized,
}

#[derive(Copy, Clone, PartialEq, Eq)]
pub struct GatheringMetadata {
    pub gathering_id: u64,
    pub created_unix_s: u64,
    pub expires_unix_s: u64,
}

#[derive(Copy, Clone, PartialEq, Eq)]
pub struct GatheringNodeSlot {
    pub node_id: u64,
    pub honest: bool,
    pub zone0_k_gathering: KeyState,
    pub zone2_recorded_ciphertext_digest: u64,
    pub wire_recorded_ciphertext_present: bool,
}

pub open spec fn gathering_valid_ttl_spec(c: GatheringMetadata) -> bool {
    c.expires_unix_s == c.created_unix_s + GATHERING_TTL_SECONDS
}

pub open spec fn step_node_at_time_spec(slot: GatheringNodeSlot, gathering: GatheringMetadata,
    now_unix_s: u64) -> GatheringNodeSlot {
    if slot.honest && now_unix_s >= gathering.expires_unix_s {
        GatheringNodeSlot { node_id: slot.node_id, honest: slot.honest, zone0_k_gathering: KeyState::Zeroized,
            zone2_recorded_ciphertext_digest: slot.zone2_recorded_ciphertext_digest,
            wire_recorded_ciphertext_present: slot.wire_recorded_ciphertext_present, }
    } else { slot }
}

pub open spec fn mesh_step_at_time_spec(mesh: Seq<GatheringNodeSlot>, gathering: GatheringMetadata,
    now_unix_s: u64) -> Seq<GatheringNodeSlot> {
    Seq::new(mesh.len(), |i: int| step_node_at_time_spec(mesh[i], gathering, now_unix_s))
}

pub open spec fn can_decrypt_recorded_ciphertext_spec(slot: GatheringNodeSlot) -> bool {
    match slot.zone0_k_gathering {
        KeyState::Active { key_material } => key_material != 0u64,
        KeyState::Zeroized => false,
    }
}

pub proof fn theorem_24h_gathering_key_erasure_irreversibility(mesh: Seq<GatheringNodeSlot>,
    gathering: GatheringMetadata, now_unix_s: u64, later_unix_s: u64)
    requires gathering_valid_ttl_spec(gathering), now_unix_s >= gathering.expires_unix_s,
        later_unix_s >= now_unix_s,
    ensures
        ({
            let post_mesh = mesh_step_at_time_spec(mesh, gathering, now_unix_s);
            let later_mesh = mesh_step_at_time_spec(post_mesh, gathering, later_unix_s);
            forall|i: int| 0 <= i < post_mesh.len() && (#[trigger] post_mesh[i]).honest ==> (post_mesh[i].zone0_k_gathering == KeyState::Zeroized
                && !can_decrypt_recorded_ciphertext_spec(post_mesh[i])
                && later_mesh[i].zone0_k_gathering == KeyState::Zeroized
                && !can_decrypt_recorded_ciphertext_spec(later_mesh[i]))
        }),
{ }

pub proof fn witness_24h_gathering_key_erasure_irreversibility()
    ensures
        exists|gathering: GatheringMetadata, pre_mesh: Seq<GatheringNodeSlot>, post_mesh: Seq<GatheringNodeSlot>|
            gathering_valid_ttl_spec(gathering) && pre_mesh.len() == 2 && pre_mesh[0].honest
                && pre_mesh[1].honest && can_decrypt_recorded_ciphertext_spec(pre_mesh[0])
                && pre_mesh[0].wire_recorded_ciphertext_present
                && post_mesh == #[trigger] mesh_step_at_time_spec(pre_mesh, gathering, gathering.expires_unix_s)
                && #[trigger] post_mesh[0].zone0_k_gathering == KeyState::Zeroized
                && post_mesh[1].zone0_k_gathering == KeyState::Zeroized
                && !can_decrypt_recorded_ciphertext_spec(post_mesh[0])
                && !can_decrypt_recorded_ciphertext_spec(post_mesh[1]),
{
    let created: u64 = 1_760_000_000u64;
    let gathering = GatheringMetadata { gathering_id: 42u64, created_unix_s: created,
        expires_unix_s: (created + GATHERING_TTL_SECONDS) as u64, };
    let n0 = GatheringNodeSlot {
        node_id: 1u64, honest: true, zone0_k_gathering: KeyState::Active { key_material: 0xFACE_B00Cu64 },
        zone2_recorded_ciphertext_digest: 0x9999u64, wire_recorded_ciphertext_present: true,
    };
    let n1 = GatheringNodeSlot {
        node_id: 2u64, honest: true, zone0_k_gathering: KeyState::Active { key_material: 0xFACE_B00Cu64 },
        zone2_recorded_ciphertext_digest: 0x9999u64, wire_recorded_ciphertext_present: true,
    };
    let pre_mesh = seq![n0, n1];
    let post_mesh = mesh_step_at_time_spec(pre_mesh, gathering, gathering.expires_unix_s);
    theorem_24h_gathering_key_erasure_irreversibility(pre_mesh, gathering, gathering.expires_unix_s,
        (gathering.expires_unix_s + 3600u64) as u64);
    assert(pre_mesh.len() == 2);
    assert(post_mesh[0].zone0_k_gathering == KeyState::Zeroized);
    assert(post_mesh[1].zone0_k_gathering == KeyState::Zeroized);
}

#[derive(Copy, Clone, PartialEq, Eq)]
pub enum RsvpStatus { Going, Maybe, NotGoing, None }

pub open spec fn reveal_gathering_venue_spec(rsvp_status: RsvpStatus, cap_valid: bool) -> bool {
    cap_valid && rsvp_status == RsvpStatus::Going
}

#[derive(Copy, Clone, PartialEq, Eq)]
pub enum SyncPayloadKind {
    FeedPost,
    GatheringStory,
    GatheringVenue,
    CozyChatMsg,
    MediaBlob,
}

#[derive(Copy, Clone, PartialEq, Eq)]
pub enum PqSomaticStage {
    PreAuth,
    Checkpoint1CookieOk,
    Checkpoint2ElligatorReassembly,
    Checkpoint3PqEstablished,
}

#[derive(Copy, Clone, PartialEq, Eq)]
pub struct PqSomaticTunnel {
    pub stage: PqSomaticStage,
    pub cp1_cookie_verified: bool,
    pub cp2_elligator_kpre_ok: bool,
    pub cp3_pq_kem_and_auth_ok: bool,
}

#[derive(Copy, Clone, PartialEq, Eq)]
pub struct ResourceEpochState {
    pub resource_id: u64,
    pub current_epoch: u64,
}

#[derive(Copy, Clone, PartialEq, Eq)]
pub struct SpecCapGrant {
    pub subject_peer_id: u64,
    pub resource_id: u64,
    pub grant_epoch: u64,
    pub revoked: bool,
    pub rights_mask: u16,
}

pub open spec fn pq_somatic_tunnel_established_spec(t: PqSomaticTunnel) -> bool {
    t.stage == PqSomaticStage::Checkpoint3PqEstablished && t.cp1_cookie_verified && t.cp2_elligator_kpre_ok
        && t.cp3_pq_kem_and_auth_ok
}

pub open spec fn cap_grant_valid_at_epoch_spec(cap: SpecCapGrant, recipient_peer_id: u64,
    res: ResourceEpochState) -> bool {
    !cap.revoked && cap.subject_peer_id == recipient_peer_id && cap.resource_id == res.resource_id
        && cap.grant_epoch == res.current_epoch && ((cap.rights_mask & CAP_RIGHT_READ) != 0u16)
}

pub open spec fn admit_live_p2p_mesh_sync_spec(tunnel: PqSomaticTunnel, cap: SpecCapGrant, recipient_peer_id: u64,
    res: ResourceEpochState, _kind: SyncPayloadKind) -> bool {
    pq_somatic_tunnel_established_spec(tunnel) && cap_grant_valid_at_epoch_spec(cap, recipient_peer_id, res)
}

pub proof fn theorem_live_p2p_mesh_sync_requires_pq_somatic_and_cap_epoch(tunnel: PqSomaticTunnel,
    cap: SpecCapGrant, recipient_peer_id: u64, res: ResourceEpochState, kind: SyncPayloadKind)
    ensures admit_live_p2p_mesh_sync_spec(tunnel, cap, recipient_peer_id, res, kind) <==> (
        pq_somatic_tunnel_established_spec(tunnel) && cap_grant_valid_at_epoch_spec(cap, recipient_peer_id, res) ),
{ }

pub proof fn witness_live_p2p_mesh_sync_requires_pq_somatic_and_cap_epoch()
    ensures exists|tunnel: PqSomaticTunnel, cap: SpecCapGrant, peer_id: u64, res: ResourceEpochState|
        res.current_epoch < u64::MAX && pq_somatic_tunnel_established_spec(tunnel)
        && cap_grant_valid_at_epoch_spec(cap, peer_id, res)
        && #[trigger] admit_live_p2p_mesh_sync_spec(tunnel, cap, peer_id, res, SyncPayloadKind::FeedPost)
        && admit_live_p2p_mesh_sync_spec(tunnel, cap, peer_id, res, SyncPayloadKind::GatheringStory)
        && admit_live_p2p_mesh_sync_spec(tunnel, cap, peer_id, res, SyncPayloadKind::GatheringVenue)
        && admit_live_p2p_mesh_sync_spec(tunnel, cap, peer_id, res, SyncPayloadKind::CozyChatMsg)
        && admit_live_p2p_mesh_sync_spec(tunnel, cap, peer_id, res, SyncPayloadKind::MediaBlob)
        && !admit_live_p2p_mesh_sync_spec(tunnel, SpecCapGrant { revoked: true, ..cap }, peer_id, res, SyncPayloadKind::MediaBlob)
        && !admit_live_p2p_mesh_sync_spec(tunnel, cap, peer_id, ResourceEpochState { current_epoch: (res.current_epoch + 1u64) as u64, ..res }, SyncPayloadKind::CozyChatMsg),
{
    let peer_id: u64 = 0xA11C_E001u64;
    let res = ResourceEpochState { resource_id: 0xC040_0001u64, current_epoch: 7u64 };
    let tunnel = PqSomaticTunnel { stage: PqSomaticStage::Checkpoint3PqEstablished, cp1_cookie_verified: true,
        cp2_elligator_kpre_ok: true, cp3_pq_kem_and_auth_ok: true, };
    let cap = SpecCapGrant { subject_peer_id: peer_id, resource_id: res.resource_id, grant_epoch: 7u64,
        revoked: false, rights_mask: CAP_RIGHT_READ | CAP_RIGHT_WRITE, };
    assert(((CAP_RIGHT_READ | CAP_RIGHT_WRITE) & CAP_RIGHT_READ) != 0u16) by (bit_vector);
    assert(admit_live_p2p_mesh_sync_spec(tunnel, cap, peer_id, res, SyncPayloadKind::FeedPost));
    assert(admit_live_p2p_mesh_sync_spec(tunnel, cap, peer_id, res, SyncPayloadKind::GatheringStory));
    assert(admit_live_p2p_mesh_sync_spec(tunnel, cap, peer_id, res, SyncPayloadKind::GatheringVenue));
    assert(admit_live_p2p_mesh_sync_spec(tunnel, cap, peer_id, res, SyncPayloadKind::CozyChatMsg));
    assert(admit_live_p2p_mesh_sync_spec(tunnel, cap, peer_id, res, SyncPayloadKind::MediaBlob));
}

pub open spec fn qr_matrix_side_spec(version: u8) -> usize {
    (4usize * (version as usize) + 17usize) as usize
}

pub open spec fn qr_svg_viewbox_side_spec(version: u8) -> usize {
    (qr_matrix_side_spec(version) + 2usize * ISO_QR_QUIET_ZONE) as usize
}

pub open spec fn qr_level_l_byte_capacity_spec(version: u8) -> usize {
    if version == 1u8 { 17usize }
    else if version == 2u8 { 32usize }
    else if version == 3u8 { 53usize }
    else if version == 4u8 { 78usize }
    else if version == 5u8 { 106usize }
    else if version == 6u8 { 134usize }
    else if version == 7u8 { 154usize }
    else if version == 8u8 { 192usize }
    else if version == 9u8 { 230usize }
    else if version == 10u8 { 271usize }
    else if version == 11u8 { 321usize }
    else if version == 12u8 { 367usize }
    else if version == 13u8 { 425usize }
    else if version == 14u8 { 458usize }
    else if version == 15u8 { 520usize }
    else if version == 16u8 { 586usize }
    else if version == 17u8 { 644usize }
    else if version == 18u8 { 718usize }
    else if version == 19u8 { 792usize }
    else if version == 20u8 { 858usize }
    else { 0usize }
}

pub open spec fn qr_payload_admitted_spec(payload_len: usize, version: u8) -> bool {
    ISO_QR_MIN_VERSION <= version && version <= ISO_QR_MAX_VERSION
        && payload_len <= qr_level_l_byte_capacity_spec(version)
}

pub proof fn theorem_iso_qr_byte_capacity_and_matrix_bounds(version: u8, payload_len: usize)
    requires ISO_QR_MIN_VERSION <= version && version <= ISO_QR_MAX_VERSION,
    ensures
        21usize <= qr_matrix_side_spec(version) && qr_matrix_side_spec(version) <= 97usize,
        29usize <= qr_svg_viewbox_side_spec(version) && qr_svg_viewbox_side_spec(version) <= 105usize,
        qr_level_l_byte_capacity_spec(7u8) == ISO_QR_V7_L_BYTE_CAP,
        qr_level_l_byte_capacity_spec(14u8) == ISO_QR_V14_L_BYTE_CAP,
        qr_level_l_byte_capacity_spec(20u8) == ISO_QR_V20_L_BYTE_CAP,
        (payload_len <= LIVE_UDP_PAIRING_URI_MAX_BYTES) ==> qr_payload_admitted_spec(payload_len, 7u8),
        (payload_len > ISO_QR_V20_L_BYTE_CAP) ==> !qr_payload_admitted_spec(payload_len, version),
{ }

pub proof fn witness_iso_qr_byte_capacity_and_matrix_bounds()
    ensures
        qr_payload_admitted_spec(LIVE_UDP_PAIRING_URI_MAX_BYTES, 7u8),
        qr_payload_admitted_spec(ISO_QR_V14_L_BYTE_CAP, 14u8),
        qr_payload_admitted_spec(ISO_QR_V20_L_BYTE_CAP, 20u8),
        !qr_payload_admitted_spec((ISO_QR_V20_L_BYTE_CAP + 1usize) as usize, 20u8),
        qr_matrix_side_spec(1u8) == 21usize,
        qr_svg_viewbox_side_spec(20u8) == 105usize,
{
    theorem_iso_qr_byte_capacity_and_matrix_bounds(7u8, LIVE_UDP_PAIRING_URI_MAX_BYTES);
    theorem_iso_qr_byte_capacity_and_matrix_bounds(20u8, (ISO_QR_V20_L_BYTE_CAP + 1usize) as usize);
}

pub proof fn witness_algebraic_consensus_and_gathering()
    ensures
        reveal_gathering_venue_spec(RsvpStatus::Going, true),
        !reveal_gathering_venue_spec(RsvpStatus::Maybe, true),
        spec_key_matches_coset(0x8000_0000_0000_0000u64, 1u8, 1u64),
        !spec_key_matches_coset(0x8000_0000_0000_0000u64, 1u8, 0u64),
{
    assert(spec_key_matches_coset(0x8000_0000_0000_0000u64, 1u8, 1u64)) by (compute);
    assert(!spec_key_matches_coset(0x8000_0000_0000_0000u64, 1u8, 0u64)) by (compute);
}

// ---------------------------------------------------------------------------
// 7. Factorized-6NF Relational-Lattice, Entity Dominance & Micro-DBSP Z-Set Proofs
// ---------------------------------------------------------------------------

#[derive(Copy, Clone, PartialEq, Eq)]
pub struct RelFactKey {
    pub tombstone: bool,
    pub hlc_ms: u64,
    pub hlc_logical: u32,
    pub scalar_u64: u64,
    pub tiebreak: u64,
}

pub open spec fn spec_decide_rel_fact_join(
    law: u8,
    local_exists: bool,
    local_tombstone: bool,
    local_hlc_ms: u64,
    local_hlc_logical: u32,
    local_scalar_u64: u64,
    local_tiebreak: u64,
    remote_tombstone: bool,
    remote_hlc_ms: u64,
    remote_hlc_logical: u32,
    remote_scalar_u64: u64,
    remote_tiebreak: u64,
) -> u8 {
    if !local_exists {
        CAPSULE_JOIN_ACCEPT_REMOTE
    } else if local_tombstone && !remote_tombstone {
        CAPSULE_JOIN_KEEP_LOCAL
    } else if !local_tombstone && remote_tombstone {
        CAPSULE_JOIN_ACCEPT_REMOTE
    } else {
        let accept_remote = if local_tombstone && remote_tombstone {
            remote_hlc_ms > local_hlc_ms
                || (remote_hlc_ms == local_hlc_ms && remote_hlc_logical > local_hlc_logical)
                || (remote_hlc_ms == local_hlc_ms
                    && remote_hlc_logical == local_hlc_logical
                    && remote_tiebreak > local_tiebreak)
        } else if law == REL_LATTICE_IMMUTABLE {
            remote_hlc_ms < local_hlc_ms
                || (remote_hlc_ms == local_hlc_ms && remote_hlc_logical < local_hlc_logical)
                || (remote_hlc_ms == local_hlc_ms
                    && remote_hlc_logical == local_hlc_logical
                    && remote_tiebreak < local_tiebreak)
        } else if law == REL_LATTICE_MONOTONIC_MAX_U64 {
            remote_scalar_u64 > local_scalar_u64
                || (remote_scalar_u64 == local_scalar_u64
                    && (remote_hlc_ms > local_hlc_ms
                        || (remote_hlc_ms == local_hlc_ms && remote_hlc_logical > local_hlc_logical)
                        || (remote_hlc_ms == local_hlc_ms
                            && remote_hlc_logical == local_hlc_logical
                            && remote_tiebreak > local_tiebreak)))
        } else {
            remote_hlc_ms > local_hlc_ms
                || (remote_hlc_ms == local_hlc_ms && remote_hlc_logical > local_hlc_logical)
                || (remote_hlc_ms == local_hlc_ms
                    && remote_hlc_logical == local_hlc_logical
                    && remote_tiebreak > local_tiebreak)
        };
        if accept_remote { CAPSULE_JOIN_ACCEPT_REMOTE } else { CAPSULE_JOIN_KEEP_LOCAL }
    }
}

pub open spec fn spec_rel_fact_join(law: u8, a: RelFactKey, b: RelFactKey) -> RelFactKey {
    if spec_decide_rel_fact_join(
        law,
        true,
        a.tombstone,
        a.hlc_ms,
        a.hlc_logical,
        a.scalar_u64,
        a.tiebreak,
        b.tombstone,
        b.hlc_ms,
        b.hlc_logical,
        b.scalar_u64,
        b.tiebreak,
    ) == CAPSULE_JOIN_ACCEPT_REMOTE {
        b
    } else {
        a
    }
}

pub open spec fn spec_canonical_rel_fact(law: u8, k: RelFactKey) -> RelFactKey {
    RelFactKey {
        tombstone: k.tombstone,
        hlc_ms: k.hlc_ms,
        hlc_logical: k.hlc_logical,
        scalar_u64: if !k.tombstone && law == REL_LATTICE_MONOTONIC_MAX_U64 { k.scalar_u64 } else { 0u64 },
        tiebreak: k.tiebreak,
    }
}

pub open spec fn spec_rel_fact_key_equiv(law: u8, a: RelFactKey, b: RelFactKey) -> bool {
    spec_canonical_rel_fact(law, a) == spec_canonical_rel_fact(law, b)
}

pub proof fn theorem_rel_fact_join_semilattice_all_laws(
    law: u8,
    a: RelFactKey,
    b: RelFactKey,
    c: RelFactKey,
)
    ensures
        // 1. Idempotence (exact structural equality for every law)
        spec_rel_fact_join(law, a, a) == a,
        // 2. Commutativity (exact on canonical keys, order-key equivalent on raw keys)
        spec_rel_fact_join(law, spec_canonical_rel_fact(law, a), spec_canonical_rel_fact(law, b))
            == spec_rel_fact_join(law, spec_canonical_rel_fact(law, b), spec_canonical_rel_fact(law, a)),
        spec_rel_fact_key_equiv(law, spec_rel_fact_join(law, a, b), spec_rel_fact_join(law, b, a)),
        // 3. Associativity (exact on canonical keys, order-key equivalent on raw keys)
        spec_rel_fact_join(
            law,
            spec_rel_fact_join(law, spec_canonical_rel_fact(law, a), spec_canonical_rel_fact(law, b)),
            spec_canonical_rel_fact(law, c),
        ) == spec_rel_fact_join(
            law,
            spec_canonical_rel_fact(law, a),
            spec_rel_fact_join(law, spec_canonical_rel_fact(law, b), spec_canonical_rel_fact(law, c)),
        ),
        spec_rel_fact_key_equiv(
            law,
            spec_rel_fact_join(law, spec_rel_fact_join(law, a, b), c),
            spec_rel_fact_join(law, a, spec_rel_fact_join(law, b, c)),
        ),
        // 4. Absorbing tombstone dominance across all laws
        (a.tombstone && !b.tombstone) ==> spec_rel_fact_join(law, a, b) == a,
        (!a.tombstone && b.tombstone) ==> spec_rel_fact_join(law, a, b) == b,
        // 5. Immutable min-order earliest creation non-advancement
        (!a.tombstone && !b.tombstone) ==> (
            spec_rel_fact_join(REL_LATTICE_IMMUTABLE, a, b).hlc_ms <= a.hlc_ms
            && spec_rel_fact_join(REL_LATTICE_IMMUTABLE, a, b).hlc_ms <= b.hlc_ms
        ),
        // 6. MonotonicMaxU64 watermark non-regression + exact commutativity on all 5 fields
        (!a.tombstone && !b.tombstone) ==> (
            spec_rel_fact_join(REL_LATTICE_MONOTONIC_MAX_U64, a, b).scalar_u64 >= a.scalar_u64
            && spec_rel_fact_join(REL_LATTICE_MONOTONIC_MAX_U64, a, b).scalar_u64 >= b.scalar_u64
            && spec_rel_fact_join(REL_LATTICE_MONOTONIC_MAX_U64, a, b)
                == spec_rel_fact_join(REL_LATTICE_MONOTONIC_MAX_U64, b, a)
        ),
        // 7. LWW HLC timestamp non-regression
        (!a.tombstone && !b.tombstone) ==> (
            spec_rel_fact_join(REL_LATTICE_LWW_HLC, a, b).hlc_ms >= a.hlc_ms
            && spec_rel_fact_join(REL_LATTICE_LWW_HLC, a, b).hlc_ms >= b.hlc_ms
        ),
{}

pub open spec fn spec_entity_annihilate_live(
    entity_tombstoned: bool,
    is_entity_anchor_tombstone: bool,
    live: bool,
) -> bool {
    if entity_tombstoned && !is_entity_anchor_tombstone {
        false
    } else {
        live
    }
}

pub proof fn theorem_entity_tombstone_annihilation_idempotent(
    entity_tombstoned: bool,
    is_entity_anchor_tombstone: bool,
    live: bool,
)
    ensures
        spec_entity_annihilate_live(
            entity_tombstoned,
            is_entity_anchor_tombstone,
            spec_entity_annihilate_live(entity_tombstoned, is_entity_anchor_tombstone, live),
        ) == spec_entity_annihilate_live(entity_tombstoned, is_entity_anchor_tombstone, live),
        (entity_tombstoned && !is_entity_anchor_tombstone)
            ==> !spec_entity_annihilate_live(entity_tombstoned, is_entity_anchor_tombstone, live),
        is_entity_anchor_tombstone
            ==> spec_entity_annihilate_live(entity_tombstoned, is_entity_anchor_tombstone, live) == live,
{}

pub proof fn theorem_author_aware_entity_dominance_sovereignty(
    has_authorized_tombstone: bool,
    is_entity_anchor_tombstone: bool,
    live: bool,
)
    ensures
        !has_authorized_tombstone
            ==> spec_entity_annihilate_live(has_authorized_tombstone, is_entity_anchor_tombstone, live) == live,
        (has_authorized_tombstone && !is_entity_anchor_tombstone)
            ==> !spec_entity_annihilate_live(has_authorized_tombstone, is_entity_anchor_tombstone, live),
{}

pub open spec fn spec_zset_coalesce_weights(w_prev: i64, w_delta: i64) -> i64 {
    let sum: int = (w_prev as int) + (w_delta as int);
    if sum > (MAX_ZSET_ABS_WEIGHT as int) {
        MAX_ZSET_ABS_WEIGHT
    } else if sum < -(MAX_ZSET_ABS_WEIGHT as int) {
        (-MAX_ZSET_ABS_WEIGHT) as i64
    } else {
        sum as i64
    }
}

pub open spec fn spec_zset_crossed_positive_threshold(w_prev: i64, w_next: i64) -> bool {
    w_prev <= 0i64 && w_next > 0i64
}

pub proof fn theorem_zset_abelian_and_single_fire_trigger(w: i64, w_a: i64, w_b: i64, w0: i64, w1: i64, w2: i64)
    requires
        -MAX_ZSET_ABS_WEIGHT <= w && w <= MAX_ZSET_ABS_WEIGHT,
    ensures
        // Abelian inverse cancellation
        spec_zset_coalesce_weights(w, (-w) as i64) == 0i64,
        // Identity element
        spec_zset_coalesce_weights(w, 0i64) == w,
        // Commutativity
        spec_zset_coalesce_weights(w_a, w_b) == spec_zset_coalesce_weights(w_b, w_a),
        // Bounded result
        -MAX_ZSET_ABS_WEIGHT <= spec_zset_coalesce_weights(w_a, w_b)
            && spec_zset_coalesce_weights(w_a, w_b) <= MAX_ZSET_ABS_WEIGHT,
        // Single-fire positive threshold: cannot fire twice on a positive trajectory
        (w0 <= 0i64 && w1 > 0i64 && w2 > 0i64) ==> (
            spec_zset_crossed_positive_threshold(w0, w1)
            && !spec_zset_crossed_positive_threshold(w1, w2)
        ),
{}

pub proof fn witness_relational_lattice_and_zset()
    ensures
        spec_decide_rel_fact_join(REL_LATTICE_IMMUTABLE, true, false, 200u64, 0u32, 0u64, 1u64, false, 100u64, 0u32, 0u64, 9u64)
            == CAPSULE_JOIN_ACCEPT_REMOTE,
        spec_decide_rel_fact_join(REL_LATTICE_MONOTONIC_MAX_U64, true, false, 500u64, 0u32, 10u64, 1u64, false, 100u64, 0u32, 42u64, 0u64)
            == CAPSULE_JOIN_ACCEPT_REMOTE,
        spec_zset_coalesce_weights(7i64, -7i64) == 0i64,
        spec_zset_crossed_positive_threshold(0i64, 1i64),
        !spec_zset_crossed_positive_threshold(1i64, 2i64),
{}

// ---------------------------------------------------------------------------
// 8. Proximity Island WAN Non-Leakage, Emergent Conductance Monotonicity & Group Invites
// ---------------------------------------------------------------------------

pub open spec fn spec_authorize_capsule_link_egress(policy_tag: u8, link_medium_tag: u8) -> bool {
    let is_proximity_link = link_medium_tag == LINK_MEDIUM_BLE_PROXIMITY
        || link_medium_tag == LINK_MEDIUM_WIFI_PROXIMITY
        || link_medium_tag == LINK_MEDIUM_LAN_MULTICAST;
    let is_valid_link = is_proximity_link || link_medium_tag == LINK_MEDIUM_WAN_OVERLAY;
    if !is_valid_link {
        false
    } else if policy_tag == SCOPE_POLICY_PROXIMITY_ISLAND
        || policy_tag == SCOPE_POLICY_PROXIMITY_BLIND_CUSTODY
    {
        is_proximity_link
    } else {
        true
    }
}

pub proof fn theorem_proximity_capsule_wan_non_leakage(policy_tag: u8, link_medium_tag: u8)
    ensures
        (policy_tag == SCOPE_POLICY_PROXIMITY_ISLAND
            || policy_tag == SCOPE_POLICY_PROXIMITY_BLIND_CUSTODY) ==> (
            !spec_authorize_capsule_link_egress(policy_tag, LINK_MEDIUM_WAN_OVERLAY)
            && spec_authorize_capsule_link_egress(policy_tag, LINK_MEDIUM_BLE_PROXIMITY)
            && spec_authorize_capsule_link_egress(policy_tag, LINK_MEDIUM_WIFI_PROXIMITY)
            && spec_authorize_capsule_link_egress(policy_tag, LINK_MEDIUM_LAN_MULTICAST)
        ),
        ((policy_tag == SCOPE_POLICY_PROXIMITY_ISLAND
            || policy_tag == SCOPE_POLICY_PROXIMITY_BLIND_CUSTODY)
            && spec_authorize_capsule_link_egress(policy_tag, link_medium_tag))
            ==> link_medium_tag != LINK_MEDIUM_WAN_OVERLAY,
{}

proof fn lemma_u16_mul_bounds(a: u16, b: u16)
    ensures
        (a as u64) * (b as u64) <= 4_294_836_225u64,
        a == 0u16 ==> (a as u64) * (b as u64) == 0u64,
{
    assert((a as u64) * (b as u64) <= 65_535u64 * 65_535u64) by (nonlinear_arith)
        requires (a as u64) <= 65_535u64, (b as u64) <= 65_535u64;
    assert(a == 0u16 ==> (a as u64) * (b as u64) == 0u64) by (nonlinear_arith);
}

pub open spec fn spec_attenuate_proximity_conductance(
    remaining_q16: u16,
    base_loss_q16: u16,
    density_log2: u16,
    alpha_q16: u16,
    fresh_corroborations: u16,
    beta_q16: u16,
) -> u16 {
    if remaining_q16 == 0u16 {
        0u16
    } else {
        let rem: int = remaining_q16 as int;
        let total_loss: int = (base_loss_q16 as int) + (density_log2 as int) * (alpha_q16 as int);
        let boost: int = (fresh_corroborations as int) * (beta_q16 as int);
        if rem + boost <= total_loss {
            0u16
        } else {
            let next: int = (rem + boost) - total_loss;
            if next > (u16::MAX as int) {
                u16::MAX
            } else {
                next as u16
            }
        }
    }
}

pub open spec fn spec_conductance_after_hops(
    remaining_q16: u16,
    base_loss_q16: u16,
    density_log2: u16,
    alpha_q16: u16,
    hops: nat,
) -> u16
    decreases hops,
{
    if hops == 0 {
        remaining_q16
    } else {
        let prev = spec_conductance_after_hops(
            remaining_q16,
            base_loss_q16,
            density_log2,
            alpha_q16,
            (hops - 1) as nat,
        );
        spec_attenuate_proximity_conductance(prev, base_loss_q16, density_log2, alpha_q16, 0u16, 0u16)
    }
}

proof fn lemma_conductance_finite_termination(
    remaining_q16: u16,
    base_loss_q16: u16,
    density_log2: u16,
    alpha_q16: u16,
    hops: nat,
)
    requires
        base_loss_q16 >= 1u16,
    ensures
        (spec_conductance_after_hops(remaining_q16, base_loss_q16, density_log2, alpha_q16, hops) as int)
            <= if (remaining_q16 as int) > (hops as int) { (remaining_q16 as int) - (hops as int) } else { 0int },
    decreases hops,
{
    if hops > 0 {
        lemma_conductance_finite_termination(
            remaining_q16,
            base_loss_q16,
            density_log2,
            alpha_q16,
            (hops - 1) as nat,
        );
        assert((density_log2 as int) * (alpha_q16 as int) >= 0int) by (nonlinear_arith)
            requires (density_log2 as int) >= 0int, (alpha_q16 as int) >= 0int;
    }
}

pub proof fn theorem_emergent_conductance_monotonicity(
    remaining_q16: u16,
    base_loss_q16: u16,
    density_log2: u16,
    alpha_q16: u16,
    beta_q16: u16,
)
    requires
        base_loss_q16 >= 1u16,
    ensures
        remaining_q16 > 0u16 ==> (
            spec_attenuate_proximity_conductance(
                remaining_q16,
                base_loss_q16,
                density_log2,
                alpha_q16,
                0u16,
                beta_q16,
            ) < remaining_q16
        ),
        spec_attenuate_proximity_conductance(
            0u16,
            base_loss_q16,
            density_log2,
            alpha_q16,
            0u16,
            beta_q16,
        ) == 0u16,
        remaining_q16 <= base_loss_q16 ==> (
            spec_attenuate_proximity_conductance(
                remaining_q16,
                base_loss_q16,
                density_log2,
                alpha_q16,
                0u16,
                beta_q16,
            ) == 0u16
        ),
        spec_conductance_after_hops(
            remaining_q16,
            base_loss_q16,
            density_log2,
            alpha_q16,
            remaining_q16 as nat,
        ) == 0u16,
{
    assert((density_log2 as int) * (alpha_q16 as int) >= 0int) by (nonlinear_arith)
        requires (density_log2 as int) >= 0int, (alpha_q16 as int) >= 0int;
    lemma_conductance_finite_termination(
        remaining_q16,
        base_loss_q16,
        density_log2,
        alpha_q16,
        remaining_q16 as nat,
    );
}

pub open spec fn spec_authorize_group_induction_transition(
    has_existing: bool,
    current_status: u8,
    next_status: u8,
    actor_is_inductor: bool,
    actor_is_candidate: bool,
    inductor_authorized: bool,
    candidate_is_standing_friend: bool,
    candidate_not_blocked_or_revoked: bool,
    candidate_already_active_member: bool,
) -> (bool, bool) {
    let allowed = if !has_existing {
        next_status == GROUP_INDUCTION_STATUS_PENDING
            && actor_is_inductor
            && inductor_authorized
            && candidate_is_standing_friend
            && candidate_not_blocked_or_revoked
            && !candidate_already_active_member
    } else {
        current_status == GROUP_INDUCTION_STATUS_PENDING
            && actor_is_candidate
            && candidate_not_blocked_or_revoked
            && (next_status == GROUP_INDUCTION_STATUS_ACCEPTED
                || next_status == GROUP_INDUCTION_STATUS_REJECTED)
    };
    let admit_now = allowed && has_existing && next_status == GROUP_INDUCTION_STATUS_ACCEPTED;
    (allowed, admit_now)
}

#[verifier::spinoff_prover]
pub proof fn theorem_group_induction_zero_grace_period(
    has_existing: bool,
    current_status: u8,
    next_status: u8,
    actor_is_inductor: bool,
    actor_is_candidate: bool,
    inductor_authorized: bool,
    candidate_is_standing_friend: bool,
    candidate_not_blocked_or_revoked: bool,
    candidate_already_active_member: bool,
)
    ensures ({
        let out = spec_authorize_group_induction_transition(
            has_existing,
            current_status,
            next_status,
            actor_is_inductor,
            actor_is_candidate,
            inductor_authorized,
            candidate_is_standing_friend,
            candidate_not_blocked_or_revoked,
            candidate_already_active_member,
        );
        &&& ((next_status == GROUP_INDUCTION_STATUS_PENDING || next_status == GROUP_INDUCTION_STATUS_REJECTED) ==> !out.1)
        &&& (!has_existing ==> !out.1)
        &&& (!candidate_not_blocked_or_revoked ==> (!out.0 && !out.1))
        &&& (out.1 ==> (
            out.0
            && has_existing
            && current_status == GROUP_INDUCTION_STATUS_PENDING
            && next_status == GROUP_INDUCTION_STATUS_ACCEPTED
            && actor_is_candidate
            && candidate_not_blocked_or_revoked
        ))
    }),
{}

pub proof fn witness_proximity_non_leakage_conductance_and_group_induction()
    ensures
        !spec_authorize_capsule_link_egress(SCOPE_POLICY_PROXIMITY_ISLAND, LINK_MEDIUM_WAN_OVERLAY),
        !spec_authorize_capsule_link_egress(SCOPE_POLICY_PROXIMITY_BLIND_CUSTODY, LINK_MEDIUM_WAN_OVERLAY),
        spec_authorize_capsule_link_egress(SCOPE_POLICY_PROXIMITY_ISLAND, LINK_MEDIUM_BLE_PROXIMITY),
        spec_authorize_capsule_link_egress(SCOPE_POLICY_PROXIMITY_BLIND_CUSTODY, LINK_MEDIUM_WIFI_PROXIMITY),
        spec_attenuate_proximity_conductance(32_768u16, PROXIMITY_BASE_LOSS_Q16, 2u16, PROXIMITY_DENSITY_ALPHA_Q16, 0u16, PROXIMITY_CORROBORATION_BETA_Q16)
            == 20_480u16,
        spec_authorize_group_induction_transition(
            false,
            0u8,
            GROUP_INDUCTION_STATUS_PENDING,
            true,
            false,
            true,
            true,
            true,
            false,
        ) == (true, false),
        spec_authorize_group_induction_transition(
            true,
            GROUP_INDUCTION_STATUS_PENDING,
            GROUP_INDUCTION_STATUS_ACCEPTED,
            false,
            true,
            false,
            true,
            true,
            false,
        ) == (true, true),
        spec_authorize_group_induction_transition(
            true,
            GROUP_INDUCTION_STATUS_PENDING,
            GROUP_INDUCTION_STATUS_REJECTED,
            false,
            true,
            false,
            true,
            true,
            false,
        ) == (true, false),
{
    assert(spec_attenuate_proximity_conductance(
        32_768u16,
        PROXIMITY_BASE_LOSS_Q16,
        2u16,
        PROXIMITY_DENSITY_ALPHA_Q16,
        0u16,
        PROXIMITY_CORROBORATION_BETA_Q16,
    ) == 20_480u16) by (compute);
}

// ---------------------------------------------------------------------------
// 9. Structural 18 U.S.C. § 2252A Non-Violation, Intentional-Absence Stubs & Verdict Purge Proofs
// ---------------------------------------------------------------------------

pub open spec fn spec_is_named_2252a_or_trauma_channel(category_code: u8) -> bool {
    category_code >= REPORT_CAT_CHILD_SAFETY && category_code <= REPORT_CAT_UNALIVING_SELF_HARM
}

pub open spec fn spec_is_civilian_presentable_tribunal_category(category_code: u8) -> bool {
    category_code == REPORT_CAT_PERSONAL_INFO_DOXXING
        || (category_code >= REPORT_CAT_SCAM_AND_FRAUD
            && category_code <= REPORT_CAT_SELF_HARM_ENCOURAGEMENT)
}

pub open spec fn spec_authorize_civilian_tribunal_bundle_admissibility(
    category_code: u8,
    egress_media_bytes: u64,
    egress_blob_key_present: bool,
    causal_chain_valid: bool,
    is_account_level_target: bool,
    primary_has_authenticated_nonempty_respondent_text: bool,
    authenticated_nonempty_respondent_excerpt_count: u32,
) -> bool {
    spec_is_civilian_presentable_tribunal_category(category_code)
        && egress_media_bytes == 0u64
        && !egress_blob_key_present
        && causal_chain_valid
        && authenticated_nonempty_respondent_excerpt_count > 0u32
        && (is_account_level_target || primary_has_authenticated_nonempty_respondent_text)
}

pub proof fn theorem_zero_blind_cancellation_and_2252a_orthogonality(
    category_code: u8,
    egress_media_bytes: u64,
    egress_blob_key_present: bool,
    causal_chain_valid: bool,
    is_account_level_target: bool,
    primary_has_authenticated_nonempty_respondent_text: bool,
    authenticated_nonempty_respondent_excerpt_count: u32,
)
    ensures
        ({
            let admissible = spec_authorize_civilian_tribunal_bundle_admissibility(
                category_code,
                egress_media_bytes,
                egress_blob_key_present,
                causal_chain_valid,
                is_account_level_target,
                primary_has_authenticated_nonempty_respondent_text,
                authenticated_nonempty_respondent_excerpt_count,
            );
            ((egress_media_bytes > 0u64 || egress_blob_key_present) ==> !admissible)
                && (spec_is_named_2252a_or_trauma_channel(category_code) ==> !admissible)
                && ((category_code == REPORT_CAT_EXPLICIT_ADULT_MEDIA
                    || category_code == REPORT_CAT_SPAM_BOT_FLOOD) ==> !admissible)
                && ((authenticated_nonempty_respondent_excerpt_count == 0u32
                    || (!is_account_level_target
                        && !primary_has_authenticated_nonempty_respondent_text))
                    ==> !admissible)
        }),
{}

pub open spec fn spec_report_category_track(category_code: u8) -> u8 {
    if category_code == 1u8 || category_code == 2u8 {
        REPORT_TRACK_A_STATUTORY_CONTRABAND
    } else if category_code >= 3u8 && category_code <= 5u8 {
        REPORT_TRACK_B_VICTIM_PRIVACY_CRISIS
    } else if category_code == 6u8 || category_code == 7u8 {
        REPORT_TRACK_C_LABELING_AND_FLOOD
    } else if category_code >= 8u8 && category_code <= 13u8 {
        REPORT_TRACK_D_BLIND_TRIBUNAL
    } else {
        0u8
    }
}

pub open spec fn spec_classify_2252a_evidence_admission(
    category_code: u8,
    item_is_named_contraband: bool,
    item_media_bytes: u64,
    item_has_blob_key: bool,
) -> EvidenceFirewallDecision {
    let is_named = spec_is_named_2252a_or_trauma_channel(category_code) || item_is_named_contraband;
    let has_media_or_key = item_media_bytes > 0u64 || item_has_blob_key;
    EvidenceFirewallDecision {
        egress_media_bytes: 0u64,
        egress_blob_key_present: false,
        emit_intentional_absence_stub: is_named || has_media_or_key,
        register_indictment_nuke_target: is_named,
    }
}

#[derive(Copy, Clone, PartialEq, Eq)]
pub struct SpecCandidateBundleItem {
    pub category_code: u8,
    pub is_named_contraband: bool,
    pub media_bytes: u64,
    pub has_blob_key: bool,
}

pub open spec fn spec_bundle_total_egress_media_bytes(items: Seq<SpecCandidateBundleItem>) -> nat
    decreases items.len(),
{
    if items.len() == 0 {
        0nat
    } else {
        let dec = spec_classify_2252a_evidence_admission(
            items[0].category_code,
            items[0].is_named_contraband,
            items[0].media_bytes,
            items[0].has_blob_key,
        );
        (dec.egress_media_bytes as nat)
            + spec_bundle_total_egress_media_bytes(items.subrange(1, items.len() as int))
    }
}

pub open spec fn spec_bundle_any_blob_key_egress(items: Seq<SpecCandidateBundleItem>) -> bool
    decreases items.len(),
{
    if items.len() == 0 {
        false
    } else {
        let dec = spec_classify_2252a_evidence_admission(
            items[0].category_code,
            items[0].is_named_contraband,
            items[0].media_bytes,
            items[0].has_blob_key,
        );
        dec.egress_blob_key_present
            || spec_bundle_any_blob_key_egress(items.subrange(1, items.len() as int))
    }
}

proof fn lemma_bundle_window_zero_media_and_keys(items: Seq<SpecCandidateBundleItem>)
    ensures
        spec_bundle_total_egress_media_bytes(items) == 0nat,
        !spec_bundle_any_blob_key_egress(items),
    decreases items.len(),
{
    if items.len() > 0 {
        lemma_bundle_window_zero_media_and_keys(items.subrange(1, items.len() as int));
    }
}

pub proof fn theorem_2252a_named_channels_never_enter_evidence_bundle(
    category_code: u8,
    item_is_named_contraband: bool,
    item_media_bytes: u64,
    item_has_blob_key: bool,
    window_items: Seq<SpecCandidateBundleItem>,
)
    ensures
        ({
            let dec = spec_classify_2252a_evidence_admission(
                category_code,
                item_is_named_contraband,
                item_media_bytes,
                item_has_blob_key,
            );
            dec.egress_media_bytes == 0u64
                && !dec.egress_blob_key_present
                && ((spec_is_named_2252a_or_trauma_channel(category_code)
                    || item_is_named_contraband
                    || item_media_bytes > 0u64
                    || item_has_blob_key) ==> dec.emit_intentional_absence_stub)
                && ((spec_is_named_2252a_or_trauma_channel(category_code)
                    || item_is_named_contraband) ==> dec.register_indictment_nuke_target)
        }),
        spec_bundle_total_egress_media_bytes(window_items) == 0nat,
        !spec_bundle_any_blob_key_egress(window_items),
{
    lemma_bundle_window_zero_media_and_keys(window_items);
}

pub open spec fn spec_finalize_tribunal_verdict_storage_action(
    is_indicted: bool,
    is_exonerated: bool,
    flagged_target_count: u32,
) -> VerdictStorageAction {
    if is_indicted {
        VerdictStorageAction {
            tombstone_dossier_152b: false,
            tombstone_wire_bytes: 0usize,
            retained_payload_bytes: 0usize,
            network_purge_count: flagged_target_count,
            emit_user_toast: false,
        }
    } else if is_exonerated {
        VerdictStorageAction {
            tombstone_dossier_152b: true,
            tombstone_wire_bytes: (CAPSULE_HEADER_BYTES + CAPSULE_AUTH_ENVELOPE_BYTES) as usize,
            retained_payload_bytes: 0usize,
            network_purge_count: 0u32,
            emit_user_toast: false,
        }
    } else {
        VerdictStorageAction {
            tombstone_dossier_152b: false,
            tombstone_wire_bytes: 0usize,
            retained_payload_bytes: 0usize,
            network_purge_count: 0u32,
            emit_user_toast: false,
        }
    }
}

pub proof fn theorem_tribunal_verdict_exoneration_152b_and_quiet_indictment_purge(
    is_indicted: bool,
    is_exonerated: bool,
    flagged_target_count: u32,
)
    ensures
        ({
            let act = spec_finalize_tribunal_verdict_storage_action(
                is_indicted,
                is_exonerated,
                flagged_target_count,
            );
            !act.emit_user_toast
                && act.retained_payload_bytes == 0usize
                && ((is_exonerated && !is_indicted) ==> (
                    act.tombstone_dossier_152b
                    && act.tombstone_wire_bytes == 152usize
                    && act.network_purge_count == 0u32
                    && !act.emit_user_toast
                ))
                && (is_indicted ==> (
                    act.network_purge_count == flagged_target_count
                    && !act.emit_user_toast
                ))
        }),
{}

pub proof fn witness_2252a_firewall_and_verdict_storage_actions()
    ensures
        spec_is_named_2252a_or_trauma_channel(REPORT_CAT_CHILD_SAFETY),
        spec_is_named_2252a_or_trauma_channel(REPORT_CAT_TERRORISM_EXTREME_GORE),
        spec_is_named_2252a_or_trauma_channel(REPORT_CAT_PRIVATE_NON_CONSENSUAL_CONTENT),
        spec_is_named_2252a_or_trauma_channel(REPORT_CAT_UNALIVING_SELF_HARM),
        !spec_is_named_2252a_or_trauma_channel(REPORT_CAT_PERSONAL_INFO_DOXXING),
        !spec_is_named_2252a_or_trauma_channel(REPORT_CAT_SCAM_AND_FRAUD),
        spec_report_category_track(REPORT_CAT_CHILD_SAFETY) == REPORT_TRACK_A_STATUTORY_CONTRABAND,
        spec_report_category_track(REPORT_CAT_PERSONAL_INFO_DOXXING) == REPORT_TRACK_B_VICTIM_PRIVACY_CRISIS,
        spec_report_category_track(REPORT_CAT_EXPLICIT_ADULT_MEDIA) == REPORT_TRACK_C_LABELING_AND_FLOOD,
        spec_report_category_track(REPORT_CAT_SCAM_AND_FRAUD) == REPORT_TRACK_D_BLIND_TRIBUNAL,
        ({
            let csam_dec = spec_classify_2252a_evidence_admission(REPORT_CAT_CHILD_SAFETY, true, 1_048_576u64, true);
            csam_dec.egress_media_bytes == 0u64
                && !csam_dec.egress_blob_key_present
                && csam_dec.emit_intentional_absence_stub
                && csam_dec.register_indictment_nuke_target
        }),
        ({
            let exonerated = spec_finalize_tribunal_verdict_storage_action(false, true, 4u32);
            exonerated.tombstone_dossier_152b
                && exonerated.tombstone_wire_bytes == 152usize
                && exonerated.network_purge_count == 0u32
                && !exonerated.emit_user_toast
        }),
        ({
            let indicted = spec_finalize_tribunal_verdict_storage_action(true, false, 4u32);
            !indicted.tombstone_dossier_152b
                && indicted.network_purge_count == 4u32
                && !indicted.emit_user_toast
        }),
{}

// ---------------------------------------------------------------------------
// 10. Law IV: 1 -> N-Peer Mesh CRDT Quiescent Convergence
//     (`theorem_mesh_crdt_quiescent_convergence`)
// ---------------------------------------------------------------------------

pub open spec fn spec_is_canonical_rel_fact(law: u8, k: RelFactKey) -> bool {
    spec_canonical_rel_fact(law, k) == k
}

pub open spec fn spec_rel_sync_deltas_emitted(law: u8, local: RelFactKey, remote: RelFactKey) -> nat {
    if spec_rel_fact_join(law, local, remote) == local {
        0nat
    } else {
        1nat
    }
}

pub struct SpecMeshSyncState {
    pub max_deg: nat,
    pub h_max: nat,
    pub heights: Seq<nat>,
    pub inflight_msgs: nat,
}

pub open spec fn spec_mesh_wf(m: SpecMeshSyncState) -> bool {
    m.heights.len() > 0
        && forall|v: int| 0 <= v < m.heights.len() ==> (#[trigger] m.heights[v]) <= m.h_max
}

pub open spec fn spec_sum_height_slack(h_max: nat, heights: Seq<nat>) -> nat
    decreases heights.len(),
{
    if heights.len() == 0 {
        0nat
    } else {
        let head_slack: nat = if heights[0] <= h_max {
            (h_max - heights[0]) as nat
        } else {
            0nat
        };
        head_slack + spec_sum_height_slack(h_max, heights.subrange(1, heights.len() as int))
    }
}

/// Global $N$-node cyclic mesh Lyapunov potential:
/// `\Psi_sync(M) = (max_deg + 1) * \sum_{v=0}^{N-1} (h_max - height(v)) + inflight_msgs`.
pub open spec fn spec_psi_sync(m: SpecMeshSyncState) -> nat {
    (m.max_deg + 1nat) * spec_sum_height_slack(m.h_max, m.heights) + m.inflight_msgs
}

pub open spec fn spec_valid_mesh_delivery_step(
    pre: SpecMeshSyncState,
    post: SpecMeshSyncState,
    target: int,
    novel_join_advancement: bool,
    forwarded_msgs: nat,
) -> bool {
    spec_mesh_wf(pre)
        && pre.inflight_msgs >= 1nat
        && 0 <= target < pre.heights.len()
        && post.max_deg == pre.max_deg
        && post.h_max == pre.h_max
        && if !novel_join_advancement {
            // Duplicate / causally dominated delivery (`join(a, b) == a ==> sync_deltas_emitted == 0`).
            forwarded_msgs == 0nat
                && post.heights == pre.heights
                && post.inflight_msgs + 1nat == pre.inflight_msgs
        } else {
            // Strictly advancing semilattice join (`height` rises by >= 1, forwards to <= `max_deg` peers).
            pre.heights[target] < post.heights[target]
                && post.heights[target] <= pre.h_max
                && post.heights == pre.heights.update(target, post.heights[target])
                && forwarded_msgs <= pre.max_deg
                && post.inflight_msgs + 1nat == pre.inflight_msgs + forwarded_msgs
        }
}

pub open spec fn spec_valid_mesh_delivery_trace(
    trace: Seq<SpecMeshSyncState>,
    steps: Seq<(int, bool, nat)>,
) -> bool {
    trace.len() == steps.len() + 1
        && spec_mesh_wf(trace[0])
        && forall|t: int|
            0 <= t < steps.len() ==> #[trigger] spec_valid_mesh_delivery_step(
                trace[t],
                trace[t + 1],
                steps[t].0,
                steps[t].1,
                steps[t].2,
            )
}

pub open spec fn spec_connected_chain_mutually_quiescent(
    law: u8,
    peers: Seq<RelFactKey>,
) -> bool {
    peers.len() >= 1
        && (forall|i: int| 0 <= i < peers.len() ==> #[trigger] spec_is_canonical_rel_fact(law, peers[i]))
        && (forall|i: int|
            0 <= i < peers.len() - 1 ==> (
                #[trigger] spec_rel_fact_join(law, peers[i], peers[i + 1]) == peers[i]
                && spec_rel_fact_join(law, peers[i + 1], peers[i]) == peers[i + 1]
            ))
}

proof fn lemma_sum_height_slack_update_decrease(
    h_max: nat,
    heights: Seq<nat>,
    target: int,
    new_h: nat,
)
    requires
        0 <= target < heights.len(),
        forall|v: int| 0 <= v < heights.len() ==> (#[trigger] heights[v]) <= h_max,
        heights[target] < new_h && new_h <= h_max,
    ensures
        spec_sum_height_slack(h_max, heights.update(target, new_h)) + ((new_h - heights[target]) as nat)
            == spec_sum_height_slack(h_max, heights),
    decreases heights.len(),
{
    let updated = heights.update(target, new_h);
    let tail = heights.subrange(1, heights.len() as int);
    let updated_tail = updated.subrange(1, updated.len() as int);
    if target == 0 {
        assert(updated[0] == new_h);
        vstd::assert_seqs_equal!(updated_tail == tail);
    } else {
        assert(updated[0] == heights[0]);
        assert(heights[0] <= h_max);
        let tail_updated = tail.update(target - 1, new_h);
        vstd::assert_seqs_equal!(updated_tail == tail_updated);
        assert forall|v: int| 0 <= v < tail.len() implies (#[trigger] tail[v]) <= h_max by {
            assert(tail[v] == heights[v + 1]);
        };
        assert(tail[target - 1] == heights[target]);
        lemma_sum_height_slack_update_decrease(h_max, tail, target - 1, new_h);
    }
}

proof fn lemma_psi_sync_novel_step_bound(
    max_deg: nat,
    slack_pre: nat,
    slack_post: nat,
    delta_h: nat,
    inflight_pre: nat,
    inflight_post: nat,
    forwarded_msgs: nat,
)
    requires
        delta_h >= 1nat,
        slack_post + delta_h == slack_pre,
        inflight_pre >= 1nat,
        forwarded_msgs <= max_deg,
        inflight_post + 1nat == inflight_pre + forwarded_msgs,
    ensures
        ((max_deg + 1nat) * slack_post + inflight_post) + 2nat
            <= ((max_deg + 1nat) * slack_pre + inflight_pre),
{
    assert(((max_deg + 1nat) * slack_post + inflight_post) + 2nat
        <= ((max_deg + 1nat) * slack_pre + inflight_pre)) by (nonlinear_arith)
        requires
            delta_h >= 1nat,
            slack_post + delta_h == slack_pre,
            inflight_pre >= 1nat,
            forwarded_msgs <= max_deg,
            inflight_post + 1nat == inflight_pre + forwarded_msgs;
}

pub proof fn lemma_mesh_delivery_step_decreases_psi(
    pre: SpecMeshSyncState,
    post: SpecMeshSyncState,
    target: int,
    novel_join_advancement: bool,
    forwarded_msgs: nat,
)
    requires
        spec_valid_mesh_delivery_step(pre, post, target, novel_join_advancement, forwarded_msgs),
    ensures
        spec_mesh_wf(post),
        !novel_join_advancement ==> spec_psi_sync(post) + 1nat == spec_psi_sync(pre),
        novel_join_advancement ==> spec_psi_sync(post) + 2nat <= spec_psi_sync(pre),
        spec_psi_sync(post) + 1nat <= spec_psi_sync(pre),
{
    if !novel_join_advancement {
        assert(post.heights == pre.heights);
        assert(spec_psi_sync(post) + 1nat == spec_psi_sync(pre));
    } else {
        let new_h = post.heights[target];
        let delta_h: nat = (new_h - pre.heights[target]) as nat;
        lemma_sum_height_slack_update_decrease(pre.h_max, pre.heights, target, new_h);
        lemma_psi_sync_novel_step_bound(
            pre.max_deg,
            spec_sum_height_slack(pre.h_max, pre.heights),
            spec_sum_height_slack(post.h_max, post.heights),
            delta_h,
            pre.inflight_msgs,
            post.inflight_msgs,
            forwarded_msgs,
        );
        assert forall|v: int| 0 <= v < post.heights.len() implies (#[trigger] post.heights[v]) <= post.h_max by {
            if v == target {
                assert(post.heights[v] == new_h);
            } else {
                assert(post.heights[v] == pre.heights[v]);
            }
        };
    }
}

proof fn lemma_mesh_trace_psi_descent(
    trace: Seq<SpecMeshSyncState>,
    steps: Seq<(int, bool, nat)>,
    k: nat,
)
    requires
        spec_valid_mesh_delivery_trace(trace, steps),
        k <= steps.len(),
    ensures
        spec_mesh_wf(trace[k as int]),
        spec_psi_sync(trace[k as int]) + k <= spec_psi_sync(trace[0]),
    decreases k,
{
    if k > 0 {
        let prev = (k - 1) as nat;
        lemma_mesh_trace_psi_descent(trace, steps, prev);
        let step = steps[prev as int];
        assert(spec_valid_mesh_delivery_step(
            trace[prev as int],
            trace[(prev as int) + 1],
            step.0,
            step.1,
            step.2,
        ));
        lemma_mesh_delivery_step_decreases_psi(
            trace[prev as int],
            trace[k as int],
            step.0,
            step.1,
            step.2,
        );
    }
}

proof fn lemma_connected_chain_equal_to_zero(
    law: u8,
    peers: Seq<RelFactKey>,
    idx: nat,
)
    requires
        spec_connected_chain_mutually_quiescent(law, peers),
        idx < peers.len(),
    ensures
        peers[idx as int] == peers[0],
    decreases idx,
{
    if idx > 0 {
        let prev = (idx - 1) as int;
        lemma_connected_chain_equal_to_zero(law, peers, (idx - 1) as nat);
        assert(spec_is_canonical_rel_fact(law, peers[prev]));
        assert(spec_is_canonical_rel_fact(law, peers[idx as int]));
        assert(spec_rel_fact_join(law, peers[prev], peers[prev + 1]) == peers[prev]);
        assert(spec_rel_fact_join(law, peers[prev + 1], peers[prev]) == peers[prev + 1]);
        theorem_rel_fact_join_semilattice_all_laws(law, peers[prev], peers[idx as int], peers[0]);
    }
}

/// Law IV ($1 \to N$-Peer Mesh Semilattice Convergence):
/// 1. 1-Node join-semilattice laws (`idempotent`, `commutative`, `associative`) and quiescent
///    zero-delta passivity (`join(a, b) == a ==> sync_deltas_emitted == 0`).
/// 2. Cyclic $N$-peer mesh Lyapunov strict descent: `\Psi_sync(M)` strictly decreases by `>= 1`
///    on **every** message delivery (novel or duplicate) across any cyclic $N$-peer graph.
/// 3. Finite message termination & global quiescence: any delivery trace of length `T` satisfies
///    `T + \Psi_sync(M_T) <= \Psi_sync(M_0)` (`T <= \Psi_sync(M_0)`), terminating at `inflight_msgs == 0`.
/// 4. Pairwise & connected $N$-peer state equality: `a ⊔ b == a && b ⊔ a == b ==> a == b`
///    and `peers[u] == peers[v]` across all `0 <= u, v < N` in any mutually quiescent connected mesh.
pub proof fn theorem_mesh_crdt_quiescent_convergence(
    law: u8,
    a: RelFactKey,
    b: RelFactKey,
    c: RelFactKey,
    pre: SpecMeshSyncState,
    post: SpecMeshSyncState,
    target: int,
    novel_join_advancement: bool,
    forwarded_msgs: nat,
    trace: Seq<SpecMeshSyncState>,
    steps: Seq<(int, bool, nat)>,
    quiescent_peers: Seq<RelFactKey>,
    u: int,
    v: int,
)
    requires
        spec_is_canonical_rel_fact(law, a),
        spec_is_canonical_rel_fact(law, b),
        spec_is_canonical_rel_fact(law, c),
    ensures
        // 1. Join-semilattice laws + zero-delta passivity + pairwise antisymmetry
        spec_rel_fact_join(law, a, a) == a,
        spec_rel_fact_join(law, a, b) == spec_rel_fact_join(law, b, a),
        spec_rel_fact_join(law, spec_rel_fact_join(law, a, b), c)
            == spec_rel_fact_join(law, a, spec_rel_fact_join(law, b, c)),
        spec_rel_fact_join(law, a, b) == a ==> spec_rel_sync_deltas_emitted(law, a, b) == 0nat,
        (spec_rel_fact_join(law, a, b) == a && spec_rel_fact_join(law, b, a) == b) ==> a == b,
        // 2. Single-step cyclic N-peer Lyapunov strict descent (>= 1 on novel AND duplicate)
        spec_valid_mesh_delivery_step(pre, post, target, novel_join_advancement, forwarded_msgs)
            ==> (spec_mesh_wf(post) && spec_psi_sync(post) + 1nat <= spec_psi_sync(pre)),
        // 3. Inductive multi-step cyclic trace bound & terminal global quiescence (`inflight == 0`)
        spec_valid_mesh_delivery_trace(trace, steps) ==> (
            spec_mesh_wf(trace[steps.len() as int])
            && spec_psi_sync(trace[steps.len() as int]) + steps.len() <= spec_psi_sync(trace[0])
            && steps.len() <= spec_psi_sync(trace[0])
            && (spec_psi_sync(trace[steps.len() as int]) == 0nat
                ==> trace[steps.len() as int].inflight_msgs == 0nat)
        ),
        // 4. Connected N-peer mesh global state equality at mutual quiescence
        (spec_connected_chain_mutually_quiescent(law, quiescent_peers)
            && 0 <= u < quiescent_peers.len()
            && 0 <= v < quiescent_peers.len())
            ==> quiescent_peers[u] == quiescent_peers[v],
{
    theorem_rel_fact_join_semilattice_all_laws(law, a, b, c);
    if spec_valid_mesh_delivery_step(pre, post, target, novel_join_advancement, forwarded_msgs) {
        lemma_mesh_delivery_step_decreases_psi(
            pre,
            post,
            target,
            novel_join_advancement,
            forwarded_msgs,
        );
    }
    if spec_valid_mesh_delivery_trace(trace, steps) {
        lemma_mesh_trace_psi_descent(trace, steps, steps.len());
    }
    if spec_connected_chain_mutually_quiescent(law, quiescent_peers)
        && 0 <= u < quiescent_peers.len()
        && 0 <= v < quiescent_peers.len()
    {
        lemma_connected_chain_equal_to_zero(law, quiescent_peers, u as nat);
        lemma_connected_chain_equal_to_zero(law, quiescent_peers, v as nat);
    }
}

pub proof fn witness_mesh_crdt_quiescent_convergence()
    ensures
        ({
            let m0 = SpecMeshSyncState {
                max_deg: 2nat,
                h_max: 1nat,
                heights: seq![1nat, 0nat, 0nat],
                inflight_msgs: 2nat,
            };
            let m1 = SpecMeshSyncState {
                max_deg: 2nat,
                h_max: 1nat,
                heights: seq![1nat, 1nat, 0nat],
                inflight_msgs: 3nat,
            };
            let m2 = SpecMeshSyncState {
                max_deg: 2nat,
                h_max: 1nat,
                heights: seq![1nat, 1nat, 0nat],
                inflight_msgs: 2nat,
            };
            spec_valid_mesh_delivery_step(m0, m1, 1int, true, 2nat)
                && spec_valid_mesh_delivery_step(m1, m2, 0int, false, 0nat)
                && spec_psi_sync(m1) + 2nat <= spec_psi_sync(m0)
                && spec_psi_sync(m2) + 1nat == spec_psi_sync(m1)
        }),
{
    let m0 = SpecMeshSyncState {
        max_deg: 2nat,
        h_max: 1nat,
        heights: seq![1nat, 0nat, 0nat],
        inflight_msgs: 2nat,
    };
    let m1 = SpecMeshSyncState {
        max_deg: 2nat,
        h_max: 1nat,
        heights: seq![1nat, 1nat, 0nat],
        inflight_msgs: 3nat,
    };
    let m2 = SpecMeshSyncState {
        max_deg: 2nat,
        h_max: 1nat,
        heights: seq![1nat, 1nat, 0nat],
        inflight_msgs: 2nat,
    };
    vstd::assert_seqs_equal!(m0.heights.update(1int, 1nat) == m1.heights);
    lemma_mesh_delivery_step_decreases_psi(m0, m1, 1int, true, 2nat);
    lemma_mesh_delivery_step_decreases_psi(m1, m2, 0int, false, 0nat);
}

} // verus!
