// SPDX-License-Identifier: AGPL-3.0-or-later
#![cfg_attr(not(verus_keep_ghost), forbid(unsafe_code))]
#![cfg_attr(
    not(verus_keep_ghost),
    allow(
        clippy::manual_clamp,
        clippy::manual_abs_diff,
        clippy::manual_range_contains,
        clippy::implicit_saturating_sub,
        clippy::if_same_then_else,
        clippy::too_many_arguments
    )
)]
#![allow(unexpected_cfgs)]
//! Single-AST Verus-Verified Social, Receipt, Notification, Tombstone, Gathering & Tribunal Kernels.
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
    proof fn lemma_u64_shr_le(x: u64, shift: u64)
        requires shift <= 63u64,
        ensures (x >> shift) <= x,
    {
        assert((x >> shift) <= x) by (bit_vector) requires shift <= 63u64;
    }

    proof fn lemma_closeness_interp_bounds(v: u64, rem: u64)
        requires
            v <= 65_536_000_000u64,
            rem < 2_592_000u64,
        ensures
            ((v / 2u64) as nat) * (rem as nat) <= (u64::MAX as nat),
            (((v / 2u64) as nat) * (rem as nat)) / 2_592_000nat <= ((v / 2u64) as nat),
    {
        let h: nat = (v / 2u64) as nat;
        assert(h <= 32_768_000_000nat);
        assert(h * (rem as nat) <= 32_768_000_000nat * 2_592_000nat) by (nonlinear_arith)
            requires h <= 32_768_000_000nat, (rem as nat) < 2_592_000nat,;
        assert((h * (rem as nat)) / 2_592_000nat <= h) by (nonlinear_arith)
            requires (rem as nat) < 2_592_000nat,;
    }

    proof fn lemma_u64_mul_usize_fits_u128(a: u64, b: usize)
        ensures ((a as nat) * (b as nat)) <= (u128::MAX as nat),
    {
        assert(((a as nat) * (b as nat)) <= (u128::MAX as nat)) by (nonlinear_arith)
            requires
                (a as nat) <= 0xFFFF_FFFF_FFFF_FFFFnat,
                (b as nat) <= 0xFFFF_FFFF_FFFF_FFFFnat,
                (u128::MAX as nat) == 0xFFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFFnat,
        ;
    }

    pub open spec fn spec_pack_hlc_wm_comp(ms: u64, log: u32) -> nat {
        if ms > 0x0000_7FFF_FFFF_FFFFu64 {
            0x3FFF_FFFF_FFFF_FFFFnat
        } else {
            let l: nat = if log > 0x7FFFu32 { 0x7FFFnat } else { log as nat };
            (ms as nat) * 32_768nat + l
        }
    }

    pub open spec fn spec_pack_receipt_watermark_scalar(
        d_ms: u64, d_log: u32, has_r: bool, r_ms: u64, r_log: u32,
    ) -> nat {
        spec_pack_hlc_wm_comp(d_ms, d_log)
            + (if has_r { 1nat + spec_pack_hlc_wm_comp(r_ms, r_log) } else { 0nat })
    }
}

macro_rules! dual_consts {
    ($($(#[$meta:meta])* $vis:vis const $name:ident : $ty:ty = $val:expr ;)*) => {
        #[cfg(verus_keep_ghost)] verus_ghost_block! { $($(#[$meta])* $vis const $name : $ty = $val ;)* }
        $(#[cfg(not(verus_keep_ghost))] $(#[$meta])* $vis const $name : $ty = $val ;)*
    };
}

macro_rules! dual_verified_const {
    (
        $(
            $(#[$meta:meta])*
            $vis:vis const fn $name:ident ( $( $arg:ident : $arg_ty:ty ),* $(,)? ) -> ( $ret_name:ident : $ret_ty:ty )
                requires [ $( $req:expr ),* $(,)? ]
                ensures [ $($ens:tt)+ ]
            $body:block
        )*
    ) => {
        #[cfg(verus_keep_ghost)] verus_ghost_block! {
            $($(#[$meta])* $vis fn $name ( $( $arg : $arg_ty ),* ) -> ( $ret_name : $ret_ty ) requires $( $req, )* true, ensures $($ens)+ $body)*
        }
        $(#[cfg(not(verus_keep_ghost))] $(#[$meta])* $vis const fn $name ( $( $arg : $arg_ty ),* ) -> $ret_ty $body)*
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

dual_consts! {
    /// Fine-grained notification event kinds (`0..=3` chat, focused-suppressed;
    /// `4..=14` targeted event/social/people; `>= 15` broadcasts strictly suppressed).
    pub const NOTIF_KIND_DIRECT_MESSAGE: u8 = 0;
    pub const NOTIF_KIND_GROUP_MESSAGE: u8 = 1;
    pub const NOTIF_KIND_EVENT_MESSAGE: u8 = 2;
    pub const NOTIF_KIND_CHAT_REACTION: u8 = 3;
    pub const NOTIF_KIND_EVENT_INVITE: u8 = 4;
    pub const NOTIF_KIND_EVENT_UPDATE: u8 = 5;
    pub const NOTIF_KIND_EVENT_RSVP: u8 = 6;
    pub const NOTIF_KIND_EVENT_ADDRESS_UNLOCKED: u8 = 7;
    pub const NOTIF_KIND_POST_REPLY: u8 = 8;
    pub const NOTIF_KIND_MENTION: u8 = 9;
    pub const NOTIF_KIND_WALL_NOTE: u8 = 10;
    pub const NOTIF_KIND_POST_REACTION: u8 = 11;
    pub const NOTIF_KIND_POST_REPOST_OR_QUOTE: u8 = 12;
    pub const NOTIF_KIND_FRIEND_INTRODUCTION: u8 = 13;
    pub const NOTIF_KIND_NEW_FRIEND: u8 = 14;
    pub const NOTIF_KIND_BROADCAST_POST: u8 = 15;
    /// Cumulative Signal-style chat delivery/read receipt states (`0 = Sent`, `1 = Received`, `2 = Read`).
    pub const RECEIPT_STATE_SENT: u8 = 0;
    pub const RECEIPT_STATE_RECEIVED: u8 = 1;
    pub const RECEIPT_STATE_READ: u8 = 2;
    /// Half-life for continuous emergent closeness conductance decay (`30 days` in seconds).
    const CLOSENESS_HALF_LIFE_SECS: u64 = 30 * 86_400;
    /// Maximum emergent closeness score in `Q16.16` fixed-point (`1_000_000 * 65_536`).
    const MAX_CLOSENESS_Q16: u64 = 1_000_000 * 65_536;
    /// Maximum closeness impulse deposit per unreciprocated one-way interaction (`4096`).
    const UNRECIPROCATED_CLOSENESS_CAP_Q16: u64 = 4_096;
    /// Signed introduction CRDT lattice states (`0 = Pending`, `1 = Accepted`, `2 = Rejected` absorbing top).
    pub const INTRO_STATUS_PENDING: u8 = 0;
    pub const INTRO_STATUS_ACCEPTED: u8 = 1;
    pub const INTRO_STATUS_REJECTED: u8 = 2;
    /// Gathering RSVP status codes (`0 = None`, `1 = Going`, `2 = Maybe`, `3 = NotGoing`).
    pub const RSVP_STATUS_NONE: u8 = 0;
    pub const RSVP_STATUS_GOING: u8 = 1;
    pub const RSVP_STATUS_MAYBE: u8 = 2;
    pub const RSVP_STATUS_NOT_GOING: u8 = 3;
    /// Gathering RSVP deadline mode codes (`0 = None`, `1 = Relative`, `2 = Absolute`).
    pub const RSVP_DEADLINE_MODE_NONE: u8 = 0;
    pub const RSVP_DEADLINE_MODE_RELATIVE: u8 = 1;
    pub const RSVP_DEADLINE_MODE_ABSOLUTE: u8 = 2;
    /// Upper clamp for event Unix timestamps in seconds (`9_000_000_000`).
    pub const MAX_EVENT_UNIX_S: u64 = 9_000_000_000;
    /// Gathering schedule validation outcome codes (`0 = Ok`, `1..=7 = Error`).
    pub const GATHERING_SCHEDULE_OK: u8 = 0;
    pub const GATHERING_SCHEDULE_ERR_START_IN_PAST: u8 = 1;
    pub const GATHERING_SCHEDULE_ERR_START_TOO_FAR: u8 = 2;
    pub const GATHERING_SCHEDULE_ERR_END_BEFORE_START: u8 = 3;
    pub const GATHERING_SCHEDULE_ERR_INVALID_DEADLINE_MODE: u8 = 4;
    pub const GATHERING_SCHEDULE_ERR_DEADLINE_MISSING: u8 = 5;
    pub const GATHERING_SCHEDULE_ERR_DEADLINE_IN_PAST: u8 = 6;
    pub const GATHERING_SCHEDULE_ERR_DEADLINE_AFTER_START: u8 = 7;
    /// Event chat header attendee-drawer state machine (`0 = Closed`, `1 = AttendeesOpen`).
    pub const EVT_HEADER_CLOSED: u8 = 0;
    pub const EVT_HEADER_ATTENDEES_OPEN: u8 = 1;
    /// Event chat header title-tap actions (`0 = ShowAttendees`, `1 = NavigateToEvent`).
    pub const EVT_TITLE_ACTION_SHOW_ATTENDEES: u8 = 0;
    pub const EVT_TITLE_ACTION_NAVIGATE_TO_EVENT: u8 = 1;
    /// Maximum cryptographically pinned `@mention` roots permitted per artifact (`16`).
    pub const MAX_MENTIONS_PER_ARTIFACT: usize = 16;
    /// Content surface classification codes for tombstone sovereignty.
    pub const CONTENT_SURFACE_CHAT: u8 = 0;
    pub const CONTENT_SURFACE_FEED_OR_COMMENT: u8 = 1;
    pub const CONTENT_SURFACE_WALL_NOTE: u8 = 2;
    pub const CONTENT_SURFACE_EVENT_ANCHOR: u8 = 3;
    /// Receipt watermark packing bounds (`ms <= 2^47 - 1`, `logical <= 2^15 - 1 = 32,767`).
    pub const RECEIPT_WM_MAX_MS: u64 = 0x0000_7FFF_FFFF_FFFF;
    pub const RECEIPT_WM_MAX_LOGICAL: u32 = 0x7FFF;
    /// Default full Q16 reporter standing (`1.00 = 65_536`).
    pub const DEFAULT_REPORTER_STANDING_Q16: u32 = 65_536;
    /// Minimum Q16 reporter standing (`0.50 = 32_768`) required to trigger a civilian tribunal.
    pub const MIN_REPORTER_TRIBUNAL_TRIGGER_STANDING_Q16: u32 = 32_768;
    /// Q16 reporter standing slash applied on each false-report exoneration (`21_846` -> 2-strike burnout).
    pub const FALSE_REPORT_EXONERATION_SLASH_Q16: u32 = 21_846;
    /// Q16 reporter standing recovery credited on an upheld indictment (`10_923`).
    pub const UPHELD_REPORT_INDICTMENT_RECOVERY_Q16: u32 = 10_923;
    /// Per-`(reporter, accused)` 48-hour anti-bombing report signal cooldown (`172_800_000 ms`).
    pub const REPORT_PAIR_COOLDOWN_MS: u64 = 172_800_000;
    /// Minimum `Suite 0x01` Statutory Council signatures (`2` of `3`) required for Track-A contraband purges.
    pub const MIN_COUNCIL_CONTRABAND_SIGS: u8 = 2;
    /// Canonical `PeerRelation` state-machine tags (`SM-22`).
    pub const PEER_REL_NONE: u8 = 0;
    pub const PEER_REL_SOFT_FOLLOWED: u8 = 1;
    pub const PEER_REL_PENDING_INBOUND: u8 = 2;
    pub const PEER_REL_PENDING_OUTBOUND: u8 = 3;
    pub const PEER_REL_STANDING: u8 = 4;
    pub const PEER_REL_DISSOLVED: u8 = 5;
    pub const PEER_REL_BLOCKED: u8 = 6;
}

dual_verified_const! {
    /// Monotonic 64-bit scalar packer for cumulative HLC `(ms, logical)` receipt watermarks.
    #[inline] #[must_use]
    pub const fn pack_receipt_watermark_scalar_kernel(
        deliv_ms: u64, deliv_log: u32, has_read: bool, read_ms: u64, read_log: u32,
    ) -> (scalar: u64)
        requires []
        ensures [
            scalar <= 0x7FFF_FFFF_FFFF_FFFFu64,
            scalar as nat == spec_pack_receipt_watermark_scalar(deliv_ms, deliv_log, has_read, read_ms, read_log),
        ]
    {
        let d_packed: u64 = if deliv_ms > RECEIPT_WM_MAX_MS {
            0x3FFF_FFFF_FFFF_FFFFu64
        } else {
            let dl: u64 = if deliv_log > RECEIPT_WM_MAX_LOGICAL { RECEIPT_WM_MAX_LOGICAL as u64 } else { deliv_log as u64 };
            deliv_ms * 32_768u64 + dl
        };
        let r_packed: u64 = if !has_read {
            0u64
        } else if read_ms > RECEIPT_WM_MAX_MS {
            1u64 + 0x3FFF_FFFF_FFFF_FFFFu64
        } else {
            let rl: u64 = if read_log > RECEIPT_WM_MAX_LOGICAL { RECEIPT_WM_MAX_LOGICAL as u64 } else { read_log as u64 };
            1u64 + read_ms * 32_768u64 + rl
        };
        d_packed + r_packed
    }
}

dual_verified! {
    /// Strict 1-hop bilateral confidentiality gate for `RING_FRIENDS` and `RING_CIRCLE`.
    #[inline] #[must_use]
    pub fn authorize_transitive_post_relay(
        is_public_ring: bool,
        is_foaf_ring: bool,
        is_friends_only_ring: bool,
        is_close_circle_ring: bool,
    ) -> (allowed: bool)
        requires []
        ensures [
            allowed == ((is_public_ring || is_foaf_ring) && !is_friends_only_ring && !is_close_circle_ring),
            !(is_friends_only_ring || is_close_circle_ring) || !allowed,
        ]
    {
        (is_public_ring || is_foaf_ring) && !is_friends_only_ring && !is_close_circle_ring
    }

    /// Unique-Target Notification Gate.
    #[inline] #[must_use]
    pub fn evaluate_unique_target_notification(
        kind: u8,
        is_self_author: bool,
        is_muted_sender: bool,
        is_already_notified: bool,
        is_focused_conversation: bool,
        targets_local_user: bool,
    ) -> (notify: bool)
        requires []
        ensures [
            !(is_self_author || is_muted_sender || is_already_notified || kind >= NOTIF_KIND_BROADCAST_POST) || !notify,
            !(kind <= NOTIF_KIND_CHAT_REACTION && is_focused_conversation) || !notify,
            !(!is_self_author && !is_muted_sender && !is_already_notified
                && ((kind <= NOTIF_KIND_CHAT_REACTION && !is_focused_conversation && targets_local_user)
                    || (kind > NOTIF_KIND_CHAT_REACTION && kind < NOTIF_KIND_BROADCAST_POST && targets_local_user))) || notify,
            notify == (!is_self_author && !is_muted_sender && !is_already_notified
                && kind < NOTIF_KIND_BROADCAST_POST
                && targets_local_user
                && (kind > NOTIF_KIND_CHAT_REACTION || !is_focused_conversation)),
        ]
    {
        if is_self_author || is_muted_sender || is_already_notified || kind >= NOTIF_KIND_BROADCAST_POST {
            false
        } else if kind <= NOTIF_KIND_CHAT_REACTION {
            !is_focused_conversation && targets_local_user
        } else {
            targets_local_user
        }
    }

    /// Signal-style cumulative receipt state classifier (`Sent` / `Received` / `Read`).
    #[inline] #[must_use]
    pub fn classify_message_receipt_state(
        msg_ts_ms: u64,
        sent_ts_ms: u64,
        all_peers_received: bool,
        max_received_at_ms: u64,
        all_peers_read: bool,
        max_read_at_ms: u64,
        viewer_read_receipts_enabled: bool,
    ) -> (out: (u8, u64))
        requires []
        ensures [
            out.0 <= 2u8,
            viewer_read_receipts_enabled || out.0 != 2u8,
            out.1 >= sent_ts_ms,
            !(sent_ts_ms >= msg_ts_ms) || out.1 >= msg_ts_ms,
            out.0 == (if viewer_read_receipts_enabled && all_peers_read {
                RECEIPT_STATE_READ
            } else if all_peers_received || all_peers_read {
                RECEIPT_STATE_RECEIVED
            } else {
                RECEIPT_STATE_SENT
            }),
        ]
    {
        let sent_floor: u64 = if sent_ts_ms >= msg_ts_ms { sent_ts_ms } else { msg_ts_ms };
        let rx_ts: u64 = if max_received_at_ms > sent_floor { max_received_at_ms } else { sent_floor };
        let rd_ts: u64 = if max_read_at_ms > rx_ts { max_read_at_ms } else { rx_ts };
        if viewer_read_receipts_enabled && all_peers_read {
            (RECEIPT_STATE_READ, rd_ts)
        } else if all_peers_received || all_peers_read {
            (RECEIPT_STATE_RECEIVED, rx_ts)
        } else {
            (RECEIPT_STATE_SENT, sent_floor)
        }
    }

    /// Privacy-enforcing cumulative receipt advance gate.
    #[inline] #[must_use]
    pub fn should_emit_receipt_advance(
        privacy_enabled: bool,
        prev_up_to_ms: u64,
        candidate_up_to_ms: u64,
    ) -> (emit: bool)
        requires []
        ensures [
            privacy_enabled || !emit,
            emit == (privacy_enabled && candidate_up_to_ms > prev_up_to_ms),
        ]
    {
        privacy_enabled && candidate_up_to_ms > prev_up_to_ms
    }

    /// Production Spacetime Semilattice Content-Edit Supersede Kernel.
    #[inline] #[must_use]
    pub fn decide_spacetime_edit_supersede(
        sig_valid: bool,
        author_matches_origin: bool,
        body_within_bounds: bool,
        is_deleted: bool,
        created_ms: u64,
        created_log: u32,
        cur_edit_ms: u64,
        cur_edit_log: u32,
        cur_body_tiebreak: u64,
        in_edit_ms: u64,
        in_edit_log: u32,
        in_body_tiebreak: u64,
    ) -> (supersede: u8)
        requires []
        ensures [
            supersede == 0u8 || supersede == 1u8,
            (supersede == 1u8) == (
                sig_valid && author_matches_origin && body_within_bounds && !is_deleted
                && ((in_edit_ms > created_ms) || (in_edit_ms == created_ms && in_edit_log > created_log))
                && ((in_edit_ms > cur_edit_ms)
                    || (in_edit_ms == cur_edit_ms && in_edit_log > cur_edit_log)
                    || (in_edit_ms == cur_edit_ms && in_edit_log == cur_edit_log && in_body_tiebreak > cur_body_tiebreak))
            ),
        ]
    {
        let auth_ok = sig_valid && author_matches_origin && body_within_bounds && !is_deleted;
        let after_create = (in_edit_ms > created_ms) || (in_edit_ms == created_ms && in_edit_log > created_log);
        let strictly_newer = (in_edit_ms > cur_edit_ms)
            || (in_edit_ms == cur_edit_ms && in_edit_log > cur_edit_log)
            || (in_edit_ms == cur_edit_ms && in_edit_log == cur_edit_log && in_body_tiebreak > cur_body_tiebreak);
        if auth_ok && after_create && strictly_newer { 1u8 } else { 0u8 }
    }

    /// Production Spacetime Semilattice Absorbing-Top Dual-Authority Deletion Tombstone Supersede Kernel.
    #[inline] #[must_use]
    pub fn decide_spacetime_delete_supersede(
        sig_valid: bool,
        author_matches_origin: bool,
        wall_owner_authorized: bool,
        created_ms: u64,
        created_log: u32,
        cur_del_ms: u64,
        cur_del_log: u32,
        cur_sig_tiebreak: u64,
        in_del_ms: u64,
        in_del_log: u32,
        in_sig_tiebreak: u64,
    ) -> (supersede: u8)
        requires []
        ensures [
            supersede == 0u8 || supersede == 1u8,
            !(!sig_valid || (!author_matches_origin && !wall_owner_authorized)) || supersede == 0u8,
            (supersede == 1u8) == (
                sig_valid && (author_matches_origin || wall_owner_authorized) && in_del_ms > 0u64
                && ((in_del_ms > created_ms) || (in_del_ms == created_ms && in_del_log > created_log))
                && (cur_del_ms == 0u64
                    || (in_del_ms < cur_del_ms)
                    || (in_del_ms == cur_del_ms && in_del_log < cur_del_log)
                    || (in_del_ms == cur_del_ms && in_del_log == cur_del_log && in_sig_tiebreak < cur_sig_tiebreak))
            ),
        ]
    {
        let sovereign_ok = author_matches_origin || wall_owner_authorized;
        let auth_ok = sig_valid && sovereign_ok && in_del_ms > 0u64;
        let after_create = (in_del_ms > created_ms) || (in_del_ms == created_ms && in_del_log > created_log);
        let earlier_tombstone = cur_del_ms == 0u64
            || (in_del_ms < cur_del_ms)
            || (in_del_ms == cur_del_ms && in_del_log < cur_del_log)
            || (in_del_ms == cur_del_ms && in_del_log == cur_del_log && in_sig_tiebreak < cur_sig_tiebreak);
        if auth_ok && after_create && earlier_tombstone { 1u8 } else { 0u8 }
    }

    /// Continuous 30-day half-life decay for emergent closeness conductance `g_{ij}(t)` in `Q16.16`.
    #[inline] #[must_use]
    pub fn decay_closeness_q16(score_q16: u64, elapsed_s: u64) -> (decayed: u64)
        requires []
        ensures [
            decayed <= score_q16,
            decayed <= 65_536_000_000u64,
        ]
    {
        let clamped: u64 = if score_q16 > MAX_CLOSENESS_Q16 { MAX_CLOSENESS_Q16 } else { score_q16 };
        let full_half_lives: u64 = elapsed_s / CLOSENESS_HALF_LIFE_SECS;
        let shift: u64 = if full_half_lives > 63u64 { 63u64 } else { full_half_lives };
        let v: u64 = clamped >> shift;
        verus_proof! {
            lemma_u64_shr_le(clamped, shift);
        }
        let rem: u64 = elapsed_s % CLOSENESS_HALF_LIFE_SECS;
        let half_v: u64 = v / 2u64;
        verus_proof! {
            lemma_closeness_interp_bounds(v, rem);
        }
        let delta: u64 = (half_v * rem) / CLOSENESS_HALF_LIFE_SECS;
        v - delta
    }

    /// Deposit an interaction impulse into emergent closeness conductance `g_{ij}(t)`.
    #[inline] #[must_use]
    pub fn deposit_closeness_impulse_q16(
        current_q16: u64,
        impulse_q16: u64,
        reciprocal: bool,
    ) -> (next_q16: u64)
        requires []
        ensures [
            next_q16 <= 65_536_000_000u64,
            next_q16 >= (if current_q16 > 65_536_000_000u64 { 65_536_000_000u64 } else { current_q16 }),
            reciprocal || next_q16 <= (if current_q16 > 65_536_000_000u64 { 65_536_000_000u64 } else { current_q16 }) + 4_096u64,
        ]
    {
        let base: u64 = if current_q16 > MAX_CLOSENESS_Q16 { MAX_CLOSENESS_Q16 } else { current_q16 };
        let eff_impulse: u64 = if reciprocal {
            if impulse_q16 > MAX_CLOSENESS_Q16 { MAX_CLOSENESS_Q16 } else { impulse_q16 }
        } else {
            let attenuated: u64 = impulse_q16 / 8u64;
            if attenuated > UNRECIPROCATED_CLOSENESS_CAP_Q16 { UNRECIPROCATED_CLOSENESS_CAP_Q16 } else { attenuated }
        };
        let room: u64 = MAX_CLOSENESS_Q16 - base;
        if eff_impulse >= room { MAX_CLOSENESS_Q16 } else { base + eff_impulse }
    }

    /// Exact integer emergent Close Friends membership check (`peer_score >= mean` across active friends).
    #[inline] #[must_use]
    pub fn is_emergent_close_friend_q16(
        peer_score_q16: u64,
        sum_scores_q16: u64,
        active_friend_count: usize,
    ) -> (is_close: bool)
        requires []
        ensures [
            is_close == (
                active_friend_count > 0usize && peer_score_q16 > 0u64 && (
                    active_friend_count <= 2usize
                    || ((peer_score_q16 as u128) * (active_friend_count as u128) >= (sum_scores_q16 as u128))
                )
            ),
            !(active_friend_count == 0usize || peer_score_q16 == 0u64) || !is_close,
            !(active_friend_count > 0usize && active_friend_count <= 2usize && peer_score_q16 > 0u64) || is_close,
        ]
    {
        if active_friend_count == 0 || peer_score_q16 == 0 {
            false
        } else if active_friend_count <= 2 {
            true
        } else {
            verus_proof! {
                lemma_u64_mul_usize_fits_u128(peer_score_q16, active_friend_count);
            }
            (peer_score_q16 as u128) * (active_friend_count as u128) >= (sum_scores_q16 as u128)
        }
    }

    /// Monotone CRDT join for signed introductions (`0=Pending`, `1=Accepted`, `2=Rejected` absorbing top).
    #[inline] #[must_use]
    pub fn merge_introduction_status(cur: u8, inc: u8) -> (merged: u8)
        requires []
        ensures [
            merged <= INTRO_STATUS_REJECTED,
            merged == (if cur >= 2u8 || inc >= 2u8 { 2u8 } else if cur == 1u8 || inc == 1u8 { 1u8 } else { 0u8 }),
            !(cur >= 2u8 || inc >= 2u8) || merged == 2u8,
        ]
    {
        if cur >= INTRO_STATUS_REJECTED || inc >= INTRO_STATUS_REJECTED {
            INTRO_STATUS_REJECTED
        } else if cur == INTRO_STATUS_ACCEPTED || inc == INTRO_STATUS_ACCEPTED {
            INTRO_STATUS_ACCEPTED
        } else {
            INTRO_STATUS_PENDING
        }
    }

    /// Bilateral private-event peer sync authorization gate (`F_2^64` reconciliation symmetry).
    #[inline] #[must_use]
    pub fn authorize_event_peer_sync(
        local_authorized: bool,
        remote_authorized_at_local: bool,
    ) -> (sync_allowed: bool)
        requires []
        ensures [sync_allowed == (local_authorized && remote_authorized_at_local)]
    {
        local_authorized && remote_authorized_at_local
    }

    /// Validates a gathering start time, optional end time, and RSVP deadline against `now_unix_s`.
    #[inline] #[must_use]
    pub fn validate_gathering_schedule(
        starts_unix_s: u64,
        has_end: bool,
        ends_unix_s: u64,
        rsvp_deadline_mode: u8,
        rsvp_deadline_value: u64,
        now_unix_s: u64,
    ) -> (code: u8)
        requires []
        ensures [
            code <= GATHERING_SCHEDULE_ERR_DEADLINE_AFTER_START,
            (code == GATHERING_SCHEDULE_OK) == (
                starts_unix_s >= now_unix_s
                && starts_unix_s <= MAX_EVENT_UNIX_S
                && (!has_end || (ends_unix_s >= starts_unix_s && ends_unix_s <= MAX_EVENT_UNIX_S))
                && rsvp_deadline_mode <= RSVP_DEADLINE_MODE_ABSOLUTE
                && (rsvp_deadline_mode != RSVP_DEADLINE_MODE_RELATIVE
                    || (rsvp_deadline_value > 0u64
                        && rsvp_deadline_value <= starts_unix_s
                        && starts_unix_s - rsvp_deadline_value >= now_unix_s))
                && (rsvp_deadline_mode != RSVP_DEADLINE_MODE_ABSOLUTE
                    || (rsvp_deadline_value >= now_unix_s && rsvp_deadline_value <= starts_unix_s))
            ),
        ]
    {
        if starts_unix_s < now_unix_s {
            GATHERING_SCHEDULE_ERR_START_IN_PAST
        } else if starts_unix_s > MAX_EVENT_UNIX_S {
            GATHERING_SCHEDULE_ERR_START_TOO_FAR
        } else if has_end && ends_unix_s < starts_unix_s {
            GATHERING_SCHEDULE_ERR_END_BEFORE_START
        } else if has_end && ends_unix_s > MAX_EVENT_UNIX_S {
            GATHERING_SCHEDULE_ERR_START_TOO_FAR
        } else if rsvp_deadline_mode > RSVP_DEADLINE_MODE_ABSOLUTE {
            GATHERING_SCHEDULE_ERR_INVALID_DEADLINE_MODE
        } else if rsvp_deadline_mode == RSVP_DEADLINE_MODE_RELATIVE {
            if rsvp_deadline_value == 0u64 {
                GATHERING_SCHEDULE_ERR_DEADLINE_MISSING
            } else if rsvp_deadline_value > starts_unix_s
                || starts_unix_s - rsvp_deadline_value < now_unix_s
            {
                GATHERING_SCHEDULE_ERR_DEADLINE_IN_PAST
            } else {
                GATHERING_SCHEDULE_OK
            }
        } else if rsvp_deadline_mode == RSVP_DEADLINE_MODE_ABSOLUTE {
            if rsvp_deadline_value == 0u64 && now_unix_s > 0u64 {
                GATHERING_SCHEDULE_ERR_DEADLINE_MISSING
            } else if rsvp_deadline_value < now_unix_s {
                GATHERING_SCHEDULE_ERR_DEADLINE_IN_PAST
            } else if rsvp_deadline_value > starts_unix_s {
                GATHERING_SCHEDULE_ERR_DEADLINE_AFTER_START
            } else {
                GATHERING_SCHEDULE_OK
            }
        } else {
            GATHERING_SCHEDULE_OK
        }
    }

    /// Resolve optional gathering RSVP deadline in milliseconds from Unix-second schedule & mode.
    #[inline] #[must_use]
    pub fn resolve_rsvp_deadline_ms(
        starts_unix_s: u64,
        mode: u8,
        relative_offset_s: u64,
        absolute_unix_s: u64,
    ) -> (out: Option<u64>)
        requires []
        ensures [
            match out {
                None => mode != RSVP_DEADLINE_MODE_RELATIVE && mode != RSVP_DEADLINE_MODE_ABSOLUTE,
                Some(ms) => ms <= MAX_EVENT_UNIX_S * 1_000u64
                    && (mode == RSVP_DEADLINE_MODE_RELATIVE || mode == RSVP_DEADLINE_MODE_ABSOLUTE)
                    && (!(mode == RSVP_DEADLINE_MODE_RELATIVE) || ms == (
                        if relative_offset_s >= (if starts_unix_s > MAX_EVENT_UNIX_S { MAX_EVENT_UNIX_S } else { starts_unix_s }) {
                            0u64
                        } else {
                            ((if starts_unix_s > MAX_EVENT_UNIX_S { MAX_EVENT_UNIX_S } else { starts_unix_s }) - relative_offset_s) as u64
                        }
                    ) * 1_000u64)
                    && (!(mode == RSVP_DEADLINE_MODE_ABSOLUTE) || ms == (
                        if absolute_unix_s > MAX_EVENT_UNIX_S { MAX_EVENT_UNIX_S } else { absolute_unix_s }
                    ) * 1_000u64),
            },
        ]
    {
        if mode == RSVP_DEADLINE_MODE_RELATIVE {
            let starts_s = if starts_unix_s > MAX_EVENT_UNIX_S { MAX_EVENT_UNIX_S } else { starts_unix_s };
            let deadline_s = starts_s.saturating_sub(relative_offset_s);
            Some(deadline_s * 1_000u64)
        } else if mode == RSVP_DEADLINE_MODE_ABSOLUTE {
            let abs_s = if absolute_unix_s > MAX_EVENT_UNIX_S { MAX_EVENT_UNIX_S } else { absolute_unix_s };
            Some(abs_s * 1_000u64)
        } else {
            None
        }
    }

    /// Gathering RSVP transition gate.
    #[inline] #[must_use]
    pub fn is_rsvp_transition_allowed(
        is_host: bool,
        event_deleted: bool,
        target_status: u8,
        action_hlc_ms: u64,
        deadline_ms_opt: Option<u64>,
    ) -> (allowed: bool)
        requires []
        ensures [
            !(is_host || event_deleted) || !allowed,
            !(!is_host && !event_deleted && (target_status == RSVP_STATUS_GOING || target_status == RSVP_STATUS_NOT_GOING)) || allowed,
            !(!is_host && !event_deleted && target_status == RSVP_STATUS_MAYBE) || (
                allowed == match deadline_ms_opt { None => true, Some(d) => action_hlc_ms < d }
            ),
            !(target_status != RSVP_STATUS_GOING && target_status != RSVP_STATUS_MAYBE && target_status != RSVP_STATUS_NOT_GOING) || !allowed,
        ]
    {
        if is_host || event_deleted {
            false
        } else if target_status == RSVP_STATUS_GOING || target_status == RSVP_STATUS_NOT_GOING {
            true
        } else if target_status == RSVP_STATUS_MAYBE {
            match deadline_ms_opt {
                None => true,
                Some(d) => action_hlc_ms < d,
            }
        } else {
            false
        }
    }

    /// Effective RSVP status projection under spacetime deadline.
    #[inline] #[must_use]
    pub fn effective_rsvp_status(
        is_host: bool,
        raw_status: u8,
        raw_hlc_ms: u64,
        deadline_ms_opt: Option<u64>,
        now_spacetime_ms: u64,
    ) -> (eff: u8)
        requires []
        ensures [
            eff <= RSVP_STATUS_NOT_GOING,
            !is_host || eff == RSVP_STATUS_GOING,
            !(!is_host && raw_status == RSVP_STATUS_MAYBE) || (
                eff == match deadline_ms_opt {
                    Some(d) => if now_spacetime_ms >= d || raw_hlc_ms >= d { RSVP_STATUS_NOT_GOING } else { RSVP_STATUS_MAYBE },
                    None => RSVP_STATUS_MAYBE,
                }
            ),
            !(!is_host && raw_status != RSVP_STATUS_MAYBE) || (
                eff == (if raw_status <= RSVP_STATUS_NOT_GOING { raw_status } else { RSVP_STATUS_NONE })
            ),
        ]
    {
        if is_host {
            RSVP_STATUS_GOING
        } else if raw_status == RSVP_STATUS_MAYBE {
            match deadline_ms_opt {
                Some(d) => if now_spacetime_ms >= d || raw_hlc_ms >= d { RSVP_STATUS_NOT_GOING } else { RSVP_STATUS_MAYBE },
                None => RSVP_STATUS_MAYBE,
            }
        } else if raw_status <= RSVP_STATUS_NOT_GOING {
            raw_status
        } else {
            RSVP_STATUS_NONE
        }
    }

    /// Event chat membership predicate.
    #[inline] #[must_use]
    pub fn is_event_chat_member(
        event_deleted: bool,
        is_host: bool,
        effective_status: u8,
    ) -> (member: bool)
        requires []
        ensures [
            member == (!event_deleted && (is_host || effective_status == RSVP_STATUS_GOING || effective_status == RSVP_STATUS_MAYBE)),
            !event_deleted || !member,
            !(!is_host && effective_status == RSVP_STATUS_NOT_GOING) || !member,
        ]
    {
        !event_deleted && (is_host || effective_status == RSVP_STATUS_GOING || effective_status == RSVP_STATUS_MAYBE)
    }

    #[inline] #[must_use]
    fn rsvp_definite_rank(status: u8) -> (rank: u8)
        requires []
        ensures [
            rank <= 3u8,
            rank == (if status == RSVP_STATUS_NOT_GOING { 3u8 } else if status == RSVP_STATUS_GOING { 2u8 } else if status == RSVP_STATUS_MAYBE { 1u8 } else { 0u8 }),
        ]
    {
        if status == RSVP_STATUS_NOT_GOING {
            3u8
        } else if status == RSVP_STATUS_GOING {
            2u8
        } else if status == RSVP_STATUS_MAYBE {
            1u8
        } else {
            0u8
        }
    }

    /// Strict total-order LWW RSVP comparator.
    #[inline] #[must_use]
    pub fn rsvp_lww_supersedes(
        cur_phys_ms: u64,
        cur_logical: u32,
        cur_status: u8,
        cur_sig_tag: u64,
        inc_phys_ms: u64,
        inc_logical: u32,
        inc_status: u8,
        inc_sig_tag: u64,
    ) -> (take_incoming: bool)
        requires []
        ensures [
            take_incoming == (
                inc_phys_ms > cur_phys_ms
                || (inc_phys_ms == cur_phys_ms && inc_logical > cur_logical)
                || (inc_phys_ms == cur_phys_ms && inc_logical == cur_logical && (
                    (if inc_status == RSVP_STATUS_NOT_GOING { 3u8 } else if inc_status == RSVP_STATUS_GOING { 2u8 } else if inc_status == RSVP_STATUS_MAYBE { 1u8 } else { 0u8 })
                    > (if cur_status == RSVP_STATUS_NOT_GOING { 3u8 } else if cur_status == RSVP_STATUS_GOING { 2u8 } else if cur_status == RSVP_STATUS_MAYBE { 1u8 } else { 0u8 })
                ))
                || (inc_phys_ms == cur_phys_ms && inc_logical == cur_logical && (
                    (if inc_status == RSVP_STATUS_NOT_GOING { 3u8 } else if inc_status == RSVP_STATUS_GOING { 2u8 } else if inc_status == RSVP_STATUS_MAYBE { 1u8 } else { 0u8 })
                    == (if cur_status == RSVP_STATUS_NOT_GOING { 3u8 } else if cur_status == RSVP_STATUS_GOING { 2u8 } else if cur_status == RSVP_STATUS_MAYBE { 1u8 } else { 0u8 })
                ) && inc_sig_tag > cur_sig_tag)
            ),
        ]
    {
        let cur_r = rsvp_definite_rank(cur_status);
        let inc_r = rsvp_definite_rank(inc_status);
        inc_phys_ms > cur_phys_ms
            || (inc_phys_ms == cur_phys_ms && inc_logical > cur_logical)
            || (inc_phys_ms == cur_phys_ms && inc_logical == cur_logical && inc_r > cur_r)
            || (inc_phys_ms == cur_phys_ms && inc_logical == cur_logical && inc_r == cur_r && inc_sig_tag > cur_sig_tag)
    }

    /// Two-tap event chat header title state transition.
    #[inline] #[must_use]
    pub fn event_chat_title_tap_step(current_header_state: u8) -> (out: (u8, u8))
        requires []
        ensures [
            !(current_header_state == 0u8) || (out.0 == 1u8 && out.1 == 0u8),
            !(current_header_state != 0u8) || (out.0 == 0u8 && out.1 == 1u8),
        ]
    {
        if current_header_state == EVT_HEADER_CLOSED {
            (EVT_HEADER_ATTENDEES_OPEN, EVT_TITLE_ACTION_SHOW_ATTENDEES)
        } else {
            (EVT_HEADER_CLOSED, EVT_TITLE_ACTION_NAVIGATE_TO_EVENT)
        }
    }

    /// Gathering stack sort tier (`0 = active`, `1 = declined non-host`, `2 = deleted tombstone`).
    #[inline] #[must_use]
    pub fn gathering_stack_tier(
        is_deleted: bool,
        is_host: bool,
        effective_rsvp: u8,
    ) -> (tier: u8)
        requires []
        ensures [
            tier <= 2u8,
            !is_deleted || tier == 2u8,
            !(!is_deleted && !is_host && effective_rsvp == RSVP_STATUS_NOT_GOING) || tier == 1u8,
            !(!is_deleted && (is_host || effective_rsvp != RSVP_STATUS_NOT_GOING)) || tier == 0u8,
        ]
    {
        if is_deleted {
            2u8
        } else if !is_host && effective_rsvp == RSVP_STATUS_NOT_GOING {
            1u8
        } else {
            0u8
        }
    }

    /// Gathering capsule update authorization.
    #[inline] #[must_use]
    pub fn authorize_gathering_update(
        actor_is_host: bool,
        actor_is_delegated_inviter: bool,
        host_unchanged: bool,
        host_fields_unchanged: bool,
        permissions_unchanged: bool,
        invitees_monotonic: bool,
    ) -> (allowed: bool)
        requires []
        ensures [
            host_unchanged || !allowed,
            !(!actor_is_host && !actor_is_delegated_inviter) || !allowed,
            !(host_unchanged && actor_is_host) || allowed,
            !(host_unchanged && !actor_is_host) || (allowed == (actor_is_delegated_inviter && host_fields_unchanged && permissions_unchanged && invitees_monotonic)),
        ]
    {
        if !host_unchanged {
            false
        } else if actor_is_host {
            true
        } else {
            actor_is_delegated_inviter && host_fields_unchanged && permissions_unchanged && invitees_monotonic
        }
    }

    /// Symmetric pair-scoped friendship dissolution / restoration lattice gate.
    #[inline] #[must_use]
    pub fn decide_symmetric_friendship_dissolve(
        author_is_pair_member: bool,
        target_is_other_pair_member: bool,
        has_prior_state: bool,
        prior_hlc_ms: u64,
        prior_hlc_logical: u32,
        incoming_hlc_ms: u64,
        incoming_hlc_logical: u32,
        incoming_dissolved: bool,
    ) -> (out: (bool, bool))
        requires []
        ensures [
            (author_is_pair_member && target_is_other_pair_member) || !out.0,
            !(has_prior_state && (incoming_hlc_ms < prior_hlc_ms || (incoming_hlc_ms == prior_hlc_ms && incoming_hlc_logical < prior_hlc_logical))) || !out.0,
            !out.0 || (out.1 == incoming_dissolved),
        ]
    {
        if !author_is_pair_member || !target_is_other_pair_member {
            (false, false)
        } else if has_prior_state
            && (incoming_hlc_ms < prior_hlc_ms
                || (incoming_hlc_ms == prior_hlc_ms && incoming_hlc_logical < prior_hlc_logical))
        {
            (false, false)
        } else {
            (true, incoming_dissolved)
        }
    }

    /// Strict content-surface tombstone authorization kernel.
    #[inline] #[must_use]
    pub fn authorize_content_tombstone_kernel(
        surface_kind: u8,
        author_matches: u8,
        dual_owner_matches: u8,
    ) -> (authorized: u8)
        requires []
        ensures [
            authorized == 0u8 || authorized == 1u8,
            (authorized == 1u8) == (
                author_matches != 0u8
                || ((surface_kind == CONTENT_SURFACE_WALL_NOTE || surface_kind == CONTENT_SURFACE_EVENT_ANCHOR)
                    && dual_owner_matches != 0u8)
            ),
            !(surface_kind == CONTENT_SURFACE_CHAT) || ((authorized == 1u8) == (author_matches != 0u8)),
            !(surface_kind == CONTENT_SURFACE_FEED_OR_COMMENT) || ((authorized == 1u8) == (author_matches != 0u8)),
        ]
    {
        let dual_allowed = (surface_kind == CONTENT_SURFACE_WALL_NOTE
            || surface_kind == CONTENT_SURFACE_EVENT_ANCHOR)
            && dual_owner_matches != 0u8;
        if author_matches != 0u8 || dual_allowed { 1u8 } else { 0u8 }
    }

    /// Out-of-order tombstone vs live sovereignty decision kernel.
    #[inline] #[must_use]
    pub fn decide_live_vs_tombstone_sovereignty_kernel(
        existing_is_tombstone: bool,
        incoming_is_tombstone: bool,
        tombstone_authorized: u8,
    ) -> (accept_incoming: u8)
        requires []
        ensures [
            accept_incoming <= 2u8,
            !(existing_is_tombstone == incoming_is_tombstone) || accept_incoming == 2u8,
            !(!existing_is_tombstone && incoming_is_tombstone && tombstone_authorized == 0u8) || accept_incoming == 0u8,
            !(!existing_is_tombstone && incoming_is_tombstone && tombstone_authorized != 0u8) || accept_incoming == 1u8,
            !(existing_is_tombstone && !incoming_is_tombstone && tombstone_authorized == 0u8) || accept_incoming == 1u8,
            !(existing_is_tombstone && !incoming_is_tombstone && tombstone_authorized != 0u8) || accept_incoming == 0u8,
        ]
    {
        if existing_is_tombstone == incoming_is_tombstone {
            2u8
        } else if !existing_is_tombstone && incoming_is_tombstone {
            if tombstone_authorized != 0u8 { 1u8 } else { 0u8 }
        } else if tombstone_authorized == 0u8 {
            1u8
        } else {
            0u8
        }
    }

    /// Group Event Immutability & Gathering Invite Delegation Gate.
    #[inline] #[must_use]
    pub fn authorize_gathering_invite_mutation(
        is_group_event: bool,
        is_host: bool,
        is_delegated_inviter: bool,
        modifies_delegation_permissions: bool,
    ) -> (allow: bool)
        requires []
        ensures [
            allow == (!is_group_event && (is_host || (is_delegated_inviter && !modifies_delegation_permissions))),
            !is_group_event || !allow,
            !(modifies_delegation_permissions && !is_host) || !allow,
        ]
    {
        !is_group_event && (is_host || (is_delegated_inviter && !modifies_delegation_permissions))
    }

    /// Group Event TreeKEM Epoch Re-Key Authorization Gate.
    #[inline] #[must_use]
    pub fn authorize_group_event_epoch_rekey(
        is_group_event: bool,
        parent_group_unchanged: bool,
        host_unchanged: bool,
        host_fields_unchanged: bool,
        permissions_unchanged: bool,
        invitees_unchanged: bool,
        invite_lists_empty: bool,
    ) -> (allow: bool)
        requires []
        ensures [
            allow == (is_group_event
                && parent_group_unchanged
                && host_unchanged
                && host_fields_unchanged
                && permissions_unchanged
                && invitees_unchanged
                && invite_lists_empty),
            is_group_event || !allow,
            parent_group_unchanged || !allow,
            host_unchanged || !allow,
            host_fields_unchanged || !allow,
            permissions_unchanged || !allow,
            invitees_unchanged || !allow,
            invite_lists_empty || !allow,
        ]
    {
        is_group_event
            && parent_group_unchanged
            && host_unchanged
            && host_fields_unchanged
            && permissions_unchanged
            && invitees_unchanged
            && invite_lists_empty
    }

    /// Physical Venue QR Check-In Authorization Gate.
    #[inline] #[must_use]
    pub fn authorize_event_venue_checkin(
        checkin_enabled: bool,
        has_checkin_vk: bool,
        actor_is_host: bool,
        actor_is_invited: bool,
        proof_sig_valid: bool,
    ) -> (allow: bool)
        requires []
        ensures [
            allow == (checkin_enabled && has_checkin_vk && !actor_is_host && actor_is_invited && proof_sig_valid),
            !actor_is_host || !allow,
            actor_is_invited || !allow,
            proof_sig_valid || !allow,
        ]
    {
        checkin_enabled && has_checkin_vk && !actor_is_host && actor_is_invited && proof_sig_valid
    }

    /// S3 Mature Media Blur Projection Gate:
    /// requires actual attached media (`has_media`) and either author self-tagging, local viewer
    /// tagging, or `>= 2` independent social provenance clusters (preventing single-troll blur attacks).
    #[inline] #[must_use]
    pub fn authorize_media_label_projection_kernel(
        author_self_tagged: bool,
        local_viewer_tagged: bool,
        has_media: bool,
        distinct_clusters: u32,
    ) -> (project_mature: bool)
        requires []
        ensures [
            project_mature == (has_media && (author_self_tagged || local_viewer_tagged || distinct_clusters >= 2u32)),
            has_media || !project_mature,
            !(!author_self_tagged && !local_viewer_tagged && distinct_clusters < 2u32) || !project_mature,
        ]
    {
        has_media && (author_self_tagged || local_viewer_tagged || distinct_clusters >= 2u32)
    }

    /// S3 Track-A Statutory Emergency Cooldown Bypass Gate (`1 = ChildSafety`, `2 = TerrorismExtremeGore`).
    #[inline] #[must_use]
    pub fn authorize_safety_report_cooldown_bypass_kernel(category_code: u8) -> (bypass: bool)
        requires []
        ensures [
            bypass == (category_code == 1u8 || category_code == 2u8),
            !(category_code == 0u8 || category_code >= 3u8) || !bypass,
        ]
    {
        category_code == 1u8 || category_code == 2u8
    }

    /// S3 Wald SPRT Tribunal Panel Expansion Gate:
    /// enforces strict monotone round advancement (`cur_round < inc_round <= 2`), strict monotone
    /// target panel growth (`7 <= cur_target < inc_target <= 23`), and drafted-juror prefix preservation.
    #[inline] #[must_use]
    pub fn authorize_tribunal_panel_expansion_kernel(
        cur_round: u8,
        inc_round: u8,
        cur_target: u8,
        inc_target: u8,
        prefix_preserved: bool,
    ) -> (allow: bool)
        requires []
        ensures [
            allow == (
                prefix_preserved
                && cur_round < inc_round
                && inc_round <= 2u8
                && cur_target >= 7u8
                && cur_target < inc_target
                && inc_target <= 23u8
            ),
            prefix_preserved || !allow,
            !(inc_round <= cur_round || inc_round > 2u8) || !allow,
            !(inc_target <= cur_target || inc_target > 23u8) || !allow,
        ]
    {
        prefix_preserved
            && cur_round < inc_round
            && inc_round <= 2u8
            && cur_target >= 7u8
            && cur_target < inc_target
            && inc_target <= 23u8
    }

    /// Indictment Enforcement Path Gate:
    /// - Track A (`1..=2`): strictly requires 2-of-3 `Suite 0x01` Council attestation (`valid_council_sigs >= 2`),
    /// - Civilian presentable (`5`, `8..=13`): strictly requires both a valid civilian SPRT quorum AND
    ///   epistemic bundle admissibility,
    /// - Trauma/labeling/invalid (`0`, `3..=4`, `6..=7`, `> 13`): strictly forbidden (`false`).
    #[inline] #[must_use]
    pub fn authorize_indictment_enforcement_path_kernel(
        category_code: u8,
        valid_council_sigs: u8,
        has_valid_civilian_sprt_quorum: bool,
        bundle_epistemically_admissible: bool,
    ) -> (allowed: bool)
        requires []
        ensures [
            !(category_code == 1u8 || category_code == 2u8)
                || (allowed == (valid_council_sigs >= MIN_COUNCIL_CONTRABAND_SIGS)),
            !(category_code == 5u8 || (category_code >= 8u8 && category_code <= 13u8))
                || (allowed == (has_valid_civilian_sprt_quorum && bundle_epistemically_admissible)),
            !(category_code == 0u8
                || category_code == 3u8
                || category_code == 4u8
                || category_code == 6u8
                || category_code == 7u8
                || category_code > 13u8) || !allowed,
        ]
    {
        if category_code == 1u8 || category_code == 2u8 {
            valid_council_sigs >= MIN_COUNCIL_CONTRABAND_SIGS
        } else if category_code == 5u8 || (category_code >= 8u8 && category_code <= 13u8) {
            has_valid_civilian_sprt_quorum && bundle_epistemically_admissible
        } else {
            false
        }
    }

    /// 48-Hour Per-`(reporter, accused)` Pair-Report Anti-Bombing & Single-Open-Tribunal Gate.
    /// Returns `(emit_report_signal, open_civilian_tribunal)`.
    #[inline] #[must_use]
    pub fn authorize_pair_report_submission_and_tribunal_open_kernel(
        category_code: u8,
        now_ms: u64,
        last_report_signal_ms: u64,
        has_existing_open_tribunal_for_accused: bool,
        bundle_epistemically_admissible: bool,
        eligible_independent_clusters_ok: bool,
    ) -> (out: (bool, bool))
        requires []
        ensures [
            !(last_report_signal_ms > 0u64
                && (now_ms < last_report_signal_ms
                    || now_ms - last_report_signal_ms < REPORT_PAIR_COOLDOWN_MS))
                || (!out.0 && !out.1),
            !has_existing_open_tribunal_for_accused || !out.1,
            !(!bundle_epistemically_admissible || !eligible_independent_clusters_ok) || !out.1,
            !(category_code <= 4u8
                || category_code == 6u8
                || category_code == 7u8
                || category_code > 13u8) || !out.1,
            out.0 || !out.1,
        ]
    {
        let pair_cooldown_ok = last_report_signal_ms == 0u64
            || (now_ms >= last_report_signal_ms
                && now_ms - last_report_signal_ms >= REPORT_PAIR_COOLDOWN_MS);
        let category_emits_signal = (category_code >= 1u8 && category_code <= 3u8)
            || category_code == 5u8
            || (category_code >= 8u8 && category_code <= 13u8);
        let civilian_presentable =
            category_code == 5u8 || (category_code >= 8u8 && category_code <= 13u8);
        let emit_signal = category_emits_signal && pair_cooldown_ok;
        let open_tribunal = emit_signal
            && civilian_presentable
            && !has_existing_open_tribunal_for_accused
            && bundle_epistemically_admissible
            && eligible_independent_clusters_ok;
        (emit_signal, open_tribunal)
    }

    /// Reporter Standing Tribunal-Trigger Eligibility Gate (`standing_q16 >= 32_768`).
    #[inline] #[must_use]
    pub fn is_reporter_eligible_for_tribunal_trigger_kernel(
        standing_q16: u32,
    ) -> (eligible: bool)
        requires []
        ensures [
            eligible == (standing_q16 >= MIN_REPORTER_TRIBUNAL_TRIGGER_STANDING_Q16),
        ]
    {
        standing_q16 >= MIN_REPORTER_TRIBUNAL_TRIGGER_STANDING_Q16
    }

    /// 2-Strike False-Reporter Standing Update Kernel:
    /// slashes `21_846` Q16 on exoneration and recovers `10_923` Q16 (capped at `65_536`) on upheld indictment.
    #[inline] #[must_use]
    pub fn update_reporter_standing_on_verdict_kernel(
        current_standing_q16: u32,
        verdict_indicted: bool,
    ) -> (next_standing_q16: u32)
        requires []
        ensures [
            next_standing_q16 <= DEFAULT_REPORTER_STANDING_Q16,
            !verdict_indicted ==> (
                next_standing_q16 <= current_standing_q16
                && (current_standing_q16 <= DEFAULT_REPORTER_STANDING_Q16 ==> (
                    (current_standing_q16 <= FALSE_REPORT_EXONERATION_SLASH_Q16 ==> next_standing_q16 == 0u32)
                    && (current_standing_q16 > FALSE_REPORT_EXONERATION_SLASH_Q16
                        ==> next_standing_q16 == current_standing_q16 - FALSE_REPORT_EXONERATION_SLASH_Q16)
                ))
            ),
            verdict_indicted ==> (
                (current_standing_q16 <= DEFAULT_REPORTER_STANDING_Q16
                    ==> next_standing_q16 >= current_standing_q16)
            ),
        ]
    {
        let base = if current_standing_q16 > DEFAULT_REPORTER_STANDING_Q16 {
            DEFAULT_REPORTER_STANDING_Q16
        } else {
            current_standing_q16
        };
        if verdict_indicted {
            if base + UPHELD_REPORT_INDICTMENT_RECOVERY_Q16 > DEFAULT_REPORTER_STANDING_Q16 {
                DEFAULT_REPORTER_STANDING_Q16
            } else {
                base + UPHELD_REPORT_INDICTMENT_RECOVERY_Q16
            }
        } else if base <= FALSE_REPORT_EXONERATION_SLASH_Q16 {
            0u32
        } else {
            base - FALSE_REPORT_EXONERATION_SLASH_Q16
        }
    }

    /// Two-Phase Tribunal Ballot Progression Gate (`SM-23`):
    /// - Choice codes: `1 = Indict`, `2 = Exonerate`, `3 = Abstain`.
    /// - Genesis (`!has_existing`): choice in `1..=3`, and `next_has_sentence` allowed iff `next_choice == 1`.
    /// - Progression (`has_existing`): strictly rejects duplicate Phase-1 submissions (`!next_has_sentence`),
    ///   rejects overwriting an existing Phase-2 sentence (`prev_has_sentence`), rejects choice mutation,
    ///   and requires `next_committed_ms == prev_committed_ms` so `PHASE2_SENTENCE_TIMEOUT_MS` can never be delayed.
    #[inline] #[must_use]
    pub fn authorize_tribunal_ballot_progression_kernel(
        has_existing: bool,
        prev_choice: u8,
        prev_has_sentence: bool,
        prev_committed_ms: u64,
        next_choice: u8,
        next_has_sentence: bool,
        next_committed_ms: u64,
    ) -> (allowed: bool)
        requires []
        ensures [
            !(next_choice == 0u8 || next_choice > 3u8) || !allowed,
            !(next_has_sentence && next_choice != 1u8) || !allowed,
            !(has_existing && !next_has_sentence) || !allowed,
            !(has_existing && prev_has_sentence) || !allowed,
            !(has_existing && (prev_choice != 1u8 || next_choice != 1u8)) || !allowed,
            !(has_existing && next_committed_ms != prev_committed_ms) || !allowed,
        ]
    {
        let valid_next_choice = next_choice >= 1u8 && next_choice <= 3u8;
        let sentence_choice_ok = !next_has_sentence || next_choice == 1u8;
        if !has_existing {
            valid_next_choice && sentence_choice_ok
        } else {
            prev_choice == 1u8
                && !prev_has_sentence
                && next_choice == 1u8
                && next_has_sentence
                && next_committed_ms == prev_committed_ms
        }
    }

    /// Order-independent Tier-2 (`SocialFreeze` / `Tier3GlobalQuarantine`) `MemberVouched` group eviction
    /// semilattice predicate.
    ///
    /// Evaluates identically regardless of whether `ATTR_GROUP_MEMBER` or `ATTR_INDICTMENT_CERT` arrives first,
    /// while permitting clean post-expiry re-induction (`!is_permanent && member_hlc_ms > max(cert_fact_hlc_ms, verdict_hlc_ms) && member_hlc_ms >= expires_at_ms`).
    #[inline] #[must_use]
    pub fn evaluate_tier2_member_vouched_eviction_kernel(
        is_cert_tombstone: bool,
        accused_matches_member: bool,
        reach_tier_code: u8,
        is_permanent: bool,
        cert_fact_hlc_ms: u64,
        verdict_hlc_ms: u64,
        expires_at_ms: u64,
        member_hlc_ms: u64,
    ) -> (evicted: bool)
        requires []
        ensures [
            (is_cert_tombstone || !accused_matches_member || reach_tier_code < 2u8) ==> !evicted,
            (!is_cert_tombstone && accused_matches_member && reach_tier_code >= 2u8 && is_permanent) ==> evicted,
            (!is_cert_tombstone && accused_matches_member && reach_tier_code >= 2u8
                && (member_hlc_ms <= cert_fact_hlc_ms || member_hlc_ms <= verdict_hlc_ms || member_hlc_ms < expires_at_ms))
                ==> evicted,
            evicted == (
                !is_cert_tombstone
                && accused_matches_member
                && reach_tier_code >= 2u8
                && (is_permanent
                    || member_hlc_ms <= cert_fact_hlc_ms
                    || member_hlc_ms <= verdict_hlc_ms
                    || member_hlc_ms < expires_at_ms)
            ),
        ]
    {
        let cert_hlc_ms = if cert_fact_hlc_ms >= verdict_hlc_ms { cert_fact_hlc_ms } else { verdict_hlc_ms };
        !is_cert_tombstone
            && accused_matches_member
            && reach_tier_code >= 2u8
            && (is_permanent || member_hlc_ms <= cert_hlc_ms || member_hlc_ms < expires_at_ms)
    }

    /// Causal HLC superseding predicate for accepted group inductions (`ATTR_GROUP_MEMBER >= ATTR_GROUP_INDUCTION`),
    /// preventing re-admission of an already-inducted (and subsequently kicked/left/evicted) member.
    #[inline] #[must_use]
    pub fn does_group_member_fact_supersede_induction_kernel(
        is_gm_tombstone: bool,
        gm_hlc_ms: u64,
        gm_hlc_logical: u32,
        ind_hlc_ms: u64,
        ind_hlc_logical: u32,
    ) -> (supersedes: bool)
        requires []
        ensures [
            is_gm_tombstone ==> !supersedes,
            supersedes == (
                !is_gm_tombstone
                && (gm_hlc_ms > ind_hlc_ms || (gm_hlc_ms == ind_hlc_ms && gm_hlc_logical >= ind_hlc_logical))
            ),
        ]
    {
        !is_gm_tombstone
            && (gm_hlc_ms > ind_hlc_ms || (gm_hlc_ms == ind_hlc_ms && gm_hlc_logical >= ind_hlc_logical))
    }

    /// Computes a strictly dominating `(hlc_ms, hlc_logical)` pair for deterministic LWW group-member deactivation
    /// even when the prior `ATTR_GROUP_MEMBER` fact carries a higher HLC than the triggering indictment record.
    #[inline] #[must_use]
    pub fn compute_dominating_deactivation_hlc_kernel(
        existing_gm_hlc_ms: u64,
        existing_gm_hlc_log: u32,
        cause_hlc_ms: u64,
        cause_hlc_log: u32,
    ) -> (dom: (u64, u32))
        requires []
        ensures [
            dom.0 >= existing_gm_hlc_ms,
            dom.0 >= cause_hlc_ms,
            (existing_gm_hlc_ms < u64::MAX || existing_gm_hlc_log < u32::MAX)
                ==> (dom.0 > existing_gm_hlc_ms || (dom.0 == existing_gm_hlc_ms && dom.1 > existing_gm_hlc_log)),
        ]
    {
        let max_ms = if cause_hlc_ms >= existing_gm_hlc_ms { cause_hlc_ms } else { existing_gm_hlc_ms };
        if max_ms < u64::MAX {
            (max_ms + 1u64, cause_hlc_log)
        } else {
            let max_log = if cause_hlc_log >= existing_gm_hlc_log { cause_hlc_log } else { existing_gm_hlc_log };
            let next_log = if max_log < u32::MAX { max_log + 1u32 } else { u32::MAX };
            (u64::MAX, next_log)
        }
    }

    /// Causal `EntangledHlc` 1-hop `RING_FRIENDS` dissolution watermark gate:
    /// preserves all historical `RING_FRIENDS` posts authored at or before the bilateral
    /// friendship dissolution watermark `(post_hlc <= watermark_hlc)`, while strictly excluding
    /// post-dissolution `RING_FRIENDS` posts (`post_hlc > watermark_hlc`) from an unfriended
    /// (`is_edge_dissolved == true`) ex-friend even if transitively echoed by a lagging 3rd peer.
    #[inline] #[must_use]
    pub fn authorize_friends_ring_post_under_dissolution_kernel(
        is_self_author: bool,
        is_group_post: bool,
        is_friends_only_ring: bool,
        is_edge_dissolved: bool,
        has_dissolution_watermark: bool,
        watermark_hlc_ms: u64,
        watermark_hlc_log: u32,
        post_hlc_ms: u64,
        post_hlc_log: u32,
    ) -> (visible: bool)
        requires []
        ensures [
            (is_self_author || is_group_post || !is_friends_only_ring || !is_edge_dissolved || !has_dissolution_watermark)
                ==> visible,
            (post_hlc_ms < watermark_hlc_ms || (post_hlc_ms == watermark_hlc_ms && post_hlc_log <= watermark_hlc_log))
                ==> visible,
            (!is_self_author && !is_group_post && is_friends_only_ring && is_edge_dissolved && has_dissolution_watermark
                && (post_hlc_ms > watermark_hlc_ms || (post_hlc_ms == watermark_hlc_ms && post_hlc_log > watermark_hlc_log)))
                ==> !visible,
        ]
    {
        if is_self_author || is_group_post || !is_friends_only_ring || !is_edge_dissolved || !has_dissolution_watermark {
            true
        } else {
            post_hlc_ms < watermark_hlc_ms
                || (post_hlc_ms == watermark_hlc_ms && post_hlc_log <= watermark_hlc_log)
        }
    }

    /// Causal bilateral `ATTR_FRIENDSHIP_DISSOLUTION` -> `PeerRelation` transition kernel (`SM-22`).
    ///
    /// Evaluates ONLY after `SpacetimeRelStore` HLC semilattice admission and
    /// [`decide_symmetric_friendship_dissolve`] verify that the incoming tuple causally dominates
    /// the pair's prior `friendship_watermark`:
    /// 1. `PEER_REL_BLOCKED` is strictly absorbing under all inbound/outbound friendship capsules.
    /// 2. Non-blocked `incoming_dissolved` transitions deterministically to `PEER_REL_DISSOLVED`.
    /// 3. Non-blocked `!incoming_dissolved && !incoming_request_pending` promotes to `PEER_REL_STANDING`.
    /// 4. Non-blocked `!incoming_dissolved && incoming_request_pending && local_is_target` transitions
    ///    to `PEER_REL_PENDING_INBOUND` (including after a peer unilaterally blocked, unblocked, and
    ///    minted a strictly newer causal re-invite `H_new > H_old`).
    #[inline] #[must_use]
    pub fn decide_friendship_state_relation_transition_kernel(
        current_rel_tag: u8,
        incoming_dissolved: bool,
        incoming_request_pending: bool,
        local_is_target: bool,
        local_is_initiator: bool,
    ) -> (out: (u8, bool))
        requires [
            current_rel_tag <= PEER_REL_BLOCKED,
        ]
        ensures [
            out.0 <= PEER_REL_BLOCKED,
            (current_rel_tag == PEER_REL_BLOCKED) ==> (out.0 == PEER_REL_BLOCKED && out.1 == incoming_dissolved),
            (current_rel_tag != PEER_REL_BLOCKED && incoming_dissolved)
                ==> (out.0 == PEER_REL_DISSOLVED && out.1),
            (current_rel_tag != PEER_REL_BLOCKED && !incoming_dissolved && !incoming_request_pending)
                ==> (out.0 == PEER_REL_STANDING && out.1),
            (current_rel_tag != PEER_REL_BLOCKED && !incoming_dissolved && incoming_request_pending && local_is_target)
                ==> (out.0 == PEER_REL_PENDING_INBOUND && out.1),
        ]
    {
        if current_rel_tag == PEER_REL_BLOCKED {
            (PEER_REL_BLOCKED, incoming_dissolved)
        } else if incoming_dissolved {
            (PEER_REL_DISSOLVED, true)
        } else if !incoming_request_pending {
            (PEER_REL_STANDING, true)
        } else if local_is_target {
            (PEER_REL_PENDING_INBOUND, true)
        } else if local_is_initiator {
            if current_rel_tag == PEER_REL_PENDING_INBOUND || current_rel_tag == PEER_REL_STANDING {
                (current_rel_tag, true)
            } else {
                (PEER_REL_PENDING_OUTBOUND, true)
            }
        } else {
            (current_rel_tag, false)
        }
    }

    /// 3-way causal semilattice reconciliation kernel `(base, live, staged) -> (winner_rel, has_wm, wm_ms, wm_log)`
    /// for deferred `ATTR_SELF_PEER_EDGE` persistence across unlocked async boundaries (`SM-22`).
    ///
    /// Prevents stale background `RecordIngested` snapshots (e.g. `PendingInboundInvite` derived
    /// before a foreground `friend_invite_accept`, `friend_invite_decline`, `friend_remove`,
    /// `account_block`, or `account_unblock`) from clobbering newer live `SelfPeerEdge` transitions,
    /// while permitting a strictly newer causal re-invite (`base_rel_tag == PEER_REL_STANDING &&
    /// staged_wm_strictly_newer`) after unilateral `account_block -> account_unblock -> pair_ticket_connect`.
    #[inline] #[must_use]
    pub fn reconcile_deferred_self_peer_edge_relation_kernel(
        base_rel_tag: u8,
        has_base_wm: bool,
        base_wm_ms: u64,
        base_wm_log: u32,
        live_rel_tag: u8,
        has_live_wm: bool,
        live_wm_ms: u64,
        live_wm_log: u32,
        staged_rel_tag: u8,
        has_staged_wm: bool,
        staged_wm_ms: u64,
        staged_wm_log: u32,
    ) -> (out: (u8, bool, u64, u32))
        requires [
            base_rel_tag <= PEER_REL_BLOCKED,
            live_rel_tag <= PEER_REL_BLOCKED,
            staged_rel_tag <= PEER_REL_BLOCKED,
        ]
        ensures [
            out.0 <= PEER_REL_BLOCKED,
            (out.0 == PEER_REL_BLOCKED) == (live_rel_tag == PEER_REL_BLOCKED),
            (has_live_wm
                && (!has_staged_wm
                    || staged_wm_ms < live_wm_ms
                    || (staged_wm_ms == live_wm_ms && staged_wm_log < live_wm_log)))
                ==> (out.0 == live_rel_tag),
            (live_rel_tag == PEER_REL_STANDING
                && !(has_staged_wm
                    && (!has_live_wm
                        || staged_wm_ms > live_wm_ms
                        || (staged_wm_ms == live_wm_ms && staged_wm_log > live_wm_log))
                    && (staged_rel_tag == PEER_REL_DISSOLVED
                        || (base_rel_tag == PEER_REL_STANDING && staged_rel_tag == PEER_REL_PENDING_INBOUND))))
                ==> (out.0 == PEER_REL_STANDING),
            out.1 == (has_live_wm || has_staged_wm),
            has_live_wm ==> (out.2 > live_wm_ms || (out.2 == live_wm_ms && out.3 >= live_wm_log)),
            has_staged_wm ==> (out.2 > staged_wm_ms || (out.2 == staged_wm_ms && out.3 >= staged_wm_log)),
        ]
    {
        let staged_wm_older = has_live_wm
            && (!has_staged_wm
                || staged_wm_ms < live_wm_ms
                || (staged_wm_ms == live_wm_ms && staged_wm_log < live_wm_log));
        let staged_wm_strictly_newer = has_staged_wm
            && (!has_live_wm
                || staged_wm_ms > live_wm_ms
                || (staged_wm_ms == live_wm_ms && staged_wm_log > live_wm_log));
        let (win_has_wm, win_wm_ms, win_wm_log) = if staged_wm_strictly_newer {
            (true, staged_wm_ms, staged_wm_log)
        } else if has_live_wm {
            (true, live_wm_ms, live_wm_log)
        } else {
            (false, 0u64, 0u32)
        };
        let staged_did_not_touch_rel = staged_rel_tag == base_rel_tag
            && has_staged_wm == has_base_wm
            && (!has_staged_wm || (staged_wm_ms == base_wm_ms && staged_wm_log == base_wm_log));
        let win_rel = if live_rel_tag == PEER_REL_BLOCKED {
            PEER_REL_BLOCKED
        } else if staged_rel_tag == PEER_REL_BLOCKED {
            live_rel_tag
        } else if staged_did_not_touch_rel || staged_wm_older {
            live_rel_tag
        } else if live_rel_tag == PEER_REL_STANDING {
            if staged_rel_tag == PEER_REL_DISSOLVED && staged_wm_strictly_newer {
                PEER_REL_DISSOLVED
            } else if base_rel_tag == PEER_REL_STANDING
                && staged_rel_tag == PEER_REL_PENDING_INBOUND
                && staged_wm_strictly_newer
            {
                PEER_REL_PENDING_INBOUND
            } else {
                PEER_REL_STANDING
            }
        } else if live_rel_tag != base_rel_tag && !staged_wm_strictly_newer {
            if live_rel_tag == PEER_REL_DISSOLVED {
                PEER_REL_DISSOLVED
            } else if staged_rel_tag == PEER_REL_STANDING || staged_rel_tag == PEER_REL_DISSOLVED {
                staged_rel_tag
            } else {
                live_rel_tag
            }
        } else {
            staged_rel_tag
        };
        (win_rel, win_has_wm, win_wm_ms, win_wm_log)
    }

}

#[cfg(verus_keep_ghost)]
verus_ghost_block! {
    pub open spec fn spec_authorize_transitive_post_relay(
        is_public_ring: bool,
        is_foaf_ring: bool,
        is_friends_only_ring: bool,
        is_close_circle_ring: bool,
    ) -> bool {
        (is_public_ring || is_foaf_ring) && !is_friends_only_ring && !is_close_circle_ring
    }

    /// Theorem 17 (Strict 1-Hop Bilateral Confidentiality for `RING_FRIENDS` and `RING_CIRCLE`):
    pub proof fn theorem_friends_and_circle_posts_never_relay_transitively(
        is_public_ring: bool,
        is_foaf_ring: bool,
        is_friends_only_ring: bool,
        is_close_circle_ring: bool,
    )
        ensures
            (is_friends_only_ring || is_close_circle_ring)
                ==> !spec_authorize_transitive_post_relay(is_public_ring, is_foaf_ring, is_friends_only_ring, is_close_circle_ring),
            spec_authorize_transitive_post_relay(
                is_public_ring, is_foaf_ring, is_friends_only_ring, is_close_circle_ring,
            ) == ((is_public_ring || is_foaf_ring) && !is_friends_only_ring && !is_close_circle_ring),
    {}

    pub open spec fn spec_evaluate_unique_target_notification(
        kind: u8,
        is_self_author: bool,
        is_muted_sender: bool,
        is_already_notified: bool,
        is_focused_conversation: bool,
        targets_local_user: bool,
    ) -> bool {
        if is_self_author || is_muted_sender || is_already_notified || kind >= NOTIF_KIND_BROADCAST_POST {
            false
        } else if kind <= NOTIF_KIND_CHAT_REACTION {
            !is_focused_conversation && targets_local_user
        } else {
            targets_local_user
        }
    }

    /// Theorem 21 (Unique-Target Notification Gate Soundness & Completeness):
    pub proof fn theorem_unique_target_notification_gate(
        kind: u8,
        is_self_author: bool,
        is_muted_sender: bool,
        is_already_notified: bool,
        is_focused_conversation: bool,
        targets_local_user: bool,
    )
        ensures ({
            let res = spec_evaluate_unique_target_notification(
                kind, is_self_author, is_muted_sender, is_already_notified, is_focused_conversation, targets_local_user,
            );
            &&& ((is_self_author || is_muted_sender || is_already_notified || kind >= NOTIF_KIND_BROADCAST_POST) ==> !res)
            &&& ((kind == NOTIF_KIND_BROADCAST_POST) ==> !res)
            &&& ((kind <= NOTIF_KIND_CHAT_REACTION && is_focused_conversation) ==> !res)
            &&& ((!is_self_author && !is_muted_sender && !is_already_notified
                && ((kind <= NOTIF_KIND_CHAT_REACTION && !is_focused_conversation && targets_local_user)
                    || (kind > NOTIF_KIND_CHAT_REACTION && kind < NOTIF_KIND_BROADCAST_POST && targets_local_user))) ==> res)
        }),
    {}

    pub open spec fn spec_classify_message_receipt_state(
        msg_ts_ms: u64,
        sent_ts_ms: u64,
        all_peers_received: bool,
        max_received_at_ms: u64,
        all_peers_read: bool,
        max_read_at_ms: u64,
        viewer_read_receipts_enabled: bool,
    ) -> (u8, u64) {
        let sent_floor: u64 = if sent_ts_ms >= msg_ts_ms { sent_ts_ms } else { msg_ts_ms };
        let rx_ts: u64 = if max_received_at_ms > sent_floor { max_received_at_ms } else { sent_floor };
        let rd_ts: u64 = if max_read_at_ms > rx_ts { max_read_at_ms } else { rx_ts };
        if viewer_read_receipts_enabled && all_peers_read {
            (RECEIPT_STATE_READ, rd_ts)
        } else if all_peers_received || all_peers_read {
            (RECEIPT_STATE_RECEIVED, rx_ts)
        } else {
            (RECEIPT_STATE_SENT, sent_floor)
        }
    }

    pub open spec fn spec_should_emit_receipt_advance(
        privacy_enabled: bool,
        prev_up_to_ms: u64,
        candidate_up_to_ms: u64,
    ) -> bool {
        privacy_enabled && candidate_up_to_ms > prev_up_to_ms
    }

    /// Theorem 22 (Cumulative Chat Receipt Classification & Privacy Soundness):
    pub proof fn theorem_chat_receipt_semilattice_and_privacy(
        msg_ts_ms: u64, sent_ts_ms: u64,
        all_peers_received: bool, max_received_at_ms: u64,
        all_peers_read: bool, max_read_at_ms: u64,
        viewer_read_receipts_enabled: bool,
        privacy_enabled: bool, prev_up_to_ms: u64, candidate_up_to_ms: u64,
    )
        ensures
            !privacy_enabled ==> !spec_should_emit_receipt_advance(privacy_enabled, prev_up_to_ms, candidate_up_to_ms),
            ({
                let cls = spec_classify_message_receipt_state(
                    msg_ts_ms, sent_ts_ms, all_peers_received, max_received_at_ms,
                    all_peers_read, max_read_at_ms, viewer_read_receipts_enabled,
                );
                &&& cls.0 <= RECEIPT_STATE_READ
                &&& (!viewer_read_receipts_enabled ==> cls.0 != RECEIPT_STATE_READ)
                &&& cls.1 >= sent_ts_ms
                &&& (sent_ts_ms >= msg_ts_ms ==> cls.1 >= msg_ts_ms)
                &&& ((!all_peers_received && !all_peers_read) ==> cls.0 == RECEIPT_STATE_SENT)
                &&& ((viewer_read_receipts_enabled && all_peers_read) ==> cls.0 == RECEIPT_STATE_READ)
            }),
    {}

    pub open spec fn spec_decide_spacetime_edit_supersede(
        sig_valid: bool,
        author_matches_origin: bool,
        body_within_bounds: bool,
        is_deleted: bool,
        created_ms: u64,
        created_log: u32,
        cur_edit_ms: u64,
        cur_edit_log: u32,
        cur_body_tiebreak: u64,
        in_edit_ms: u64,
        in_edit_log: u32,
        in_body_tiebreak: u64,
    ) -> u8 {
        let auth_ok = sig_valid && author_matches_origin && body_within_bounds && !is_deleted;
        let after_create = (in_edit_ms > created_ms) || (in_edit_ms == created_ms && in_edit_log > created_log);
        let strictly_newer = (in_edit_ms > cur_edit_ms)
            || (in_edit_ms == cur_edit_ms && in_edit_log > cur_edit_log)
            || (in_edit_ms == cur_edit_ms && in_edit_log == cur_edit_log && in_body_tiebreak > cur_body_tiebreak);
        if auth_ok && after_create && strictly_newer { 1u8 } else { 0u8 }
    }

    pub open spec fn spec_decide_spacetime_delete_supersede(
        sig_valid: bool,
        author_matches_origin: bool,
        wall_owner_authorized: bool,
        created_ms: u64,
        created_log: u32,
        cur_del_ms: u64,
        cur_del_log: u32,
        cur_sig_tiebreak: u64,
        in_del_ms: u64,
        in_del_log: u32,
        in_sig_tiebreak: u64,
    ) -> u8 {
        let sovereign_ok = author_matches_origin || wall_owner_authorized;
        let auth_ok = sig_valid && sovereign_ok && in_del_ms > 0u64;
        let after_create = (in_del_ms > created_ms) || (in_del_ms == created_ms && in_del_log > created_log);
        let earlier_tombstone = cur_del_ms == 0u64
            || (in_del_ms < cur_del_ms)
            || (in_del_ms == cur_del_ms && in_del_log < cur_del_log)
            || (in_del_ms == cur_del_ms && in_del_log == cur_del_log && in_sig_tiebreak < cur_sig_tiebreak);
        if auth_ok && after_create && earlier_tombstone { 1u8 } else { 0u8 }
    }

    /// Theorem 24 (Spacetime Semilattice Content-Edit Sovereignty, Idempotence & Deterministic Convergence):
    pub proof fn theorem_spacetime_edit_semilattice_sovereignty_and_convergence(
        sig_a: bool, auth_a: bool, bounds_a: bool, is_deleted: bool,
        sig_b: bool, auth_b: bool, bounds_b: bool,
        created_ms: u64, created_log: u32,
        ms_a: u64, log_a: u32, tb_a: u64,
        ms_b: u64, log_b: u32, tb_b: u64,
    )
        ensures
            (!sig_a || !auth_a || !bounds_a || is_deleted) ==>
                spec_decide_spacetime_edit_supersede(sig_a, auth_a, bounds_a, is_deleted, created_ms, created_log, ms_b, log_b, tb_b, ms_a, log_a, tb_a) == 0u8,
            spec_decide_spacetime_edit_supersede(sig_a, auth_a, bounds_a, is_deleted, created_ms, created_log, ms_a, log_a, tb_a, ms_a, log_a, tb_a) == 0u8,
            ((ms_a < created_ms) || (ms_a == created_ms && log_a <= created_log)) ==>
                spec_decide_spacetime_edit_supersede(sig_a, auth_a, bounds_a, is_deleted, created_ms, created_log, ms_b, log_b, tb_b, ms_a, log_a, tb_a) == 0u8,
            (spec_decide_spacetime_edit_supersede(sig_a, auth_a, bounds_a, is_deleted, created_ms, created_log, ms_b, log_b, tb_b, ms_a, log_a, tb_a) == 1u8) ==>
                (spec_decide_spacetime_edit_supersede(sig_b, auth_b, bounds_b, is_deleted, created_ms, created_log, ms_a, log_a, tb_a, ms_b, log_b, tb_b) == 0u8),
    {}

    /// Theorem 25 (Spacetime Absorbing-Top Dual-Authority Deletion Tombstone Sovereignty & Total-Order Convergence):
    pub proof fn theorem_spacetime_delete_absorbing_top_and_convergence(
        sig_a: bool, auth_a: bool, wall_a: bool, bounds_a: bool,
        sig_b: bool, auth_b: bool, wall_b: bool,
        created_ms: u64, created_log: u32,
        ms_a: u64, log_a: u32, tb_a: u64,
        ms_b: u64, log_b: u32, tb_b: u64,
        cur_edit_ms: u64, cur_edit_log: u32, cur_edit_tb: u64,
        in_edit_ms: u64, in_edit_log: u32, in_edit_tb: u64,
    )
        ensures
            (!sig_a || (!auth_a && !wall_a)) ==>
                spec_decide_spacetime_delete_supersede(sig_a, auth_a, wall_a, created_ms, created_log, ms_b, log_b, tb_b, ms_a, log_a, tb_a) == 0u8,
            (!wall_a && !auth_a) ==>
                spec_decide_spacetime_delete_supersede(sig_a, auth_a, false, created_ms, created_log, ms_b, log_b, tb_b, ms_a, log_a, tb_a) == 0u8,
            spec_decide_spacetime_edit_supersede(sig_a, auth_a, bounds_a, true, created_ms, created_log, cur_edit_ms, cur_edit_log, cur_edit_tb, in_edit_ms, in_edit_log, in_edit_tb) == 0u8,
            (sig_a && (auth_a || wall_a) && ms_a > 0u64 && ((ms_a > created_ms) || (ms_a == created_ms && log_a > created_log))) ==>
                spec_decide_spacetime_delete_supersede(sig_a, auth_a, wall_a, created_ms, created_log, 0u64, 0u32, 0u64, ms_a, log_a, tb_a) == 1u8,
            spec_decide_spacetime_delete_supersede(sig_a, auth_a, wall_a, created_ms, created_log, ms_a, log_a, tb_a, ms_a, log_a, tb_a) == 0u8,
            (spec_decide_spacetime_delete_supersede(sig_a, auth_a, wall_a, created_ms, created_log, ms_b, log_b, tb_b, ms_a, log_a, tb_a) == 1u8) ==>
                (spec_decide_spacetime_delete_supersede(sig_b, auth_b, wall_b, created_ms, created_log, ms_a, log_a, tb_a, ms_b, log_b, tb_b) == 0u8),
            (sig_a && (auth_a || wall_a) && ms_a > 0u64 && ((ms_a > created_ms) || (ms_a == created_ms && log_a > created_log))
                && sig_b && (auth_b || wall_b) && ms_b > 0u64 && ((ms_b > created_ms) || (ms_b == created_ms && log_b > created_log))
                && (ms_a != ms_b || log_a != log_b || tb_a != tb_b)) ==> (
                spec_decide_spacetime_delete_supersede(sig_a, auth_a, wall_a, created_ms, created_log, ms_b, log_b, tb_b, ms_a, log_a, tb_a) == 1u8
                || spec_decide_spacetime_delete_supersede(sig_b, auth_b, wall_b, created_ms, created_log, ms_a, log_a, tb_a, ms_b, log_b, tb_b) == 1u8
            ),
    {}

    pub open spec fn spec_deposit_closeness_impulse_q16(
        current_q16: u64,
        impulse_q16: u64,
        reciprocal: bool,
    ) -> u64 {
        let base: u64 = if current_q16 > 65_536_000_000u64 { 65_536_000_000u64 } else { current_q16 };
        let eff_impulse: u64 = if reciprocal {
            if impulse_q16 > 65_536_000_000u64 { 65_536_000_000u64 } else { impulse_q16 }
        } else {
            let attenuated: u64 = impulse_q16 / 8u64;
            if attenuated > 4_096u64 { 4_096u64 } else { attenuated }
        };
        let room: u64 = (65_536_000_000u64 - base) as u64;
        if eff_impulse >= room { 65_536_000_000u64 } else { (base + eff_impulse) as u64 }
    }

    pub open spec fn spec_is_emergent_close_friend_q16(
        peer_score_q16: u64,
        sum_scores_q16: u64,
        active_friend_count: usize,
    ) -> bool {
        active_friend_count > 0usize && peer_score_q16 > 0u64 && (
            active_friend_count <= 2usize
            || ((peer_score_q16 as u128) * (active_friend_count as u128) >= (sum_scores_q16 as u128))
        )
    }

    pub open spec fn spec_merge_introduction_status(cur: u8, inc: u8) -> u8 {
        if cur >= 2u8 || inc >= 2u8 { 2u8 } else if cur == 1u8 || inc == 1u8 { 1u8 } else { 0u8 }
    }

    /// Theorem 27 (Emergent Closeness Boundedness / Spam Cap & Signed Introduction CRDT Join-Semilattice Laws):
    pub proof fn theorem_closeness_and_introduction_crdt_soundness(
        cur_q16: u64, impulse_q16: u64, sum_q16: u64, n_friends: usize,
        a: u8, b: u8, c: u8,
    )
        ensures
            spec_deposit_closeness_impulse_q16(cur_q16, impulse_q16, true) <= 65_536_000_000u64,
            spec_deposit_closeness_impulse_q16(cur_q16, impulse_q16, false) <= 65_536_000_000u64,
            (cur_q16 <= 65_536_000_000u64) ==> (
                spec_deposit_closeness_impulse_q16(cur_q16, impulse_q16, false) >= cur_q16
                && spec_deposit_closeness_impulse_q16(cur_q16, impulse_q16, false) <= cur_q16 + 4_096u64
            ),
            (n_friends == 0usize || cur_q16 == 0u64) ==> !spec_is_emergent_close_friend_q16(cur_q16, sum_q16, n_friends),
            (1usize <= n_friends && n_friends <= 2usize && cur_q16 > 0u64) ==> spec_is_emergent_close_friend_q16(cur_q16, sum_q16, n_friends),
            (a <= 2u8) ==> spec_merge_introduction_status(a, a) == a,
            spec_merge_introduction_status(a, b) == spec_merge_introduction_status(b, a),
            spec_merge_introduction_status(spec_merge_introduction_status(a, b), c)
                == spec_merge_introduction_status(a, spec_merge_introduction_status(b, c)),
            spec_merge_introduction_status(2u8, a) == 2u8,
            spec_merge_introduction_status(a, 2u8) == 2u8,
    {}

    pub open spec fn spec_authorize_event_peer_sync(
        local_authorized: bool,
        remote_authorized_at_local: bool,
    ) -> bool {
        local_authorized && remote_authorized_at_local
    }

    /// Theorem 33 (Bilateral Event `F_2^64` Sync Symmetry & Uninvited Peer Secrecy):
    pub proof fn theorem_event_bilateral_f2_64_symmetry_and_uninvited_secrecy(
        local_authorized: bool,
        remote_authorized_at_local: bool,
    )
        ensures
            spec_authorize_event_peer_sync(local_authorized, remote_authorized_at_local)
                == spec_authorize_event_peer_sync(remote_authorized_at_local, local_authorized),
            (!local_authorized || !remote_authorized_at_local) ==>
                !spec_authorize_event_peer_sync(local_authorized, remote_authorized_at_local),
            (local_authorized && remote_authorized_at_local) ==>
                spec_authorize_event_peer_sync(local_authorized, remote_authorized_at_local),
    {}

    pub open spec fn spec_rsvp_definite_rank(status: u8) -> u8 {
        if status == RSVP_STATUS_NOT_GOING { 3u8 }
        else if status == RSVP_STATUS_GOING { 2u8 }
        else if status == RSVP_STATUS_MAYBE { 1u8 }
        else { 0u8 }
    }

    pub open spec fn spec_rsvp_lww_supersedes(
        cur_phys_ms: u64, cur_logical: u32, cur_status: u8, cur_sig_tag: u64,
        inc_phys_ms: u64, inc_logical: u32, inc_status: u8, inc_sig_tag: u64,
    ) -> bool {
        let cur_r = spec_rsvp_definite_rank(cur_status);
        let inc_r = spec_rsvp_definite_rank(inc_status);
        inc_phys_ms > cur_phys_ms
            || (inc_phys_ms == cur_phys_ms && inc_logical > cur_logical)
            || (inc_phys_ms == cur_phys_ms && inc_logical == cur_logical && inc_r > cur_r)
            || (inc_phys_ms == cur_phys_ms && inc_logical == cur_logical && inc_r == cur_r && inc_sig_tag > cur_sig_tag)
    }

    /// Theorem 34 (RSVP LWW Strict Total Order, Definite-Status Precedence & CRDT Confluence):
    pub proof fn theorem_rsvp_lww_strict_total_order_confluence(
        p1: u64, l1: u32, s1: u8, t1: u64,
        p2: u64, l2: u32, s2: u8, t2: u64,
        p3: u64, l3: u32, s3: u8, t3: u64,
    )
        requires
            s1 <= RSVP_STATUS_NOT_GOING,
            s2 <= RSVP_STATUS_NOT_GOING,
            s3 <= RSVP_STATUS_NOT_GOING,
        ensures
            (spec_rsvp_lww_supersedes(p1, l1, s1, t1, p1, l1, s1, t1) == false),
            (spec_rsvp_lww_supersedes(p1, l1, s1, t1, p2, l2, s2, t2) ==>
                (spec_rsvp_lww_supersedes(p2, l2, s2, t2, p1, l1, s1, t1) == false)),
            (spec_rsvp_lww_supersedes(p1, l1, s1, t1, p2, l2, s2, t2)
                && spec_rsvp_lww_supersedes(p2, l2, s2, t2, p3, l3, s3, t3)) ==>
                spec_rsvp_lww_supersedes(p1, l1, s1, t1, p3, l3, s3, t3),
            (p1 != p2 || l1 != l2 || s1 != s2 || t1 != t2) ==>
                (spec_rsvp_lww_supersedes(p1, l1, s1, t1, p2, l2, s2, t2)
                    || spec_rsvp_lww_supersedes(p2, l2, s2, t2, p1, l1, s1, t1)),
            spec_rsvp_lww_supersedes(p1, l1, RSVP_STATUS_GOING, t1, p1, l1, RSVP_STATUS_NOT_GOING, t2),
            spec_rsvp_lww_supersedes(p1, l1, RSVP_STATUS_MAYBE, t1, p1, l1, RSVP_STATUS_GOING, t2),
            spec_rsvp_lww_supersedes(p1, l1, RSVP_STATUS_NONE, t1, p1, l1, RSVP_STATUS_MAYBE, t2),
    {}

    pub open spec fn spec_resolve_rsvp_deadline_ms(
        starts_unix_s: u64,
        mode: u8,
        relative_offset_s: u64,
        absolute_unix_s: u64,
    ) -> Option<u64> {
        if mode == RSVP_DEADLINE_MODE_RELATIVE {
            let starts_s = if starts_unix_s > MAX_EVENT_UNIX_S { MAX_EVENT_UNIX_S } else { starts_unix_s };
            let deadline_s = if relative_offset_s >= starts_s { 0u64 } else { (starts_s - relative_offset_s) as u64 };
            Some((deadline_s * 1_000u64) as u64)
        } else if mode == RSVP_DEADLINE_MODE_ABSOLUTE {
            let abs_s = if absolute_unix_s > MAX_EVENT_UNIX_S { MAX_EVENT_UNIX_S } else { absolute_unix_s };
            Some((abs_s * 1_000u64) as u64)
        } else {
            None
        }
    }

    pub open spec fn spec_is_rsvp_transition_allowed(
        is_host: bool,
        event_deleted: bool,
        target_status: u8,
        action_hlc_ms: u64,
        deadline_ms_opt: Option<u64>,
    ) -> bool {
        if is_host || event_deleted {
            false
        } else if target_status == RSVP_STATUS_GOING || target_status == RSVP_STATUS_NOT_GOING {
            true
        } else if target_status == RSVP_STATUS_MAYBE {
            match deadline_ms_opt {
                None => true,
                Some(d) => action_hlc_ms < d,
            }
        } else {
            false
        }
    }

    pub open spec fn spec_effective_rsvp_status(
        is_host: bool,
        raw_status: u8,
        raw_hlc_ms: u64,
        deadline_ms_opt: Option<u64>,
        now_spacetime_ms: u64,
    ) -> u8 {
        if is_host {
            RSVP_STATUS_GOING
        } else if raw_status == RSVP_STATUS_MAYBE {
            match deadline_ms_opt {
                Some(d) => if now_spacetime_ms >= d || raw_hlc_ms >= d { RSVP_STATUS_NOT_GOING } else { RSVP_STATUS_MAYBE },
                None => RSVP_STATUS_MAYBE,
            }
        } else if raw_status <= RSVP_STATUS_NOT_GOING {
            raw_status
        } else {
            RSVP_STATUS_NONE
        }
    }

    pub open spec fn spec_is_event_chat_member(
        event_deleted: bool,
        is_host: bool,
        effective_status: u8,
    ) -> bool {
        !event_deleted && (is_host || effective_status == RSVP_STATUS_GOING || effective_status == RSVP_STATUS_MAYBE)
    }

    /// Theorem 35 (Spacetime Deadline `Maybe -> NotGoing` Collapse, Post-Deadline `Going` Freedom & Relative Shift Coherence):
    pub proof fn theorem_spacetime_deadline_maybe_collapse_and_post_deadline_going_freedom(
        starts_s: u64, delta_s: u64, offset_s: u64, abs_s: u64,
        deadline_ms: u64, raw_hlc_ms: u64, action_hlc_ms: u64, now_ms: u64,
        event_deleted: bool, raw_status: u8,
    )
        ensures
            (now_ms >= deadline_ms || raw_hlc_ms >= deadline_ms) ==> (
                spec_effective_rsvp_status(false, RSVP_STATUS_MAYBE, raw_hlc_ms, Some(deadline_ms), now_ms) == RSVP_STATUS_NOT_GOING
                && !spec_is_event_chat_member(event_deleted, false, spec_effective_rsvp_status(false, RSVP_STATUS_MAYBE, raw_hlc_ms, Some(deadline_ms), now_ms))
            ),
            (now_ms < deadline_ms && raw_hlc_ms < deadline_ms) ==> (
                spec_effective_rsvp_status(false, RSVP_STATUS_MAYBE, raw_hlc_ms, Some(deadline_ms), now_ms) == RSVP_STATUS_MAYBE
                && (!event_deleted ==> spec_is_event_chat_member(event_deleted, false, RSVP_STATUS_MAYBE))
            ),
            spec_is_rsvp_transition_allowed(false, false, RSVP_STATUS_GOING, action_hlc_ms, Some(deadline_ms)),
            spec_is_rsvp_transition_allowed(false, false, RSVP_STATUS_NOT_GOING, action_hlc_ms, Some(deadline_ms)),
            (action_hlc_ms >= deadline_ms) ==> !spec_is_rsvp_transition_allowed(false, false, RSVP_STATUS_MAYBE, action_hlc_ms, Some(deadline_ms)),
            spec_effective_rsvp_status(true, raw_status, raw_hlc_ms, Some(deadline_ms), now_ms) == RSVP_STATUS_GOING,
            !spec_is_rsvp_transition_allowed(true, event_deleted, raw_status, action_hlc_ms, Some(deadline_ms)),
            (starts_s <= MAX_EVENT_UNIX_S && delta_s <= MAX_EVENT_UNIX_S - starts_s && offset_s <= starts_s) ==> (
                spec_resolve_rsvp_deadline_ms(starts_s, RSVP_DEADLINE_MODE_RELATIVE, offset_s, abs_s)
                    == Some((((starts_s - offset_s) as u64) * 1_000u64) as u64)
                && spec_resolve_rsvp_deadline_ms((starts_s + delta_s) as u64, RSVP_DEADLINE_MODE_RELATIVE, offset_s, abs_s)
                    == Some((((starts_s - offset_s) as u64) * 1_000u64 + (delta_s * 1_000u64)) as u64)
            ),
    {}

    pub open spec fn spec_event_chat_title_tap_step(current_header_state: u8) -> (u8, u8) {
        if current_header_state == 0u8 { (1u8, 0u8) } else { (0u8, 1u8) }
    }

    /// Theorem 36 (Broadcast Suppression, Chat-Focused Suppression & Event Chat Header Two-Tap Cycle):
    pub proof fn theorem_rsvp_notification_suppression_and_header_two_tap_cycle(
        kind: u8,
        is_self_author: bool,
        is_muted_sender: bool,
        is_already_notified: bool,
        is_focused_conversation: bool,
        targets_local_user: bool,
    )
        ensures
            (spec_evaluate_unique_target_notification(
                NOTIF_KIND_BROADCAST_POST, is_self_author, is_muted_sender,
                is_already_notified, is_focused_conversation, targets_local_user,
            ) == false),
            ((kind <= NOTIF_KIND_CHAT_REACTION && is_focused_conversation) ==>
                spec_evaluate_unique_target_notification(
                    kind, is_self_author, is_muted_sender,
                    is_already_notified, is_focused_conversation, targets_local_user,
                ) == false),
            ((kind >= NOTIF_KIND_EVENT_INVITE && kind <= NOTIF_KIND_NEW_FRIEND
                && !is_self_author && !is_muted_sender && !is_already_notified && targets_local_user) ==>
                spec_evaluate_unique_target_notification(
                    kind, is_self_author, is_muted_sender,
                    is_already_notified, is_focused_conversation, targets_local_user,
                ) == true),
            ({
                let step1 = spec_event_chat_title_tap_step(0u8);
                let step2 = spec_event_chat_title_tap_step(step1.0);
                &&& step1.0 == 1u8
                &&& step1.1 == 0u8
                &&& step2.0 == 0u8
                &&& step2.1 == 1u8
            }),
    {}

    pub open spec fn spec_validate_gathering_schedule(
        starts_unix_s: u64,
        has_end: bool,
        ends_unix_s: u64,
        rsvp_deadline_mode: u8,
        rsvp_deadline_value: u64,
        now_unix_s: u64,
    ) -> u8 {
        if starts_unix_s < now_unix_s {
            GATHERING_SCHEDULE_ERR_START_IN_PAST
        } else if starts_unix_s > MAX_EVENT_UNIX_S {
            GATHERING_SCHEDULE_ERR_START_TOO_FAR
        } else if has_end && ends_unix_s < starts_unix_s {
            GATHERING_SCHEDULE_ERR_END_BEFORE_START
        } else if has_end && ends_unix_s > MAX_EVENT_UNIX_S {
            GATHERING_SCHEDULE_ERR_START_TOO_FAR
        } else if rsvp_deadline_mode > RSVP_DEADLINE_MODE_ABSOLUTE {
            GATHERING_SCHEDULE_ERR_INVALID_DEADLINE_MODE
        } else if rsvp_deadline_mode == RSVP_DEADLINE_MODE_RELATIVE {
            if rsvp_deadline_value == 0u64 {
                GATHERING_SCHEDULE_ERR_DEADLINE_MISSING
            } else if rsvp_deadline_value > starts_unix_s || starts_unix_s - rsvp_deadline_value < now_unix_s {
                GATHERING_SCHEDULE_ERR_DEADLINE_IN_PAST
            } else {
                GATHERING_SCHEDULE_OK
            }
        } else if rsvp_deadline_mode == RSVP_DEADLINE_MODE_ABSOLUTE {
            if rsvp_deadline_value == 0u64 && now_unix_s > 0u64 {
                GATHERING_SCHEDULE_ERR_DEADLINE_MISSING
            } else if rsvp_deadline_value < now_unix_s {
                GATHERING_SCHEDULE_ERR_DEADLINE_IN_PAST
            } else if rsvp_deadline_value > starts_unix_s {
                GATHERING_SCHEDULE_ERR_DEADLINE_AFTER_START
            } else {
                GATHERING_SCHEDULE_OK
            }
        } else {
            GATHERING_SCHEDULE_OK
        }
    }

    /// Theorem 36b (Gathering Schedule Validation Guarantees Valid Bounded Resolved RSVP Deadline):
    pub proof fn theorem_gathering_schedule_validation_and_deadline_bounds(
        starts_unix_s: u64,
        has_end: bool,
        ends_unix_s: u64,
        rsvp_deadline_mode: u8,
        rsvp_deadline_value: u64,
        now_unix_s: u64,
    )
        ensures
            (spec_validate_gathering_schedule(
                starts_unix_s, has_end, ends_unix_s, rsvp_deadline_mode, rsvp_deadline_value, now_unix_s,
            ) == GATHERING_SCHEDULE_OK) ==> (
                starts_unix_s >= now_unix_s
                && starts_unix_s <= MAX_EVENT_UNIX_S
                && (!has_end || (ends_unix_s >= starts_unix_s && ends_unix_s <= MAX_EVENT_UNIX_S))
                && match spec_resolve_rsvp_deadline_ms(
                    starts_unix_s, rsvp_deadline_mode, rsvp_deadline_value, rsvp_deadline_value,
                ) {
                    None => rsvp_deadline_mode == RSVP_DEADLINE_MODE_NONE,
                    Some(d_ms) => rsvp_deadline_mode != RSVP_DEADLINE_MODE_NONE
                        && d_ms >= now_unix_s * 1_000u64
                        && d_ms <= starts_unix_s * 1_000u64,
                }
            ),
    {}

    pub open spec fn spec_gathering_stack_tier(is_deleted: bool, is_host: bool, effective_rsvp: u8) -> u8 {
        if is_deleted { 2u8 } else if !is_host && effective_rsvp == RSVP_STATUS_NOT_GOING { 1u8 } else { 0u8 }
    }

    pub open spec fn spec_can_invite_to_gathering(is_host: bool, is_delegated_inviter: bool) -> bool {
        is_host || is_delegated_inviter
    }

    pub open spec fn spec_authorize_gathering_update(
        actor_is_host: bool,
        actor_is_delegated_inviter: bool,
        host_unchanged: bool,
        host_fields_unchanged: bool,
        permissions_unchanged: bool,
        invitees_monotonic: bool,
    ) -> bool {
        if !host_unchanged {
            false
        } else if actor_is_host {
            true
        } else {
            actor_is_delegated_inviter && host_fields_unchanged && permissions_unchanged && invitees_monotonic
        }
    }

    /// Theorem 42 (Delegated Event Invite Least-Privilege Authorization & Declined-Event Bottom-of-Stack Ordering):
    pub proof fn theorem_gathering_delegated_invite_and_bottom_sort(
        is_deleted: bool,
        is_host: bool,
        is_delegated_inviter: bool,
        effective_rsvp: u8,
        host_unchanged: bool,
        host_fields_unchanged: bool,
        permissions_unchanged: bool,
        invitees_monotonic: bool,
    )
        ensures
            (!is_deleted && (is_host || effective_rsvp != RSVP_STATUS_NOT_GOING)) ==>
                spec_gathering_stack_tier(is_deleted, is_host, effective_rsvp) == 0u8,
            (!is_deleted && !is_host && effective_rsvp == RSVP_STATUS_NOT_GOING) ==>
                spec_gathering_stack_tier(is_deleted, is_host, effective_rsvp) == 1u8,
            is_deleted ==> spec_gathering_stack_tier(is_deleted, is_host, effective_rsvp) == 2u8,
            spec_gathering_stack_tier(false, true, RSVP_STATUS_GOING) < spec_gathering_stack_tier(false, false, RSVP_STATUS_NOT_GOING),
            spec_gathering_stack_tier(false, false, RSVP_STATUS_NOT_GOING) < spec_gathering_stack_tier(true, false, RSVP_STATUS_GOING),
            spec_can_invite_to_gathering(true, is_delegated_inviter),
            spec_gathering_stack_tier(false, true, effective_rsvp) == 0u8,
            spec_can_invite_to_gathering(false, true),
            (spec_authorize_gathering_update(false, true, host_unchanged, host_fields_unchanged, permissions_unchanged, invitees_monotonic)
                <==> (host_unchanged && host_fields_unchanged && permissions_unchanged && invitees_monotonic)),
            !spec_can_invite_to_gathering(false, false),
            !spec_authorize_gathering_update(false, false, host_unchanged, host_fields_unchanged, permissions_unchanged, invitees_monotonic),
    {}

    pub open spec fn spec_decide_symmetric_friendship_dissolve(
        author_is_pair_member: bool,
        target_is_other_pair_member: bool,
        has_prior_state: bool,
        prior_hlc_ms: u64,
        prior_hlc_logical: u32,
        incoming_hlc_ms: u64,
        incoming_hlc_logical: u32,
        incoming_dissolved: bool,
    ) -> (bool, bool) {
        if !author_is_pair_member || !target_is_other_pair_member {
            (false, false)
        } else if has_prior_state && (incoming_hlc_ms < prior_hlc_ms || (incoming_hlc_ms == prior_hlc_ms && incoming_hlc_logical < prior_hlc_logical)) {
            (false, false)
        } else {
            (true, incoming_dissolved)
        }
    }

    /// Proves non-member forgery rejection, stale HLC rejection, and symmetric dissolve/re-pair convergence.
    pub proof fn theorem_symmetric_friendship_dissolve_soundness(
        author_is_pair_member: bool,
        target_is_other_pair_member: bool,
        has_prior_state: bool,
        prior_hlc_ms: u64,
        prior_hlc_logical: u32,
        incoming_hlc_ms: u64,
        incoming_hlc_logical: u32,
        incoming_dissolved: bool,
    )
        ensures ({
            let res = spec_decide_symmetric_friendship_dissolve(
                author_is_pair_member, target_is_other_pair_member, has_prior_state,
                prior_hlc_ms, prior_hlc_logical, incoming_hlc_ms, incoming_hlc_logical, incoming_dissolved,
            );
            &&& ((!author_is_pair_member || !target_is_other_pair_member) ==> !res.0)
            &&& ((has_prior_state && (incoming_hlc_ms < prior_hlc_ms || (incoming_hlc_ms == prior_hlc_ms && incoming_hlc_logical < prior_hlc_logical))) ==> !res.0)
            &&& ((author_is_pair_member && target_is_other_pair_member
                && (!has_prior_state || incoming_hlc_ms > prior_hlc_ms || (incoming_hlc_ms == prior_hlc_ms && incoming_hlc_logical >= prior_hlc_logical)))
                ==> (res.0 && res.1 == incoming_dissolved))
        }),
    {}

    pub open spec fn spec_authorize_content_tombstone(
        surface_kind: u8,
        author_matches: u8,
        dual_owner_matches: u8,
    ) -> u8 {
        let dual_allowed = (surface_kind == CONTENT_SURFACE_WALL_NOTE || surface_kind == CONTENT_SURFACE_EVENT_ANCHOR)
            && dual_owner_matches != 0u8;
        if author_matches != 0u8 || dual_allowed { 1u8 } else { 0u8 }
    }

    pub open spec fn spec_decide_live_vs_tombstone_sovereignty(
        existing_is_tombstone: bool,
        incoming_is_tombstone: bool,
        tombstone_authorized: u8,
    ) -> u8 {
        if existing_is_tombstone == incoming_is_tombstone {
            2u8
        } else if !existing_is_tombstone && incoming_is_tombstone {
            if tombstone_authorized != 0u8 { 1u8 } else { 0u8 }
        } else if tombstone_authorized == 0u8 {
            1u8
        } else {
            0u8
        }
    }

    pub open spec fn spec_join_live_and_tombstone(
        first_is_tombstone: bool,
        second_is_tombstone: bool,
        tombstone_authorized: u8,
    ) -> bool {
        if spec_decide_live_vs_tombstone_sovereignty(first_is_tombstone, second_is_tombstone, tombstone_authorized) == 1u8 {
            second_is_tombstone
        } else {
            first_is_tombstone
        }
    }

    /// Proves chat/feed deletion is strictly author-only and wall/event anchor deletion permits dual owners.
    pub proof fn theorem_chat_delete_strictly_author_only(
        surface_kind: u8,
        author_matches: u8,
        dual_owner_matches: u8,
    )
        ensures
            surface_kind == CONTENT_SURFACE_CHAT ==> (spec_authorize_content_tombstone(surface_kind, author_matches, dual_owner_matches) == 1u8 <==> author_matches != 0u8),
            surface_kind == CONTENT_SURFACE_FEED_OR_COMMENT ==> (spec_authorize_content_tombstone(surface_kind, author_matches, dual_owner_matches) == 1u8 <==> author_matches != 0u8),
            (surface_kind == CONTENT_SURFACE_WALL_NOTE || surface_kind == CONTENT_SURFACE_EVENT_ANCHOR) ==> (
                spec_authorize_content_tombstone(surface_kind, author_matches, dual_owner_matches) == 1u8 <==> (author_matches != 0u8 || dual_owner_matches != 0u8)
            ),
    {}

    /// Proves commutative sovereignty between Live content and Tombstones.
    pub proof fn theorem_unauthorized_tombstone_cannot_dominate_live(tombstone_authorized: u8)
        ensures
            (tombstone_authorized == 0u8) ==> (
                spec_decide_live_vs_tombstone_sovereignty(false, true, tombstone_authorized) == 0u8
                && spec_decide_live_vs_tombstone_sovereignty(true, false, tombstone_authorized) == 1u8
                && !spec_join_live_and_tombstone(false, true, tombstone_authorized)
                && !spec_join_live_and_tombstone(true, false, tombstone_authorized)
                && spec_join_live_and_tombstone(false, true, tombstone_authorized) == spec_join_live_and_tombstone(true, false, tombstone_authorized)
            ),
            (tombstone_authorized == 1u8) ==> (
                spec_decide_live_vs_tombstone_sovereignty(false, true, tombstone_authorized) == 1u8
                && spec_decide_live_vs_tombstone_sovereignty(true, false, tombstone_authorized) == 0u8
                && spec_join_live_and_tombstone(false, true, tombstone_authorized)
                && spec_join_live_and_tombstone(true, false, tombstone_authorized)
                && spec_join_live_and_tombstone(false, true, tombstone_authorized) == spec_join_live_and_tombstone(true, false, tombstone_authorized)
            ),
    {}

    pub open spec fn spec_hlc_wm_le(ms1: u64, log1: u32, ms2: u64, log2: u32) -> bool {
        ms1 < ms2 || (ms1 == ms2 && log1 <= log2)
    }

    pub open spec fn spec_hlc_wm_lt(ms1: u64, log1: u32, ms2: u64, log2: u32) -> bool {
        (ms1 < ms2 && ms1 <= RECEIPT_WM_MAX_MS && (ms1 < RECEIPT_WM_MAX_MS || log1 < RECEIPT_WM_MAX_LOGICAL))
            || (ms1 == ms2 && ms1 <= RECEIPT_WM_MAX_MS && log1 < log2 && log1 < RECEIPT_WM_MAX_LOGICAL)
    }

    pub open spec fn spec_opt_hlc_wm_le(h1: bool, ms1: u64, log1: u32, h2: bool, ms2: u64, log2: u32) -> bool {
        !h1 || (h2 && spec_hlc_wm_le(ms1, log1, ms2, log2))
    }

    pub open spec fn spec_opt_hlc_wm_lt(h1: bool, ms1: u64, log1: u32, h2: bool, ms2: u64, log2: u32) -> bool {
        (!h1 && h2) || (h1 && h2 && spec_hlc_wm_lt(ms1, log1, ms2, log2))
    }

    /// Proves unconditional monotonicity, overflow-freedom, and strict monotonicity of `pack_receipt_watermark_scalar_kernel`.
    pub proof fn theorem_receipt_watermark_scalar_strict_monotonicity(
        dm1: u64, dl1: u32, hr1: bool, rm1: u64, rl1: u32,
        dm2: u64, dl2: u32, hr2: bool, rm2: u64, rl2: u32,
    )
        ensures
            spec_pack_receipt_watermark_scalar(dm1, dl1, hr1, rm1, rl1) <= 0x7FFF_FFFF_FFFF_FFFFnat,
            (spec_hlc_wm_le(dm1, dl1, dm2, dl2) && spec_opt_hlc_wm_le(hr1, rm1, rl1, hr2, rm2, rl2)) ==>
                spec_pack_receipt_watermark_scalar(dm1, dl1, hr1, rm1, rl1) <= spec_pack_receipt_watermark_scalar(dm2, dl2, hr2, rm2, rl2),
            (spec_hlc_wm_lt(dm1, dl1, dm2, dl2) && spec_opt_hlc_wm_le(hr1, rm1, rl1, hr2, rm2, rl2)) ==>
                spec_pack_receipt_watermark_scalar(dm1, dl1, hr1, rm1, rl1) < spec_pack_receipt_watermark_scalar(dm2, dl2, hr2, rm2, rl2),
            (spec_hlc_wm_le(dm1, dl1, dm2, dl2) && spec_opt_hlc_wm_lt(hr1, rm1, rl1, hr2, rm2, rl2)) ==>
                spec_pack_receipt_watermark_scalar(dm1, dl1, hr1, rm1, rl1) < spec_pack_receipt_watermark_scalar(dm2, dl2, hr2, rm2, rl2),
            (dm1 <= RECEIPT_WM_MAX_MS) ==>
                spec_pack_receipt_watermark_scalar(dm1, 0u32, hr1, rm1, rl1) < spec_pack_receipt_watermark_scalar(dm1, 1u32, hr1, rm1, rl1),
    {}

    pub open spec fn spec_is_reporter_eligible_for_tribunal_trigger(standing_q16: u32) -> bool {
        standing_q16 >= MIN_REPORTER_TRIBUNAL_TRIGGER_STANDING_Q16
    }

    pub open spec fn spec_update_reporter_standing_on_verdict(
        current_standing_q16: u32,
        verdict_indicted: bool,
    ) -> u32 {
        let base: u32 = if current_standing_q16 > DEFAULT_REPORTER_STANDING_Q16 {
            DEFAULT_REPORTER_STANDING_Q16
        } else {
            current_standing_q16
        };
        if verdict_indicted {
            if (base as nat) + (UPHELD_REPORT_INDICTMENT_RECOVERY_Q16 as nat)
                > (DEFAULT_REPORTER_STANDING_Q16 as nat)
            {
                DEFAULT_REPORTER_STANDING_Q16
            } else {
                (base + UPHELD_REPORT_INDICTMENT_RECOVERY_Q16) as u32
            }
        } else if base <= FALSE_REPORT_EXONERATION_SLASH_Q16 {
            0u32
        } else {
            (base - FALSE_REPORT_EXONERATION_SLASH_Q16) as u32
        }
    }

    /// Proves 2-strike false-reporter burnout:
    /// - A good-standing reporter (`65_536`) remains eligible after 1 honest mistake (`43_690 >= 32_768`),
    /// - A 2nd consecutive false-report exoneration drops standing to `21_844 < 32_768`, burning out
    ///   tribunal-triggering power until rehabilitated by upheld indictments.
    pub proof fn theorem_false_reporter_two_strike_burnout(s: u32)
        ensures
            spec_is_reporter_eligible_for_tribunal_trigger(DEFAULT_REPORTER_STANDING_Q16),
            ({
                let s1 = spec_update_reporter_standing_on_verdict(DEFAULT_REPORTER_STANDING_Q16, false);
                let s2 = spec_update_reporter_standing_on_verdict(s1, false);
                let s3 = spec_update_reporter_standing_on_verdict(s2, false);
                s1 == 43_690u32
                    && spec_is_reporter_eligible_for_tribunal_trigger(s1)
                    && s2 == 21_844u32
                    && !spec_is_reporter_eligible_for_tribunal_trigger(s2)
                    && s3 == 0u32
                    && !spec_is_reporter_eligible_for_tribunal_trigger(s3)
            }),
            spec_update_reporter_standing_on_verdict(s, false) <= s,
            spec_update_reporter_standing_on_verdict(s, true) <= DEFAULT_REPORTER_STANDING_Q16,
    {}

    pub open spec fn spec_authorize_tribunal_ballot_progression(
        has_existing: bool,
        prev_choice: u8,
        prev_has_sentence: bool,
        prev_committed_ms: u64,
        next_choice: u8,
        next_has_sentence: bool,
        next_committed_ms: u64,
    ) -> bool {
        let valid_next_choice = next_choice >= 1u8 && next_choice <= 3u8;
        let sentence_choice_ok = !next_has_sentence || next_choice == 1u8;
        if !has_existing {
            valid_next_choice && sentence_choice_ok
        } else {
            prev_choice == 1u8
                && !prev_has_sentence
                && next_choice == 1u8
                && next_has_sentence
                && next_committed_ms == prev_committed_ms
        }
    }

    /// Proves that once any Phase-1 ballot exists, duplicate Phase-1 re-submissions (including
    /// timestamp-refresh delay attacks), Phase-2 overwrites, and timestamp mutations are impossible.
    pub proof fn theorem_tribunal_ballot_immutable_phase1_and_write_once_phase2(
        prev_choice: u8,
        prev_has_sentence: bool,
        prev_ms: u64,
        next_choice: u8,
        next_has_sentence: bool,
        next_ms: u64,
    )
        ensures
            !spec_authorize_tribunal_ballot_progression(true, prev_choice, prev_has_sentence, prev_ms, next_choice, false, next_ms),
            !spec_authorize_tribunal_ballot_progression(true, prev_choice, true, prev_ms, next_choice, next_has_sentence, next_ms),
            !(next_ms == prev_ms) ==> !spec_authorize_tribunal_ballot_progression(true, prev_choice, prev_has_sentence, prev_ms, next_choice, next_has_sentence, next_ms),
            spec_authorize_tribunal_ballot_progression(true, 1u8, false, prev_ms, 1u8, true, prev_ms),
    {}

    pub open spec fn spec_tier2_member_vouched_active(
        gm_active: bool,
        is_member_vouched_group: bool,
        is_cert_tombstone: bool,
        accused_matches_member: bool,
        reach_tier_code: u8,
        is_permanent: bool,
        cert_fact_hlc_ms: u64,
        verdict_hlc_ms: u64,
        expires_at_ms: u64,
        member_hlc_ms: u64,
    ) -> bool {
        let evicted = !is_cert_tombstone
            && accused_matches_member
            && reach_tier_code >= 2u8
            && (is_permanent
                || member_hlc_ms <= cert_fact_hlc_ms
                || member_hlc_ms <= verdict_hlc_ms
                || member_hlc_ms < expires_at_ms);
        gm_active && (!is_member_vouched_group || !evicted)
    }

    /// Proves that `MemberVouched` Tier-2 eviction projection is arrival-order invariant (join-semilattice
    /// commutative across `(GroupMember, IndictmentCert)` ingestion orders), preserves `InviteOnly` groups,
    /// and permits clean post-expiry re-induction.
    pub proof fn theorem_tier2_member_vouched_eviction_semilattice_dominance(
        cert_fact_hlc_ms: u64,
        verdict_hlc_ms: u64,
        expires_at_ms: u64,
        member_hlc_ms: u64,
    )
        ensures
            (member_hlc_ms <= verdict_hlc_ms || member_hlc_ms < expires_at_ms)
                ==> !spec_tier2_member_vouched_active(
                    true, true, false, true, 2u8, false, cert_fact_hlc_ms, verdict_hlc_ms, expires_at_ms, member_hlc_ms,
                ),
            spec_tier2_member_vouched_active(
                true, false, false, true, 2u8, true, cert_fact_hlc_ms, verdict_hlc_ms, expires_at_ms, member_hlc_ms,
            ),
            (member_hlc_ms > cert_fact_hlc_ms && member_hlc_ms > verdict_hlc_ms && member_hlc_ms >= expires_at_ms)
                ==> spec_tier2_member_vouched_active(
                    true, true, false, true, 2u8, false, cert_fact_hlc_ms, verdict_hlc_ms, expires_at_ms, member_hlc_ms,
                ),
    {}
}

#[cfg(all(test, not(verus_keep_ghost)))]
mod tests {
    use super::*;

    #[test]
    fn s3_social_and_tribunal_kernels_runtime_contracts() {
        assert!(!authorize_media_label_projection_kernel(true, true, false, 5));
        assert!(authorize_media_label_projection_kernel(true, false, true, 0));
        assert!(authorize_media_label_projection_kernel(false, true, true, 0));
        assert!(!authorize_media_label_projection_kernel(false, false, true, 1));
        assert!(authorize_media_label_projection_kernel(false, false, true, 2));

        assert!(!authorize_safety_report_cooldown_bypass_kernel(0));
        assert!(authorize_safety_report_cooldown_bypass_kernel(1));
        assert!(authorize_safety_report_cooldown_bypass_kernel(2));
        assert!(!authorize_safety_report_cooldown_bypass_kernel(3));

        assert!(authorize_tribunal_panel_expansion_kernel(0, 1, 7, 15, true));
        assert!(authorize_tribunal_panel_expansion_kernel(1, 2, 15, 23, true));
        assert!(authorize_tribunal_panel_expansion_kernel(0, 2, 7, 23, true));
        assert!(!authorize_tribunal_panel_expansion_kernel(0, 1, 7, 15, false));
        assert!(!authorize_tribunal_panel_expansion_kernel(2, 3, 23, 31, true));
        assert!(!authorize_tribunal_panel_expansion_kernel(1, 1, 15, 15, true));

        assert!(authorize_indictment_enforcement_path_kernel(1, 2, false, false));
        assert!(!authorize_indictment_enforcement_path_kernel(1, 1, true, true));
        assert!(!authorize_indictment_enforcement_path_kernel(3, 3, true, true));
        assert!(authorize_indictment_enforcement_path_kernel(11, 0, true, true));
        assert!(!authorize_indictment_enforcement_path_kernel(11, 0, true, false));

        assert_eq!(
            authorize_pair_report_submission_and_tribunal_open_kernel(11, 200_000_000, 10_000, false, true, true),
            (true, true)
        );
        assert_eq!(
            authorize_pair_report_submission_and_tribunal_open_kernel(11, 100_000, 10_000, false, true, true),
            (false, false)
        );
        assert_eq!(
            authorize_pair_report_submission_and_tribunal_open_kernel(1, 200_000_000, 0, false, true, true),
            (true, false)
        );

        let s1 = update_reporter_standing_on_verdict_kernel(DEFAULT_REPORTER_STANDING_Q16, false);
        assert!(is_reporter_eligible_for_tribunal_trigger_kernel(s1));
        let s2 = update_reporter_standing_on_verdict_kernel(s1, false);
        assert!(!is_reporter_eligible_for_tribunal_trigger_kernel(s2));
        let s_rec1 = update_reporter_standing_on_verdict_kernel(s2, true);
        assert!(!is_reporter_eligible_for_tribunal_trigger_kernel(s_rec1));
        let s_rec2 = update_reporter_standing_on_verdict_kernel(s_rec1, true);
        assert!(is_reporter_eligible_for_tribunal_trigger_kernel(s_rec2));

        assert!(authorize_tribunal_ballot_progression_kernel(false, 0, false, 0, 1, false, 100));
        assert!(!authorize_tribunal_ballot_progression_kernel(true, 1, false, 100, 1, false, 200));
        assert!(!authorize_tribunal_ballot_progression_kernel(true, 1, false, 100, 1, true, 200));
        assert!(authorize_tribunal_ballot_progression_kernel(true, 1, false, 100, 1, true, 100));
        assert!(!authorize_tribunal_ballot_progression_kernel(true, 1, true, 100, 1, true, 100));

        assert!(evaluate_tier2_member_vouched_eviction_kernel(false, true, 2, false, 10_000, 10_000, 70_000, 6_000));
        assert!(!evaluate_tier2_member_vouched_eviction_kernel(false, true, 1, true, 10_000, 10_000, 70_000, 6_000));
        assert!(!evaluate_tier2_member_vouched_eviction_kernel(false, true, 2, false, 10_000, 10_000, 70_000, 75_000));
        assert!(does_group_member_fact_supersede_induction_kernel(false, 6_000, 0, 5_500, 9));
        assert!(!does_group_member_fact_supersede_induction_kernel(false, 6_000, 0, 6_000, 1));
        assert_eq!(compute_dominating_deactivation_hlc_kernel(9_000, 2, 5_000, 0), (9_001, 0));
        assert!(authorize_friends_ring_post_under_dissolution_kernel(false, false, true, true, true, 5_000, 2, 5_000, 2));
        assert!(!authorize_friends_ring_post_under_dissolution_kernel(false, false, true, true, true, 5_000, 2, 5_000, 3));
        assert!(authorize_friends_ring_post_under_dissolution_kernel(false, false, false, true, true, 5_000, 2, 9_000, 0));
        assert!(authorize_friends_ring_post_under_dissolution_kernel(false, false, true, false, true, 5_000, 2, 9_000, 0));

        // Unilateral block -> unblock -> fresh re-invite (`H_new > H_old`) transitions `Standing` -> `PendingInboundInvite`.
        assert_eq!(
            decide_friendship_state_relation_transition_kernel(PEER_REL_STANDING, false, true, true, false),
            (PEER_REL_PENDING_INBOUND, true)
        );
        assert_eq!(
            decide_friendship_state_relation_transition_kernel(PEER_REL_NONE, false, true, true, false),
            (PEER_REL_PENDING_INBOUND, true)
        );
        assert_eq!(
            decide_friendship_state_relation_transition_kernel(PEER_REL_BLOCKED, false, false, true, false),
            (PEER_REL_BLOCKED, false)
        );
        assert_eq!(
            reconcile_deferred_self_peer_edge_relation_kernel(
                PEER_REL_STANDING, true, 1_000, 1,
                PEER_REL_STANDING, true, 1_000, 1,
                PEER_REL_PENDING_INBOUND, true, 2_000, 0,
            ),
            (PEER_REL_PENDING_INBOUND, true, 2_000, 0)
        );
        // Once accepted (`live` watermark >= `staged` watermark), stale deferred re-invite still cannot clobber `Standing`.
        assert_eq!(
            reconcile_deferred_self_peer_edge_relation_kernel(
                PEER_REL_STANDING, true, 1_000, 1,
                PEER_REL_STANDING, true, 2_000, 0,
                PEER_REL_PENDING_INBOUND, true, 2_000, 0,
            ),
            (PEER_REL_STANDING, true, 2_000, 0)
        );
        // Stale deferred `PendingInboundInvite` after concurrent `friend_invite_accept` -> `Standing` MUST preserve `Standing`.
        assert_eq!(
            reconcile_deferred_self_peer_edge_relation_kernel(
                PEER_REL_NONE, false, 0, 0,
                PEER_REL_STANDING, true, 1_000, 2,
                PEER_REL_PENDING_INBOUND, true, 1_000, 1,
            ),
            (PEER_REL_STANDING, true, 1_000, 2)
        );
        assert_eq!(
            reconcile_deferred_self_peer_edge_relation_kernel(
                PEER_REL_NONE, false, 0, 0,
                PEER_REL_STANDING, false, 0, 0,
                PEER_REL_PENDING_INBOUND, true, 1_000, 1,
            ),
            (PEER_REL_STANDING, true, 1_000, 1)
        );
        // Newer dissolution watermark cleanly dissolves active `Standing` friendship.
        assert_eq!(
            reconcile_deferred_self_peer_edge_relation_kernel(
                PEER_REL_STANDING, true, 1_000, 2,
                PEER_REL_STANDING, true, 1_000, 2,
                PEER_REL_DISSOLVED, true, 2_000, 0,
            ),
            (PEER_REL_DISSOLVED, true, 2_000, 0)
        );
        // Block/unblock sovereignty under deferred writes.
        assert_eq!(
            reconcile_deferred_self_peer_edge_relation_kernel(
                PEER_REL_NONE, false, 0, 0,
                PEER_REL_BLOCKED, false, 0, 0,
                PEER_REL_STANDING, true, 1_000, 2,
            ),
            (PEER_REL_BLOCKED, true, 1_000, 2)
        );
        assert_eq!(
            reconcile_deferred_self_peer_edge_relation_kernel(
                PEER_REL_BLOCKED, false, 0, 0,
                PEER_REL_NONE, false, 0, 0,
                PEER_REL_BLOCKED, true, 1_000, 1,
            ),
            (PEER_REL_NONE, true, 1_000, 1)
        );
    }
}
