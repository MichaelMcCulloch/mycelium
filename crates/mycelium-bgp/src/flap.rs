// SPDX-License-Identifier: AGPL-3.0-or-later
//! Dual-Timescale `Q16.16` Mobility-Coalesced Route Flap Damper backed by [`VerifiedFlapDamper`].

use mycelium_crypto::{PeerId, substrate_for_suite};
use serde::{Deserialize, Serialize};

use crate::error::BgpError;
use crate::verified_bgp::{
    FLAP_KIND_ATTR_CHANGE, FLAP_KIND_UNFLAGGED_MOBILITY, FLAP_KIND_VERIFIED_HANDOFF,
    FLAP_KIND_WITHDRAWAL, VerifiedFlapDamper,
};

pub use crate::verified_bgp::{
    FLAP_DECAY_TICK_MS, FLAP_DECAY_TICK_SECS, K_FAST_5S_Q32, K_SLOW_5S_Q32,
    MAX_FLAPS_BEFORE_SUPPRESSION, MOBILITY_COALESCE_WINDOW_MS, PENALTY_ATTR_FAST,
    PENALTY_ATTR_SLOW, PENALTY_CEILING, PENALTY_HANDOFF_FAST, PENALTY_HANDOFF_SLOW,
    PENALTY_UNFLAGGED_COALESCE_FAST, PENALTY_UNFLAGGED_COALESCE_SLOW, PENALTY_WITHDRAWAL_FAST,
    PENALTY_WITHDRAWAL_SLOW, Q16_SCALE, REUSE_FLOOR, SUPPRESS_FAST_CUTOFF, SUPPRESS_SLOW_CUTOFF,
    decay_5s_step,
};

/// Domain-separated application context for [`MobilityHandoffCert`] signatures.
pub const MOBILITY_HANDOFF_APP_CTX: &[u8] = b"mycelium-v1-bgp-mobility-handoff";

/// Default maximum timestamp skew accepted for [`MobilityHandoffCert`] (`30_000 ms`).
pub const DEFAULT_HANDOFF_CERT_MAX_SKEW_MS: u64 = 30_000;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct MobilityHandoffBody {
    suite_id: u8,
    peer_id: PeerId,
    seq: u64,
    timestamp_ms: u64,
    new_endpoint_hash: [u8; 32],
}

/// Signed `MOBILITY_HANDOFF` certificate issued by an authenticated roaming peer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobilityHandoffCert {
    pub suite_id: u8,
    pub peer_id: PeerId,
    pub seq: u64,
    pub timestamp_ms: u64,
    pub new_endpoint_hash: [u8; 32],
    #[serde(with = "serde_bytes")]
    pub peer_vk: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub signature: Vec<u8>,
}

impl MobilityHandoffCert {
    fn canonical_body_bytes(&self) -> Result<Vec<u8>, BgpError> {
        let body = MobilityHandoffBody {
            suite_id: self.suite_id,
            peer_id: self.peer_id,
            seq: self.seq,
            timestamp_ms: self.timestamp_ms,
            new_endpoint_hash: self.new_endpoint_hash,
        };
        let mut out = Vec::new();
        ciborium::ser::into_writer(&body, &mut out).map_err(|e| BgpError::Cbor(e.to_string()))?;
        Ok(out)
    }

    /// Sign a new [`MobilityHandoffCert`] for a roaming peer.
    pub fn sign_new(
        suite_id: u8,
        peer_id: PeerId,
        seq: u64,
        timestamp_ms: u64,
        new_endpoint_hash: [u8; 32],
        peer_vk: Vec<u8>,
        peer_sk: &[u8],
    ) -> Result<Self, BgpError> {
        if PeerId::from_device_vk(&peer_vk) != peer_id {
            return Err(BgpError::InvalidMobilityHandoffCert(
                "peer_vk does not derive peer_id",
            ));
        }
        let mut cert = Self {
            suite_id,
            peer_id,
            seq,
            timestamp_ms,
            new_endpoint_hash,
            peer_vk,
            signature: Vec::new(),
        };
        let body = cert.canonical_body_bytes()?;
        let sub = substrate_for_suite(suite_id)?;
        cert.signature = sub.sig_sign(peer_sk, &body, MOBILITY_HANDOFF_APP_CTX)?;
        Ok(cert)
    }

    /// Verify peer identity binding, timestamp skew, and Layer-0 composite signature.
    pub fn verify(
        &self,
        expected_peer: PeerId,
        now_ms: u64,
        max_skew_ms: u64,
    ) -> Result<(), BgpError> {
        if self.peer_id != expected_peer {
            return Err(BgpError::InvalidMobilityHandoffCert("peer_id mismatch"));
        }
        if PeerId::from_device_vk(&self.peer_vk) != expected_peer {
            return Err(BgpError::InvalidMobilityHandoffCert(
                "peer_vk does not derive expected peer_id",
            ));
        }
        if now_ms.abs_diff(self.timestamp_ms) > max_skew_ms {
            return Err(BgpError::InvalidMobilityHandoffCert(
                "handoff timestamp skew exceeded",
            ));
        }
        let body = self.canonical_body_bytes()?;
        let sub = substrate_for_suite(self.suite_id)?;
        if !sub.sig_verify(&self.peer_vk, &body, &self.signature, MOBILITY_HANDOFF_APP_CTX) {
            return Err(BgpError::InvalidMobilityHandoffCert(
                "MobilityHandoffCert composite signature invalid",
            ));
        }
        Ok(())
    }
}

/// Flap event classification processed by [`FlapDamper`].
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum FlapEventKind {
    Withdrawal,
    AttributeChange,
    UnflaggedMobilityUpdate,
    VerifiedMobilityHandoff,
}

#[derive(Serialize)]
struct FlapDamperSer {
    p_fast: u32,
    p_slow: u32,
    suppressed: bool,
    last_coalesce_start_ms: Option<u64>,
    last_decay_ms: Option<u64>,
}

#[derive(Deserialize)]
struct FlapDamperDe {
    p_fast: u32,
    p_slow: u32,
    suppressed: bool,
    last_coalesce_start_ms: Option<u64>,
    last_decay_ms: Option<u64>,
}

/// Dual-timescale `Q16.16` mobility-coalesced route flap damper wrapping [`VerifiedFlapDamper`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FlapDamper {
    inner: VerifiedFlapDamper,
}

impl Serialize for FlapDamper {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        FlapDamperSer {
            p_fast: self.p_fast(),
            p_slow: self.p_slow(),
            suppressed: self.is_suppressed(),
            last_coalesce_start_ms: self.last_coalesce_start_ms(),
            last_decay_ms: self.last_decay_ms(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for FlapDamper {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = FlapDamperDe::deserialize(deserializer)?;
        Ok(Self::from_parts_sanitized(
            raw.p_fast,
            raw.p_slow,
            raw.suppressed,
            raw.last_coalesce_start_ms,
            raw.last_decay_ms,
        ))
    }
}

impl Default for FlapDamper {
    fn default() -> Self {
        Self::new()
    }
}

impl FlapDamper {
    /// Construct a fresh undamped [`FlapDamper`] with zero penalty registers.
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: VerifiedFlapDamper::new(),
        }
    }

    /// Construct a [`FlapDamper`] from raw registers while clamping to [`PENALTY_CEILING`]
    /// and enforcing hysteresis suppression bounds (`< REUSE_FLOOR ==> !suppressed`).
    #[must_use]
    pub fn from_parts_sanitized(
        p_fast: u32,
        p_slow: u32,
        suppressed: bool,
        last_coalesce_start_ms: Option<u64>,
        last_decay_ms: Option<u64>,
    ) -> Self {
        let (has_c, c_ms) = match last_coalesce_start_ms {
            Some(ts) => (true, ts),
            None => (false, 0),
        };
        let (has_d, d_ms) = match last_decay_ms {
            Some(ts) => (true, ts),
            None => (false, 0),
        };
        Self {
            inner: VerifiedFlapDamper::from_parts_sanitized(
                p_fast, p_slow, suppressed, has_c, c_ms, has_d, d_ms,
            ),
        }
    }

    /// Read-only view of the underlying single-AST [`VerifiedFlapDamper`].
    #[must_use]
    pub const fn verified_inner(&self) -> &VerifiedFlapDamper {
        &self.inner
    }

    /// Fast-timescale `Q16.16` penalty register (`<= PENALTY_CEILING`).
    #[must_use]
    pub fn p_fast(&self) -> u32 {
        self.inner.p_fast()
    }

    /// Slow-timescale `Q16.16` penalty register (`<= PENALTY_CEILING`).
    #[must_use]
    pub fn p_slow(&self) -> u32 {
        self.inner.p_slow()
    }

    /// Returns `true` iff this route is currently flap-suppressed.
    #[must_use]
    pub fn is_suppressed(&self) -> bool {
        self.inner.is_suppressed()
    }

    /// Start timestamp of the active mobility coalescing window, if any.
    #[must_use]
    pub fn last_coalesce_start_ms(&self) -> Option<u64> {
        self.inner.last_coalesce_start_ms()
    }

    /// Timestamp of the last 5-second decay tick applied to this damper, if any.
    #[must_use]
    pub fn last_decay_ms(&self) -> Option<u64> {
        self.inner.last_decay_ms()
    }

    /// Returns `true` when both penalty registers have decayed to zero (`!suppressed`).
    #[must_use]
    pub fn is_quiescent(&self) -> bool {
        self.inner.is_quiescent()
    }

    /// Return the combined `Q16.16` penalty (`p_fast + p_slow`).
    #[must_use]
    pub fn combined_penalty(&self) -> u64 {
        self.inner.combined_penalty()
    }

    /// Advance exponential decay by `ticks_5s` 5-second intervals and apply hysteresis reuse floor.
    pub fn decay_ticks(&mut self, ticks_5s: u64) {
        let _ = self.inner.decay_ticks(ticks_5s);
    }

    /// Advance wall-clock/monotonic time in milliseconds, decaying any whole 5-second ticks.
    pub fn advance_time_ms(&mut self, now_ms: u64) {
        let _ = self.inner.advance_time_ms(now_ms);
    }

    /// Record a scalar flap event at `now_ms`, advancing decay first and coalescing mobility updates.
    pub fn record_event(&mut self, now_ms: u64, kind: FlapEventKind) {
        let kind_code = match kind {
            FlapEventKind::Withdrawal => FLAP_KIND_WITHDRAWAL,
            FlapEventKind::AttributeChange => FLAP_KIND_ATTR_CHANGE,
            FlapEventKind::UnflaggedMobilityUpdate => FLAP_KIND_UNFLAGGED_MOBILITY,
            FlapEventKind::VerifiedMobilityHandoff => FLAP_KIND_VERIFIED_HANDOFF,
        };
        let _ = self.inner.record_event(now_ms, kind_code);
    }

    /// Record a mobility path update from `expected_peer` at `now_ms`.
    pub fn record_mobility_update(
        &mut self,
        expected_peer: PeerId,
        now_ms: u64,
        handoff_cert: Option<&MobilityHandoffCert>,
    ) -> Result<(), BgpError> {
        match handoff_cert {
            Some(cert) => {
                if let Err(err) =
                    cert.verify(expected_peer, now_ms, DEFAULT_HANDOFF_CERT_MAX_SKEW_MS)
                {
                    self.record_event(now_ms, FlapEventKind::UnflaggedMobilityUpdate);
                    return Err(err);
                }
                self.record_event(now_ms, FlapEventKind::VerifiedMobilityHandoff);
                Ok(())
            }
            None => {
                self.record_event(now_ms, FlapEventKind::UnflaggedMobilityUpdate);
                Ok(())
            }
        }
    }
}
