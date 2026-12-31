// SPDX-License-Identifier: AGPL-3.0-or-later
//! `RendezvousCommit`-gated Birthday probing (`<= 40 pkt/s`, `< 30 s` STUN

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use mycelium_crypto::{PeerId, substrate_for_suite};
use mycelium_wire::{
    FrameType, ReplayWindow65536, TransportSessionKeys, decode_stealth_envelope,
    encode_stealth_envelope,
};
use rand::RngExt;
use rand::rngs::SysRng;
use rand_core::{CryptoRng, UnwrapErr};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::error::NatError;
use crate::stun::NatMappingBehavior;
use crate::verified_nat;

/// Maximum allowed age of STUN reflexive timestamps in `RendezvousCommit` (`< 30` s).
pub const MAX_STUN_AGE_SECS: u64 = verified_nat::MAX_STUN_AGE_SECS;

/// Minimum inter-probe spacing enforcing the enterprise IDS `<= 40 pkt/s` ceiling (`25` ms).
pub const MIN_PROBE_SPACING_MS: u64 = verified_nat::MIN_PROBE_SPACING_MS;

/// Rate-pacing window duration in milliseconds (`1,000` ms).
pub const RATE_WINDOW_MS: u64 = verified_nat::RATE_WINDOW_MS;

/// Maximum probes permitted within any `1,000` ms window (`40`).
pub const MAX_PROBES_PER_WINDOW: u64 = verified_nat::MAX_PROBES_PER_WINDOW;

/// Minimum ephemeral/target port sampled for Birthday probing (RFC 6335 non-system ports).
pub const BIRTHDAY_MIN_PORT: u16 = 1_024;

/// Maximum ephemeral/target port sampled for Birthday probing.
pub const BIRTHDAY_MAX_PORT: u16 = 65_535;

/// Enterprise-safe Birthday probing socket count (`K = 128`).
pub const ENTERPRISE_K_SOCKETS: usize = verified_nat::ENTERPRISE_K_SOCKETS as usize;

/// Enterprise-safe Birthday probing packet count (`M = 128`, `3.2 s` at `40 pkt/s`).
pub const ENTERPRISE_M_PROBES: usize = verified_nat::ENTERPRISE_M_PROBES as usize;

/// Home network Birthday probing socket count (`K = 256`).
pub const HOME_K_SOCKETS: usize = verified_nat::HOME_K_SOCKETS as usize;

/// Home network Birthday probing packet count (`M = 256`).
pub const HOME_M_PROBES: usize = verified_nat::HOME_M_PROBES as usize;

/// Domain-separation context for primary `RendezvousCommit` signatures.
pub const RENDEZVOUS_COMMIT_APP_CTX: &[u8] = b"mycelium-v1-rendezvous-commit";

/// Domain-separation context for `RendezvousCommit` counter-signatures.
pub const RENDEZVOUS_COUNTER_SIG_APP_CTX: &[u8] = b"mycelium-v1-rendezvous-countersig";

/// Birthday probing network profile.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum BirthdayProfile {
    EnterpriseSafe,
    HomeAggressive,
}

impl BirthdayProfile {
    /// Number of ephemeral UDP sockets `K` opened by the Hard-NAT peer.
    #[must_use]
    pub const fn k_sockets(self) -> usize {
        match self {
            Self::EnterpriseSafe => ENTERPRISE_K_SOCKETS,
            Self::HomeAggressive => HOME_K_SOCKETS,
        }
    }
    /// Number of uniformly sampled target port probes `M` sent per round.
    #[must_use]
    pub const fn m_probes(self) -> usize {
        match self {
            Self::EnterpriseSafe => ENTERPRISE_M_PROBES,
            Self::HomeAggressive => HOME_M_PROBES,
        }
    }
    /// Minimum inter-probe spacing in milliseconds (`>= 25` ms).
    #[must_use]
    pub const fn min_spacing_ms(self) -> u64 { MIN_PROBE_SPACING_MS }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct RendezvousCommitBody {
    suite_id: u8,
    initiator_peer_id: PeerId,
    responder_peer_id: PeerId,
    signer_peer_id: PeerId,
    reflexive_addr: SocketAddr,
    stun_timestamp_unix_s: u64,
    nat_behavior: NatMappingBehavior,
    nonce_16b: [u8; 16],
}

/// Dual-signed CBOR `RendezvousCommit` ticket gating Birthday probing against
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RendezvousCommit {
    pub suite_id: u8,
    pub initiator_peer_id: PeerId,
    pub responder_peer_id: PeerId,
    pub signer_peer_id: PeerId,
    pub reflexive_addr: SocketAddr,
    pub stun_timestamp_unix_s: u64,
    pub nat_behavior: NatMappingBehavior,
    pub nonce_16b: [u8; 16],
    #[serde(with = "serde_bytes")]
    pub signer_vk: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub signature: Vec<u8>,
    pub counter_suite_id: u8,
    #[serde(with = "serde_bytes")]
    pub counter_signer_vk: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub counter_signature: Vec<u8>,
}

/// Counter-signed local + remote `RendezvousCommit` pair required before
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RendezvousCommitPair {
    pub local: RendezvousCommit,
    pub remote: RendezvousCommit,
}

impl RendezvousCommit {
    fn canonical_body_bytes(&self) -> Result<Vec<u8>, NatError> {
        let body = RendezvousCommitBody { suite_id: self.suite_id, initiator_peer_id: self.initiator_peer_id,
            responder_peer_id: self.responder_peer_id, signer_peer_id: self.signer_peer_id,
            reflexive_addr: self.reflexive_addr, stun_timestamp_unix_s: self.stun_timestamp_unix_s,
            nat_behavior: self.nat_behavior, nonce_16b: self.nonce_16b, };
        let mut out = Vec::new();
        ciborium::ser::into_writer(&body, &mut out).map_err(|e| NatError::Cbor(e.to_string()))?;
        Ok(out)
    }
    fn counter_sign_transcript(&self) -> Result<Vec<u8>, NatError> {
        let body = self.canonical_body_bytes()?;
        let mut transcript = Vec::with_capacity(body.len() + self.signature.len());
        transcript.extend_from_slice(&body);
        transcript.extend_from_slice(&self.signature);
        Ok(transcript)
    }
    /// Create and sign a new `RendezvousCommit` ticket (awaiting counter-signature).
    #[allow(clippy::too_many_arguments)]
    pub fn sign_new(
        suite_id: u8,
        initiator_peer_id: PeerId,
        responder_peer_id: PeerId,
        signer_peer_id: PeerId,
        reflexive_addr: SocketAddr,
        stun_timestamp_unix_s: u64,
        nat_behavior: NatMappingBehavior,
        nonce_16b: [u8; 16],
        signer_vk: Vec<u8>,
        signer_sk: &[u8],
    ) -> Result<Self, NatError> {
        if initiator_peer_id == responder_peer_id {
            return Err(NatError::InvalidRendezvousCommit(
                "initiator and responder PeerId must differ",
            ));
        }
        if signer_peer_id != initiator_peer_id && signer_peer_id != responder_peer_id {
            return Err(NatError::RendezvousCommitPeerMismatch);
        }
        if PeerId::from_device_vk(&signer_vk) != signer_peer_id {
            return Err(NatError::RendezvousCommitPeerMismatch);
        }
        let mut ticket = Self {
            suite_id,
            initiator_peer_id,
            responder_peer_id,
            signer_peer_id,
            reflexive_addr,
            stun_timestamp_unix_s,
            nat_behavior,
            nonce_16b,
            signer_vk,
            signature: Vec::new(), counter_suite_id: suite_id, counter_signer_vk: Vec::new(),
            counter_signature: Vec::new(),
        };
        let body_bytes = ticket.canonical_body_bytes()?;
        let sub = substrate_for_suite(suite_id)?;
        ticket.signature = sub.sig_sign(signer_sk, &body_bytes, RENDEZVOUS_COMMIT_APP_CTX)?;
        Ok(ticket)
    }
    /// Counter-sign this `RendezvousCommit` after verifying its primary signature.
    pub fn counter_sign(&mut self, counter_suite_id: u8, counter_signer_vk: Vec<u8>,
        counter_signer_sk: &[u8]) -> Result<(), NatError> {
        let body_bytes = self.canonical_body_bytes()?;
        let primary_sub = substrate_for_suite(self.suite_id)?;
        if !primary_sub.sig_verify(&self.signer_vk, &body_bytes, &self.signature, RENDEZVOUS_COMMIT_APP_CTX) {
            return Err(NatError::RendezvousCommitSignatureInvalid);
        }
        let transcript = self.counter_sign_transcript()?;
        let counter_sub = substrate_for_suite(counter_suite_id)?;
        let csig = counter_sub.sig_sign(counter_signer_sk, &transcript, RENDEZVOUS_COUNTER_SIG_APP_CTX)?;
        self.counter_suite_id = counter_suite_id;
        self.counter_signer_vk = counter_signer_vk;
        self.counter_signature = csig;
        Ok(())
    }
    /// Encode this ticket into canonical CBOR bytes.
    pub fn to_cbor(&self) -> Result<Vec<u8>, NatError> {
        let mut out = Vec::new();
        ciborium::ser::into_writer(self, &mut out).map_err(|e| NatError::Cbor(e.to_string()))?;
        Ok(out)
    }
    /// Decode a `RendezvousCommit` ticket from CBOR bytes.
    pub fn from_cbor(bytes: &[u8]) -> Result<Self, NatError> {
        ciborium::de::from_reader(bytes).map_err(|e| NatError::Cbor(e.to_string()))
    }
    /// Verify primary signature, counter-signature, peer binding, and `< 30 s`
    pub fn verify(&self, expected_signer: PeerId, expected_counterparty: PeerId,
        trusted_introducer_vk: Option<&[u8]>, now_unix_s: u64) -> Result<(), NatError> {
        if self.initiator_peer_id == self.responder_peer_id {
            return Err(NatError::InvalidRendezvousCommit(
                "initiator and responder PeerId must differ",
            ));
        }
        if self.signer_peer_id != expected_signer { return Err(NatError::RendezvousCommitPeerMismatch); }
        let pair_matches = (self.initiator_peer_id == expected_signer
            && self.responder_peer_id == expected_counterparty)
            || (self.initiator_peer_id == expected_counterparty && self.responder_peer_id == expected_signer);
        if !pair_matches { return Err(NatError::RendezvousCommitPeerMismatch); }
        if PeerId::from_device_vk(&self.signer_vk) != expected_signer {
            return Err(NatError::RendezvousCommitPeerMismatch);
        }
        if self.stun_timestamp_unix_s > now_unix_s {
            return Err(NatError::InvalidRendezvousCommit(
                "STUN timestamp is in the future",
            ));
        }
        let age_secs = now_unix_s - self.stun_timestamp_unix_s;
        if !verified_nat::exec_ticket_valid_and_fresh(true, true, true, self.stun_timestamp_unix_s, now_unix_s) {
            return Err(NatError::RendezvousCommitStale { age_secs, max_secs: MAX_STUN_AGE_SECS });
        }
        let body_bytes = self.canonical_body_bytes()?;
        let primary_sub = substrate_for_suite(self.suite_id)?;
        if !primary_sub.sig_verify(&self.signer_vk, &body_bytes, &self.signature, RENDEZVOUS_COMMIT_APP_CTX) {
            return Err(NatError::RendezvousCommitSignatureInvalid);
        }
        if self.counter_signer_vk.is_empty() || self.counter_signature.is_empty() {
            return Err(NatError::RendezvousCommitSignatureInvalid);
        }
        let is_counterparty = PeerId::from_device_vk(&self.counter_signer_vk)
            == expected_counterparty && self.counter_signer_vk != self.signer_vk;
        let is_introducer = trusted_introducer_vk.is_some_and(|vk| bool::from(vk.ct_eq(&self.counter_signer_vk)));
        if !is_counterparty && !is_introducer { return Err(NatError::RendezvousCommitPeerMismatch); }
        let transcript = self.counter_sign_transcript()?;
        let counter_sub = substrate_for_suite(self.counter_suite_id)?;
        let counter_ok = counter_sub.sig_verify(
            &self.counter_signer_vk,
            &transcript,
            &self.counter_signature,
            RENDEZVOUS_COUNTER_SIG_APP_CTX,
        );
        if !verified_nat::exec_ticket_valid_and_fresh(
            true,
            counter_ok,
            true,
            self.stun_timestamp_unix_s,
            now_unix_s,
        ) {
            return Err(NatError::RendezvousCommitSignatureInvalid);
        }
        Ok(())
    }
}

/// Validate a complete [`RendezvousCommitPair`] before enabling Birthday probing.
pub fn validate_commit_pair(pair: &RendezvousCommitPair, expected_local: PeerId, expected_remote: PeerId,
    trusted_introducer_vk: Option<&[u8]>, now_unix_s: u64) -> Result<(), NatError> {
    if expected_local == expected_remote {
        return Err(NatError::InvalidRendezvousCommit(
            "local and remote PeerId must differ",
        ));
    }
    if pair.local.initiator_peer_id != pair.remote.initiator_peer_id
        || pair.local.responder_peer_id != pair.remote.responder_peer_id
    {
        return Err(NatError::RendezvousCommitPeerMismatch);
    }
    pair.local.verify(expected_local, expected_remote, trusted_introducer_vk, now_unix_s)?;
    pair.remote.verify(expected_remote, expected_local, trusted_introducer_vk, now_unix_s)?;
    Ok(())
}

/// Enterprise IDS rate-pacer enforcing `>= 25 ms` inter-probe spacing and
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct BirthdayPacer {
    has_sent: bool,
    last_sent_ms: u64,
    window_start_ms: u64,
    probes_in_window: u64,
}

impl Default for BirthdayPacer {
    fn default() -> Self { Self::new() }
}

impl BirthdayPacer {
    /// Initialize a fresh rate pacer with `0` probes emitted.
    #[must_use]
    pub const fn new() -> Self {
        Self { has_sent: false, last_sent_ms: 0, window_start_ms: 0, probes_in_window: 0 }
    }
    /// Number of probes emitted inside the active `1,000 ms` window.
    #[must_use]
    pub const fn probes_in_window(&self) -> u64 { self.probes_in_window }
    /// Earliest millisecond timestamp at which the next probe is permitted.
    #[must_use]
    pub const fn next_allowed_ms(&self) -> u64 {
        if !self.has_sent {
            0
        } else {
            let spacing_floor = self.last_sent_ms.saturating_add(MIN_PROBE_SPACING_MS);
            if self.probes_in_window >= MAX_PROBES_PER_WINDOW {
                let window_floor = self.window_start_ms.saturating_add(RATE_WINDOW_MS);
                if window_floor > spacing_floor {
                    window_floor
                } else { spacing_floor }
            } else { spacing_floor }
        }
    }
    /// Attempt to admit one probe at monotonic timestamp `now_ms`.
    pub fn try_emit_at_ms(&mut self, now_ms: u64) -> bool {
        let (allowed, has_sent, last_sent_ms, window_start_ms, probes_in_window) =
            verified_nat::pacer_try_emit_probe(
                self.has_sent,
                self.last_sent_ms,
                self.window_start_ms,
                self.probes_in_window,
                now_ms,
            );
        self.has_sent = has_sent;
        self.last_sent_ms = last_sent_ms;
        self.window_start_ms = window_start_ms;
        self.probes_in_window = probes_in_window;
        allowed
    }
    /// Sleep asynchronously until the next valid pacing slot relative to `epoch`,
    /// never sleeping past `deadline`.
    ///
    /// Returns `true` when a probe slot is admitted before `deadline`, or `false`
    /// once `deadline` has been reached or exceeded.
    pub async fn wait_slot(&mut self, epoch: Instant, deadline: Instant) -> bool {
        loop {
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            let now_ms = now.saturating_duration_since(epoch).as_millis() as u64;
            if self.try_emit_at_ms(now_ms) {
                return true;
            }
            let target_ms = self.next_allowed_ms();
            let desired_wait = Duration::from_millis(target_ms.saturating_sub(now_ms).max(1));
            let remaining = deadline.saturating_duration_since(now);
            let clamped_wait = desired_wait.min(remaining);
            if clamped_wait.is_zero() {
                return false;
            }
            tokio::time::sleep(clamped_wait).await;
        }
    }

    /// Drive rate-paced (`<= 40/s`, `>= 25` ms) AND budget-gated (`Φ = remaining_probe_budget <= 256`)
    /// probe admission directly over [`verified_nat::VerifiedBirthdayProberMachine`], returning
    /// the allocated monotonic AEAD `pkt_counter` or `None` when `Φ == 0`, counter is exhausted,
    /// or `deadline` is reached.
    pub async fn wait_verified_machine_slot(
        machine: &mut verified_nat::VerifiedBirthdayProberMachine,
        epoch: Instant,
        deadline: Instant,
    ) -> Option<u64> {
        loop {
            if machine.remaining_probe_budget() == 0 || machine.next_pkt_counter().is_none() {
                return None;
            }
            let now = Instant::now();
            if now >= deadline {
                return None;
            }
            let now_ms = now.saturating_duration_since(epoch).as_millis() as u64;
            if let Some(pkt_ctr) = machine.try_emit_probe(now_ms) {
                return Some(pkt_ctr);
            }
            if machine.remaining_probe_budget() == 0 || machine.next_pkt_counter().is_none() {
                return None;
            }
            let target_ms = machine.next_allowed_ms();
            let desired_wait = Duration::from_millis(target_ms.saturating_sub(now_ms).max(1));
            let remaining = deadline.saturating_duration_since(now);
            let clamped_wait = desired_wait.min(remaining);
            if clamped_wait.is_zero() {
                return None;
            }
            tokio::time::sleep(clamped_wait).await;
        }
    }
}

/// Authenticated payload carried inside `mycelium_wire::FrameType::PathProbe` (`0x04`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BirthdayProbePayload {
    pub sender_peer_id: PeerId,
    pub commit_nonce_16b: [u8; 16],
    pub probe_seq: u32,
    pub is_ack: bool,
}

impl BirthdayProbePayload {
    /// Encode to CBOR bytes.
    pub fn to_cbor(&self) -> Result<Vec<u8>, NatError> {
        let mut out = Vec::new();
        ciborium::ser::into_writer(self, &mut out).map_err(|e| NatError::Cbor(e.to_string()))?;
        Ok(out)
    }
    /// Decode from CBOR bytes.
    pub fn from_cbor(bytes: &[u8]) -> Result<Self, NatError> {
        ciborium::de::from_reader(bytes).map_err(|e| NatError::Cbor(e.to_string()))
    }
}

/// Sample `count` uniformly distributed UDP ports in `1024..=65535`.
#[must_use]
pub fn sample_uniform_target_ports<R: CryptoRng + ?Sized>(count: usize, rng: &mut R) -> Vec<u16> {
    let mut ports = Vec::with_capacity(count);
    for _ in 0..count {
        ports.push(rng.random_range(BIRTHDAY_MIN_PORT..=BIRTHDAY_MAX_PORT));
    }
    ports
}

/// Result of a successfully completed `RendezvousCommit`-gated Birthday round.
#[derive(Debug)]
pub struct BirthdayPunchSuccess {
    pub local_socket: Arc<UdpSocket>,
    pub remote_addr: SocketAddr,
    pub probes_sent: usize,
}

/// RAII guard aborting all spawned Birthday receiver tasks on drop so any early `?`
/// return or future cancellation immediately aborts every task and drops its socket handle.
struct AbortTasksGuard(Vec<JoinHandle<()>>);

impl Drop for AbortTasksGuard {
    fn drop(&mut self) {
        for handle in &self.0 {
            handle.abort();
        }
    }
}

/// `RendezvousCommit`-gated Birthday Prober backed directly by
/// [`verified_nat::VerifiedBirthdayProberMachine`] (`Φ = remaining_probe_budget <= 256`,
/// `<= 40 pkt/s`, budget minted solely by [`verified_nat::MutualRendezvousCommitWitness`]
/// within the `< 30` s STUN window, and monotonic AEAD packet counter allocation).
#[derive(Clone, Debug)]
pub struct BirthdayProber {
    machine: verified_nat::VerifiedBirthdayProberMachine,
}

impl Default for BirthdayProber {
    fn default() -> Self {
        Self::new()
    }
}

impl BirthdayProber {
    /// Construct a fresh [`BirthdayProber`] starting at `next_pkt_counter = 1` with `Φ = 0`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            machine: verified_nat::VerifiedBirthdayProberMachine::new(),
        }
    }

    /// Construct a [`BirthdayProber`] at an explicit starting packet counter (`>= 1`) with `Φ = 0`.
    pub fn with_starting_counter(start_counter: u64) -> Result<Self, NatError> {
        let Some(machine) =
            verified_nat::VerifiedBirthdayProberMachine::with_starting_counter(start_counter)
        else {
            return Err(NatError::PathProbeFailed(
                "BirthdayProber starting packet counter must be >= 1",
            ));
        };
        Ok(Self { machine })
    }

    /// Next monotonic packet counter (`None` once `u64::MAX` has been consumed).
    #[must_use]
    pub const fn next_pkt_counter(&self) -> Option<u64> {
        self.machine.next_pkt_counter()
    }

    /// Current remaining authorized probe budget `Φ` (`0` outside an armed round, `<= 256` inside).
    #[must_use]
    pub const fn remaining_probe_budget(&self) -> u16 {
        self.machine.remaining_probe_budget()
    }

    /// Validate `pair`, mint a linear [`verified_nat::MutualRendezvousCommitWitness`], arm
    /// [`verified_nat::VerifiedBirthdayProberMachine`], and open `profile.k_sockets()` ephemeral
    /// UDP sockets while enforcing `Φ = remaining_probe_budget <= 256`, `<= 40 pkt/s`, and
    /// fail-closed monotonic AEAD packet counters.
    #[allow(clippy::too_many_arguments)]
    pub async fn run_gated_round(
        &mut self,
        profile: BirthdayProfile,
        pair: &RendezvousCommitPair,
        local_peer_id: PeerId,
        remote_peer_id: PeerId,
        trusted_introducer_vk: Option<&[u8]>,
        session_keys: &TransportSessionKeys,
        now_unix_s: u64,
        override_target_ports: Option<&[u16]>,
        round_timeout: Duration,
    ) -> Result<Option<BirthdayPunchSuccess>, NatError> {
        if self.machine.next_pkt_counter().is_none() {
            return Err(NatError::PathProbeFailed(
                "Birthday probe packet counter exhausted",
            ));
        }
        validate_commit_pair(pair, local_peer_id, remote_peer_id, trusted_introducer_vk, now_unix_s)?;
        let Some(commit_witness) = verified_nat::MutualRendezvousCommitWitness::try_mint(
            true,
            true,
            true,
            pair.local.stun_timestamp_unix_s,
            true,
            true,
            true,
            pair.remote.stun_timestamp_unix_s,
            profile.k_sockets() as u16,
            profile.m_probes() as u16,
            profile.min_spacing_ms(),
            now_unix_s,
        ) else {
            return Err(NatError::RendezvousCommitStale {
                age_secs: MAX_STUN_AGE_SECS,
                max_secs: MAX_STUN_AGE_SECS,
            });
        };
        let witness_budget = commit_witness.authorized_budget();
        let authorized_probes = self.machine.arm_with_commit_witness(commit_witness);
        debug_assert_eq!(authorized_probes, witness_budget);
        let k_count = profile.k_sockets();
        let bind_ip: IpAddr = match pair.remote.reflexive_addr {
            SocketAddr::V4(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
            SocketAddr::V6(_) => IpAddr::V6(Ipv6Addr::LOCALHOST),
        };
        let bind_any: IpAddr = if pair.remote.reflexive_addr.ip().is_loopback() {
            bind_ip
        } else {
            match pair.remote.reflexive_addr {
                SocketAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                SocketAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            }
        };
        let mut sockets = Vec::with_capacity(k_count);
        for _ in 0..k_count {
            let bind_sa = match bind_any {
                IpAddr::V4(v4) => SocketAddr::V4(SocketAddrV4::new(v4, 0)),
                IpAddr::V6(v6) => SocketAddr::V6(SocketAddrV6::new(v6, 0, 0, 0)),
            };
            match UdpSocket::bind(bind_sa).await {
                Ok(s) => sockets.push(Arc::new(s)),
                Err(e) => {
                    self.machine.disarm_budget();
                    return Err(NatError::Io(e));
                }
            }
        }
        let target_ports = match override_target_ports {
            Some(ports) => ports.to_vec(),
            None => {
                let mut rng = UnwrapErr(SysRng);
                sample_uniform_target_ports(authorized_probes as usize, &mut rng)
            }
        };
        let (hit_tx, mut hit_rx) = mpsc::channel::<(Arc<UdpSocket>, SocketAddr)>(8);
        let mut tasks_guard = AbortTasksGuard(Vec::with_capacity(sockets.len()));
        let k_rx = session_keys.k_rx;
        let k_hp_rx = session_keys.k_hp_rx;
        let sid = session_keys.session_id;
        let expected_remote_nonce = pair.remote.nonce_16b;
        for sock in &sockets {
            let s = Arc::clone(sock);
            let tx = hit_tx.clone();
            tasks_guard.0.push(tokio::spawn(async move {
                let mut buf = [0u8; 1_500];
                let mut win = ReplayWindow65536::new();
                while let Ok((len, src)) = s.recv_from(&mut buf).await {
                    if let Ok(dec) = decode_stealth_envelope(&k_rx, &k_hp_rx, sid, None, &mut win, &buf[..len])
                        && dec.frame_type == FrameType::PathProbe
                        && let Ok(probe) = BirthdayProbePayload::from_cbor(&dec.inner_payload)
                        && probe.sender_peer_id == remote_peer_id
                        && bool::from(probe.commit_nonce_16b.ct_eq(&expected_remote_nonce))
                    {
                        let _ = tx.send((s, src)).await;
                        break;
                    }
                }
            }));
        }
        drop(hit_tx);
        let epoch = Instant::now();
        let deadline = epoch + round_timeout;
        let mut probes_sent = 0usize;
        let mut winner: Option<(Arc<UdpSocket>, SocketAddr)> = None;
        for (idx, &port) in target_ports.iter().enumerate() {
            if self.machine.remaining_probe_budget() == 0 || Instant::now() >= deadline {
                break;
            }
            if self.machine.next_pkt_counter().is_none() {
                self.machine.disarm_budget();
                return Err(NatError::PathProbeFailed(
                    "Birthday probe packet counter exhausted",
                ));
            }
            let pkt_ctr = tokio::select! {
                biased;
                maybe_hit = hit_rx.recv() => {
                    if let Some(hit) = maybe_hit {
                        winner = Some(hit);
                    }
                    break;
                }
                maybe_ctr = BirthdayPacer::wait_verified_machine_slot(&mut self.machine, epoch, deadline) => {
                    let Some(ctr) = maybe_ctr else {
                        break;
                    };
                    ctr
                }
            };
            let sock = &sockets[idx % sockets.len()];
            let payload = BirthdayProbePayload {
                sender_peer_id: local_peer_id,
                commit_nonce_16b: pair.local.nonce_16b,
                probe_seq: idx as u32,
                is_ack: false,
            };
            let plain = match payload.to_cbor() {
                Ok(b) => b,
                Err(e) => {
                    self.machine.disarm_budget();
                    return Err(e);
                }
            };
            let pkt = match encode_stealth_envelope(
                &session_keys.k_tx,
                &session_keys.k_hp_tx,
                session_keys.session_id,
                pkt_ctr,
                FrameType::PathProbe,
                &plain,
                16,
                None,
            ) {
                Ok(p) => p,
                Err(e) => {
                    self.machine.disarm_budget();
                    return Err(NatError::Wire(e));
                }
            };
            let target = SocketAddr::new(pair.remote.reflexive_addr.ip(), port);
            if sock.send_to(&pkt, target).await.is_ok() {
                probes_sent += 1;
            }
        }
        self.machine.disarm_budget();
        if winner.is_none() {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if !remaining.is_zero()
                && let Ok(Some(hit)) = tokio::time::timeout(remaining, hit_rx.recv()).await
            {
                winner = Some(hit);
            }
        }
        drop(tasks_guard);
        Ok(winner.map(|(local_socket, remote_addr)| BirthdayPunchSuccess {
            local_socket,
            remote_addr,
            probes_sent,
        }))
    }
}
