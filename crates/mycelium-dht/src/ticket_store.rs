// SPDX-License-Identifier: AGPL-3.0-or-later
//! Zero-Mule Bounded `EncryptedPeerTicket` Store (`<= 24 KiB` per ticket,

use std::collections::{BTreeMap, VecDeque};
use std::net::SocketAddr;

use mycelium_crypto::{
    CryptoSubstrate, Suite01TicketSlh128f, Suite03MlKem1024MlDsa87, SuiteId,
    xchacha20_poly1305_decrypt, xchacha20_poly1305_encrypt,
};
use serde::{Deserialize, Serialize};

use crate::error::DhtError;
use crate::skademlia::NodeId;
use crate::verified_dht;

/// Maximum serialized size of a single `EncryptedPeerTicket` (`24 KiB = 24,576 B`).
pub const MAX_TICKET_BYTES: usize = verified_dht::MAX_TICKET_BYTES;

/// Maximum aggregate RAM/disk bytes held by `BoundedTicketStore` (`64 MiB`).
pub const MAX_TICKET_STORE_BYTES: usize = verified_dht::MAX_TICKET_STORE_BYTES;

/// Maximum DHT ticket serving bandwidth (`16 KiB/s = 16,384 B/s`).
pub const MAX_DHT_BANDWIDTH_BPS: usize = verified_dht::MAX_DHT_BANDWIDTH_BPS;

/// Composite signature application context for `EncryptedPeerTicket` outer signatures.
pub const TICKET_SIG_APP_CTX: &[u8] = b"mycelium-v1-peer-ticket";

/// Inner peer endpoint payload encrypted under a shared friendship/invite key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TicketEndpointPayload {
    pub endpoints: Vec<SocketAddr>,
    pub reflexive_v4: Option<SocketAddr>,
    pub reflexive_v6: Option<SocketAddr>,
    pub issued_at_secs: u64,
    pub expires_at_secs: u64,
}

/// Authenticated S/Kademlia peer rendezvous ticket (`<= 24 KiB`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedPeerTicket {
    pub target_node_id: NodeId,
    pub suite_id: u8,
    #[serde(with = "serde_bytes")]
    pub signer_vk: Vec<u8>,
    pub nonce_24b: [u8; 24],
    pub issued_at_secs: u64,
    pub expires_at_secs: u64,
    #[serde(with = "serde_bytes")]
    pub encrypted_endpoints: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub signature: Vec<u8>,
}

impl EncryptedPeerTicket {
    fn build_aad(target_node_id: &NodeId, suite_id: u8, issued_at_secs: u64, expires_at_secs: u64) -> Vec<u8> {
        let mut aad = Vec::with_capacity(22 + 32 + 1 + 8 + 8);
        aad.extend_from_slice(b"mycelium-v1-ticket-aad");
        aad.extend_from_slice(&target_node_id.0);
        aad.push(suite_id);
        aad.extend_from_slice(&issued_at_secs.to_be_bytes());
        aad.extend_from_slice(&expires_at_secs.to_be_bytes());
        aad
    }
    fn build_signable_bytes(
        target_node_id: &NodeId,
        suite_id: u8,
        nonce_24b: &[u8; 24],
        issued_at_secs: u64,
        expires_at_secs: u64,
        encrypted_endpoints: &[u8],
    ) -> Vec<u8> {
        let mut msg = Vec::with_capacity(22 + 32 + 1 + 24 + 8 + 8 + 4 + encrypted_endpoints.len());
        msg.extend_from_slice(b"mycelium-v1-ticket-sig");
        msg.extend_from_slice(&target_node_id.0);
        msg.push(suite_id);
        msg.extend_from_slice(nonce_24b);
        msg.extend_from_slice(&issued_at_secs.to_be_bytes());
        msg.extend_from_slice(&expires_at_secs.to_be_bytes());
        msg.extend_from_slice(&(encrypted_endpoints.len() as u32).to_be_bytes());
        msg.extend_from_slice(encrypted_endpoints);
        msg
    }
    /// Encrypt `payload` under `shared_friendship_key` and outer-sign under Suite `0x01` or `0x03`.
    pub fn seal(
        target_node_id: NodeId,
        suite_id: SuiteId,
        signer_vk: Vec<u8>,
        signer_sk: &[u8],
        shared_friendship_key: &[u8; 32],
        nonce_24b: [u8; 24],
        payload: &TicketEndpointPayload,
    ) -> Result<Self, DhtError> {
        if verified_dht::ticket_expiry_valid(
            payload.issued_at_secs,
            payload.expires_at_secs,
            payload.issued_at_secs,
        ) != verified_dht::TICKET_TIME_VALID
        {
            return Err(DhtError::TicketUnauthenticated(
                "expires_at_secs < issued_at_secs",
            ));
        }
        let mut payload_cbor = Vec::new();
        ciborium::ser::into_writer(payload, &mut payload_cbor)
            .map_err(|_| DhtError::Serialization("failed to CBOR-encode TicketEndpointPayload"))?;
        let suite_byte = suite_id.as_byte();
        let aad = Self::build_aad(&target_node_id, suite_byte, payload.issued_at_secs,
            payload.expires_at_secs);
        let encrypted_endpoints = xchacha20_poly1305_encrypt(shared_friendship_key, &nonce_24b, &aad, &payload_cbor)?;
        let signable = Self::build_signable_bytes(&target_node_id, suite_byte, &nonce_24b,
            payload.issued_at_secs, payload.expires_at_secs, &encrypted_endpoints);
        let signature = match suite_id {
            SuiteId::Frodo1344SlhSha2 => {
                Suite01TicketSlh128f.sig_sign(signer_sk, &signable, TICKET_SIG_APP_CTX)?
            }
            SuiteId::MlKem1024MlDsa87 => {
                Suite03MlKem1024MlDsa87.sig_sign(signer_sk, &signable, TICKET_SIG_APP_CTX)?
            }
            SuiteId::Hqc256SlhShake => {
                return Err(DhtError::TicketUnauthenticated(
                    "tickets only allow Suite 0x01 or 0x03 outer signatures",
                ));
            }
        };
        let ticket = Self { target_node_id, suite_id: suite_byte, signer_vk, nonce_24b,
            issued_at_secs: payload.issued_at_secs, expires_at_secs: payload.expires_at_secs,
            encrypted_endpoints, signature, };
        let encoded = ticket.to_bytes()?;
        if !verified_dht::ticket_size_within_cap(encoded.len(), MAX_TICKET_BYTES) {
            return Err(DhtError::TicketTooLarge { size: encoded.len(), max: MAX_TICKET_BYTES });
        }
        Ok(ticket)
    }
    /// Serialize this ticket to CBOR bytes.
    pub fn to_bytes(&self) -> Result<Vec<u8>, DhtError> {
        let mut out = Vec::new();
        ciborium::ser::into_writer(self, &mut out)
            .map_err(|_| DhtError::Serialization("failed to CBOR-encode EncryptedPeerTicket"))?;
        Ok(out)
    }
    /// Deserialize a ticket from CBOR bytes, enforcing the `24 KiB` hard ceiling
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, DhtError> {
        if !verified_dht::ticket_size_within_cap(bytes.len(), MAX_TICKET_BYTES) {
            return Err(DhtError::TicketTooLarge { size: bytes.len(), max: MAX_TICKET_BYTES });
        }
        ciborium::de::from_reader(bytes)
            .map_err(|_| DhtError::Serialization("failed to CBOR-decode EncryptedPeerTicket"))
    }
    /// Verify outer Suite `0x01`/`0x03` composite signature, expiry, and `<= 24 KiB` size.
    pub fn verify_outer(&self, now_secs: u64) -> Result<usize, DhtError> {
        match verified_dht::ticket_expiry_valid(self.issued_at_secs, self.expires_at_secs, now_secs) {
            verified_dht::TICKET_TIME_EXPIRED => {
                return Err(DhtError::TicketExpired { expires_at: self.expires_at_secs, now: now_secs });
            }
            verified_dht::TICKET_TIME_INVERTED => {
                return Err(DhtError::TicketUnauthenticated(
                    "expires_at_secs precedes issued_at_secs",
                ));
            }
            _ => {}
        }
        let suite = SuiteId::from_byte(self.suite_id)?;
        let signable = Self::build_signable_bytes(&self.target_node_id, self.suite_id, &self.nonce_24b,
            self.issued_at_secs, self.expires_at_secs, &self.encrypted_endpoints);
        let sig_ok = match suite {
            SuiteId::Frodo1344SlhSha2 => Suite01TicketSlh128f.sig_verify(&self.signer_vk, &signable,
                &self.signature, TICKET_SIG_APP_CTX),
            SuiteId::MlKem1024MlDsa87 => Suite03MlKem1024MlDsa87.sig_verify(&self.signer_vk, &signable,
                &self.signature, TICKET_SIG_APP_CTX),
            SuiteId::Hqc256SlhShake => {
                return Err(DhtError::TicketUnauthenticated(
                    "Suite 0x02 is not permitted for peer tickets",
                ));
            }
        };
        if !sig_ok {
            return Err(DhtError::TicketUnauthenticated(
                "outer composite signature verification failed",
            ));
        }
        let encoded = self.to_bytes()?;
        if !verified_dht::ticket_size_within_cap(encoded.len(), MAX_TICKET_BYTES) {
            return Err(DhtError::TicketTooLarge { size: encoded.len(), max: MAX_TICKET_BYTES });
        }
        Ok(encoded.len())
    }
    /// Verify outer signature/expiry and decrypt the inner [`TicketEndpointPayload`]
    pub fn decrypt_endpoints(
        &self,
        shared_friendship_key: &[u8; 32],
        now_secs: u64,
    ) -> Result<TicketEndpointPayload, DhtError> {
        self.verify_outer(now_secs)?;
        let aad = Self::build_aad(&self.target_node_id, self.suite_id, self.issued_at_secs,
            self.expires_at_secs);
        let pt = xchacha20_poly1305_decrypt(shared_friendship_key, &self.nonce_24b, &aad,
            &self.encrypted_endpoints)?;
        let payload: TicketEndpointPayload = ciborium::de::from_reader(pt.as_slice())
            .map_err(|_| DhtError::Serialization("failed to CBOR-decode TicketEndpointPayload"))?;
        if payload.issued_at_secs != self.issued_at_secs || payload.expires_at_secs != self.expires_at_secs
        {
            return Err(DhtError::TicketUnauthenticated(
                "inner timestamps do not match outer authenticated metadata",
            ));
        }
        Ok(payload)
    }
}

/// Integer-arithmetic token-bucket limiter capping DHT socket traffic at `16 KiB/s`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BandwidthLimiter {
    capacity_bytes: usize,
    rate_bps: usize,
    available_bytes: usize,
    last_refill_ms: u64,
}

impl BandwidthLimiter {
    /// Construct a limiter with production cap [`MAX_DHT_BANDWIDTH_BPS`] (`16 KiB/s`).
    #[must_use]
    pub fn new(now_ms: u64) -> Self { Self::with_rate(MAX_DHT_BANDWIDTH_BPS, now_ms) }
    /// Construct a limiter with explicit `rate_bps` (clamped at `<= MAX_DHT_BANDWIDTH_BPS`).
    #[must_use]
    pub fn with_rate(rate_bps: usize, now_ms: u64) -> Self {
        let (_, _, clamped) = verified_dht::ticket_store_clamp_limits(
            MAX_TICKET_STORE_BYTES,
            MAX_TICKET_BYTES,
            rate_bps,
        );
        Self { capacity_bytes: clamped, rate_bps: clamped, available_bytes: clamped, last_refill_ms: now_ms }
    }
    /// Current available byte allowance.
    #[must_use]
    pub fn available_bytes(&self) -> usize { self.available_bytes }
    /// Maximum bucket capacity in bytes (`<= 16 KiB`).
    #[must_use]
    pub fn capacity_bytes(&self) -> usize { self.capacity_bytes }
    /// Refill tokens based on `now_ms` and attempt to consume `bytes`.
    pub fn try_consume(&mut self, bytes: usize, now_ms: u64) -> Result<(), DhtError> {
        self.refill(now_ms);
        let (ok, remaining) = verified_dht::bandwidth_try_consume_exec(self.available_bytes, bytes);
        if !ok {
            return Err(DhtError::BandwidthExceeded { requested: bytes, available: self.available_bytes });
        }
        self.available_bytes = remaining;
        Ok(())
    }
    fn refill(&mut self, now_ms: u64) {
        if now_ms <= self.last_refill_ms { return; }
        let elapsed_ms = now_ms - self.last_refill_ms;
        let added = ((u128::from(elapsed_ms) * (self.rate_bps as u128)) / 1_000u128)
            .min(self.capacity_bytes as u128) as usize;
        if added > 0 {
            self.available_bytes = self.available_bytes.saturating_add(added).min(self.capacity_bytes);
            self.last_refill_ms = now_ms;
        }
    }
}

#[inline]
fn ticket_digest_tag_u64(raw_bytes: &[u8]) -> u64 {
    let digest = blake3::hash(raw_bytes);
    let b = digest.as_bytes();
    u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

#[derive(Clone, Debug)]
struct StoredTicketEntry {
    raw_bytes: Vec<u8>,
    signer_root_digest: [u8; 32],
    issued_at_secs: u64,
    expires_at_secs: u64,
    digest_tag: u64,
}

impl StoredTicketEntry {
    #[inline]
    const fn langmuir_binding_energy(&self, now_secs: u64) -> u64 {
        if now_secs > self.expires_at_secs {
            0
        } else {
            (self.expires_at_secs - now_secs).saturating_add(1)
        }
    }
}

/// Zero-Mule bounded store holding exclusively authenticated [`EncryptedPeerTicket`]s,
/// backed by [`verified_dht::VerifiedTicketStoreMachine`] (`<= 24 KiB`/ticket, `<= 64 MiB` total,
/// `(same_root, hlc)` join-semilattice with zero-delta absorption on stale/duplicate leases).
#[derive(Clone, Debug)]
pub struct BoundedTicketStore {
    machine: verified_dht::VerifiedTicketStoreMachine,
    entries: BTreeMap<NodeId, StoredTicketEntry>,
    fifo_order: VecDeque<NodeId>,
    bandwidth: BandwidthLimiter,
}

impl BoundedTicketStore {
    /// Construct a new store with production limits (`64 MiB`, `24 KiB`, `16 KiB/s`).
    #[must_use]
    pub fn new(now_ms: u64) -> Self {
        Self::with_limits(MAX_TICKET_STORE_BYTES, MAX_TICKET_BYTES, MAX_DHT_BANDWIDTH_BPS, now_ms)
    }
    /// Construct a store with custom upper limits (clamped to never exceed production caps).
    #[must_use]
    pub fn with_limits(
        max_total_bytes: usize,
        max_ticket_bytes: usize,
        max_bandwidth_bps: usize,
        now_ms: u64,
    ) -> Self {
        let (clamped_total, clamped_ticket, clamped_bps) = verified_dht::ticket_store_clamp_limits(
            max_total_bytes,
            max_ticket_bytes,
            max_bandwidth_bps,
        );
        Self {
            machine: verified_dht::VerifiedTicketStoreMachine::new(clamped_total, clamped_ticket),
            entries: BTreeMap::new(),
            fifo_order: VecDeque::new(),
            bandwidth: BandwidthLimiter::with_rate(clamped_bps, now_ms),
        }
    }
    /// Current aggregate bytes stored across all tickets (`<= 64 MiB`).
    #[must_use]
    pub const fn total_bytes(&self) -> usize {
        self.machine.total_bytes()
    }
    /// Maximum store capacity in bytes (`<= 64 MiB`).
    #[must_use]
    pub const fn max_total_bytes(&self) -> usize {
        self.machine.max_total_bytes()
    }
    /// Number of distinct peer tickets currently stored.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.machine.entry_count()
    }
    /// Whether the store is empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.machine.entry_count() == 0
    }
    /// Access the bandwidth limiter.
    #[must_use]
    pub const fn bandwidth_limiter(&self) -> &BandwidthLimiter {
        &self.bandwidth
    }
    /// Verify and store a serialized [`EncryptedPeerTicket`] byte slice.
    pub fn put_ticket_bytes(&mut self, raw_bytes: &[u8], now_secs: u64) -> Result<(), DhtError> {
        let max_ticket = self.machine.max_ticket_bytes();
        if !verified_dht::ticket_size_within_cap(raw_bytes.len(), max_ticket) {
            return Err(DhtError::TicketTooLarge {
                size: raw_bytes.len(),
                max: max_ticket,
            });
        }
        let ticket = EncryptedPeerTicket::from_bytes(raw_bytes)?;
        ticket.verify_outer(now_secs)?;
        self.insert_verified(&ticket, raw_bytes.to_vec(), now_secs)
    }
    /// Verify and store an [`EncryptedPeerTicket`].
    pub fn put_ticket(&mut self, ticket: &EncryptedPeerTicket, now_secs: u64) -> Result<(), DhtError> {
        let encoded_len = ticket.verify_outer(now_secs)?;
        let max_ticket = self.machine.max_ticket_bytes();
        if !verified_dht::ticket_size_within_cap(encoded_len, max_ticket) {
            return Err(DhtError::TicketTooLarge {
                size: encoded_len,
                max: max_ticket,
            });
        }
        let raw_bytes = ticket.to_bytes()?;
        self.insert_verified(ticket, raw_bytes, now_secs)
    }
    fn insert_verified(
        &mut self,
        ticket: &EncryptedPeerTicket,
        raw_bytes: Vec<u8>,
        now_secs: u64,
    ) -> Result<(), DhtError> {
        let target = ticket.target_node_id;
        let new_len = raw_bytes.len();
        if !self.machine.can_fit_single_ticket(new_len) {
            return Err(DhtError::StoreCapacityExceeded);
        }
        let inc_root = *blake3::hash(&ticket.signer_vk).as_bytes();
        let inc_tag = ticket_digest_tag_u64(&raw_bytes);

        // If an incumbent entry exists and has already expired, prune it before evaluating lease join.
        if self
            .entries
            .get(&target)
            .is_some_and(|e| now_secs > e.expires_at_secs)
            && let Some(expired) = self.entries.remove(&target)
        {
            let ok = self.machine.try_remove_entry_bytes(expired.raw_bytes.len());
            debug_assert!(ok);
            self.fifo_order.retain(|id| id != &target);
        }

        let (has_live_incumbent, same_root, cur_issued, cur_expires, cur_tag) =
            match self.entries.get(&target) {
                Some(cur) => (
                    true,
                    cur.signer_root_digest == inc_root,
                    cur.issued_at_secs,
                    cur.expires_at_secs,
                    cur.digest_tag,
                ),
                None => (false, true, 0, 0, 0),
            };

        match self.machine.evaluate_lease_join(
            has_live_incumbent,
            same_root,
            cur_issued,
            cur_expires,
            cur_tag,
            ticket.issued_at_secs,
            ticket.expires_at_secs,
            inc_tag,
        ) {
            verified_dht::TICKET_JOIN_ABSORB_ZERO_DELTA => return Ok(()),
            verified_dht::TICKET_JOIN_REJECT_ROOT_MISMATCH => {
                return Err(DhtError::TicketUnauthenticated(
                    "ticket signer root mismatch for active lease",
                ));
            }
            verified_dht::TICKET_JOIN_REPLACE_NEWER => {
                if let Some(old) = self.entries.remove(&target) {
                    let ok = self.machine.try_remove_entry_bytes(old.raw_bytes.len());
                    debug_assert!(ok);
                    self.fifo_order.retain(|id| id != &target);
                }
            }
            _ => {}
        }

        while self.machine.needs_eviction_for(new_len) {
            if self.evict_min_binding_energy(now_secs).is_none() {
                return Err(DhtError::StoreCapacityExceeded);
            }
        }
        if !self.machine.try_commit_insert_bytes(new_len) {
            return Err(DhtError::StoreCapacityExceeded);
        }
        self.entries.insert(
            target,
            StoredTicketEntry {
                raw_bytes,
                signer_root_digest: inc_root,
                issued_at_secs: ticket.issued_at_secs,
                expires_at_secs: ticket.expires_at_secs,
                digest_tag: inc_tag,
            },
        );
        self.fifo_order.push_back(target);
        Ok(())
    }
    fn evict_min_binding_energy(&mut self, now_secs: u64) -> Option<NodeId> {
        if self.fifo_order.is_empty() {
            return None;
        }
        let mut best_idx = 0usize;
        let mut best_energy = u64::MAX;
        for (idx, id) in self.fifo_order.iter().enumerate() {
            let energy = self
                .entries
                .get(id)
                .map_or(0, |entry| entry.langmuir_binding_energy(now_secs));
            if idx == 0 || energy < best_energy {
                best_idx = idx;
                best_energy = energy;
                if best_energy == 0 {
                    break;
                }
            }
        }
        let victim_id = self.fifo_order.remove(best_idx)?;
        if let Some(evicted) = self.entries.remove(&victim_id) {
            let ok = self.machine.try_remove_entry_bytes(evicted.raw_bytes.len());
            debug_assert!(ok);
        }
        Some(victim_id)
    }
    /// Retrieve and consume `16 KiB/s` bandwidth tokens before serving a stored ticket.
    pub fn serve_ticket_bytes(
        &mut self,
        target: &NodeId,
        now_secs: u64,
        now_ms: u64,
    ) -> Result<Option<Vec<u8>>, DhtError> {
        let Some(entry) = self.entries.get(target) else {
            return Ok(None);
        };
        if now_secs > entry.expires_at_secs {
            let expired = self.entries.remove(target).expect("checked present");
            let ok = self.machine.try_remove_entry_bytes(expired.raw_bytes.len());
            debug_assert!(ok);
            self.fifo_order.retain(|id| id != target);
            return Ok(None);
        }
        let len = entry.raw_bytes.len();
        self.bandwidth.try_consume(len, now_ms)?;
        Ok(Some(entry.raw_bytes.clone()))
    }
    /// Remove all expired tickets and reclaim their byte budget.
    pub fn prune_expired(&mut self, now_secs: u64) -> usize {
        let expired_ids: Vec<NodeId> = self
            .entries
            .iter()
            .filter_map(|(id, e)| {
                if now_secs > e.expires_at_secs {
                    Some(*id)
                } else {
                    None
                }
            })
            .collect();
        let count = expired_ids.len();
        for id in expired_ids {
            if let Some(removed) = self.entries.remove(&id) {
                let ok = self.machine.try_remove_entry_bytes(removed.raw_bytes.len());
                debug_assert!(ok);
            }
            self.fifo_order.retain(|x| x != &id);
        }
        count
    }
    /// Verify all store size invariants at runtime.
    #[must_use]
    pub fn check_invariants(&self) -> bool {
        let actual_sum: usize = self.entries.values().map(|e| e.raw_bytes.len()).sum();
        actual_sum == self.machine.total_bytes()
            && self.entries.len() == self.machine.entry_count()
            && self.fifo_order.len() == self.entries.len()
            && self.machine.total_bytes() <= self.machine.max_total_bytes()
            && self.machine.max_total_bytes() <= MAX_TICKET_STORE_BYTES
            && self
                .entries
                .values()
                .all(|e| e.raw_bytes.len() <= self.machine.max_ticket_bytes())
            && self.machine.max_ticket_bytes() <= MAX_TICKET_BYTES
            && self.bandwidth.capacity_bytes() <= MAX_DHT_BANDWIDTH_BPS
    }
}
