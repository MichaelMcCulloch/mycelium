// SPDX-License-Identifier: AGPL-3.0-or-later
//! 1-Hop Mycorrhizal Biological Market Ledger (MBML) & Good-Standing VRF Audits (Section 10.4).

use std::collections::BTreeMap;

use mycelium_crypto::{EcvrfKeypair, PeerId, ecvrf_verify, substrate_for_suite};
use mycelium_trust::{
    DampCert, MIN_CONSECUTIVE_AUDIT_EPOCHS, SYMBIOSOME_CONTRACT_SIG_CTX, Standing,
    symbiosome_audit_vrf_input, symbiosome_contract_sign_bytes,
};
use mycelium_vault::{SymbiosomeShardStore, verify_ecvrf_audit_response};
use serde::{Deserialize, Serialize};

use crate::error::{DataError, cbor_encode};
use crate::verified_frontier_data::{
    compute_bilateral_credit_kernel, mbml_pi_carbon_kernel, mbml_pi_phosphorus_kernel,
    progressive_eviction_prob_q16_kernel,
};
pub use crate::verified_frontier_data::{
    MAX_SYMBIOSOME_BALANCES, MAX_SYMBIOSOME_CONSECUTIVE_MISSES_PER_CONTRACT,
    MAX_SYMBIOSOME_CONTRACTS, MAX_SYMBIOSOME_HIBERNATIONS, MAX_SYMBIOSOME_LAST_AUDITED_EPOCHS,
    MAX_SYMBIOSOME_TRACKED_MISS_CONTRACTS, MBML_EVICTION_ROUNDS_R, MBML_HIBERNATION_MAX_SECS,
    MBML_PI_P_WEIGHT, MBML_STRICT_HOPS, MBML_UTIL_CLAMP, Q16_SQUARED, Q16_UNIT,
    VerifiedSymbiosomeMachine,
};

pub const MBML_AUDIT_TIMEOUT_SECS: u64 = 60;
pub const JUSTIFIED_DISCARD_SIG_CTX: &[u8] = b"mycelium-v1-justified-discard";
pub const HIBERNATION_NOTICE_SIG_CTX: &[u8] = b"mycelium-v1-hibernation-notice";
const _: () = { let _ = MIN_CONSECUTIVE_AUDIT_EPOCHS; };

#[must_use]
pub const fn mbml_pi_carbon(u_q16: u32) -> u64 {
    mbml_pi_carbon_kernel(u_q16)
}

#[must_use]
pub const fn mbml_pi_phosphorus(u_q16: u32) -> u64 {
    mbml_pi_phosphorus_kernel(u_q16)
}

#[must_use]
pub const fn compute_bilateral_credit(delta_carbon: u64, u_c_q16: u32, delta_phosphorus: u64, u_p_q16: u32) -> u128 {
    compute_bilateral_credit_kernel(delta_carbon, u_c_q16, delta_phosphorus, u_p_q16)
}

#[must_use]
pub const fn exchange_ratio_q16(credit_j_to_i: u128, credit_i_to_j: u128, epsilon: u128) -> u64 {
    let eps = if epsilon == 0 { 1 } else { epsilon };
    let ratio = credit_j_to_i.saturating_add(eps).saturating_mul(Q16_UNIT as u128) / credit_i_to_j.saturating_add(eps);
    if ratio > u64::MAX as u128 { u64::MAX } else { ratio as u64 }
}

#[must_use]
pub const fn proportional_egress_cap(requested_bytes: u64, credit_j_to_i: u128, credit_i_to_j: u128, epsilon: u128) -> u64 {
    let ratio_q16 = exchange_ratio_q16(credit_j_to_i, credit_i_to_j, epsilon);
    if ratio_q16 >= Q16_UNIT { requested_bytes }
    else { ((requested_bytes as u128).saturating_mul(ratio_q16 as u128) / (Q16_UNIT as u128)) as u64 }
}

#[must_use]
pub const fn progressive_eviction_prob_q16(missed_round_i: u32) -> u32 {
    progressive_eviction_prob_q16_kernel(missed_round_i)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SymbiosomeContract {
    pub contract_id: [u8; 32],
    pub hops: u8,
    pub owner_peer_id: PeerId,
    pub owner_suite_id: u8,
    #[serde(with = "serde_bytes")]
    pub owner_sig_vk: Vec<u8>,
    pub owner_ecvrf_vk: [u8; 32],
    pub custodian_peer_id: PeerId,
    pub custodian_suite_id: u8,
    #[serde(with = "serde_bytes")]
    pub custodian_sig_vk: Vec<u8>,
    pub bao_root: [u8; 32],
    pub total_len: u64,
    pub start_epoch_h: u64,
    pub end_epoch_h: u64,
    #[serde(with = "serde_bytes")]
    pub owner_contract_sig: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub custodian_contract_sig: Vec<u8>,
}

impl SymbiosomeContract {
    #[allow(clippy::too_many_arguments)]
    pub fn create_signed(
        contract_id: [u8; 32],
        hops: u8,
        owner_peer_id: PeerId,
        owner_suite_id: u8,
        owner_sig_vk: Vec<u8>,
        owner_sig_sk: &[u8],
        owner_ecvrf_vk: [u8; 32],
        custodian_peer_id: PeerId,
        custodian_suite_id: u8,
        custodian_sig_vk: Vec<u8>,
        custodian_sig_sk: &[u8],
        bao_root: [u8; 32],
        total_len: u64,
        start_epoch_h: u64,
        end_epoch_h: u64,
    ) -> Result<Self, DataError> {
        if !VerifiedSymbiosomeMachine::validate_1hop_custody(
            owner_peer_id != custodian_peer_id,
            hops,
        ) {
            if hops != MBML_STRICT_HOPS {
                return Err(DataError::Mbml(format!("transitive SymbiosomeContract forbidden: hops={hops} != 1")));
            }
            return Err(DataError::Mbml("owner and custodian must be distinct peers".into()));
        }
        if end_epoch_h < start_epoch_h {
            return Err(DataError::Mbml("end_epoch_h must be >= start_epoch_h".into()));
        }
        let payload = symbiosome_contract_sign_bytes(&contract_id, &owner_peer_id, &owner_ecvrf_vk, &custodian_peer_id, start_epoch_h, end_epoch_h);
        let owner_contract_sig = substrate_for_suite(owner_suite_id)?.sig_sign(owner_sig_sk, &payload, SYMBIOSOME_CONTRACT_SIG_CTX)?;
        let custodian_contract_sig = substrate_for_suite(custodian_suite_id)?.sig_sign(custodian_sig_sk, &payload, SYMBIOSOME_CONTRACT_SIG_CTX)?;
        Ok(Self {
            contract_id, hops, owner_peer_id, owner_suite_id, owner_sig_vk, owner_ecvrf_vk,
            custodian_peer_id, custodian_suite_id, custodian_sig_vk, bao_root, total_len,
            start_epoch_h, end_epoch_h, owner_contract_sig, custodian_contract_sig,
        })
    }

    pub fn verify(&self) -> Result<(), DataError> {
        if !VerifiedSymbiosomeMachine::validate_1hop_custody(
            self.owner_peer_id != self.custodian_peer_id,
            self.hops,
        ) {
            if self.hops != MBML_STRICT_HOPS {
                return Err(DataError::Mbml(format!("transitive SymbiosomeContract rejected: hops={}", self.hops)));
            }
            return Err(DataError::Mbml("owner_peer_id == custodian_peer_id".into()));
        }
        if PeerId::from_device_vk(&self.owner_sig_vk) != self.owner_peer_id {
            return Err(DataError::Mbml("owner_peer_id != owner_sig_vk hash".into()));
        }
        if PeerId::from_device_vk(&self.custodian_sig_vk) != self.custodian_peer_id {
            return Err(DataError::Mbml("custodian_peer_id != custodian_sig_vk hash".into()));
        }
        let payload = symbiosome_contract_sign_bytes(&self.contract_id, &self.owner_peer_id, &self.owner_ecvrf_vk, &self.custodian_peer_id, self.start_epoch_h, self.end_epoch_h);
        if !substrate_for_suite(self.owner_suite_id)?.sig_verify(&self.owner_sig_vk, &payload, &self.owner_contract_sig, SYMBIOSOME_CONTRACT_SIG_CTX) {
            return Err(DataError::Mbml("invalid owner_contract_sig".into()));
        }
        if !substrate_for_suite(self.custodian_suite_id)?.sig_verify(&self.custodian_sig_vk, &payload, &self.custodian_contract_sig, SYMBIOSOME_CONTRACT_SIG_CTX) {
            return Err(DataError::Mbml("invalid custodian_contract_sig".into()));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HibernationNotice {
    pub peer_id: PeerId,
    pub start_unix_s: u64,
    pub duration_secs: u64,
    pub suite_id: u8,
    #[serde(with = "serde_bytes")]
    pub sig_vk: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub composite_sig: Vec<u8>,
}

impl HibernationNotice {
    fn sign_bytes(peer_id: &PeerId, start_unix_s: u64, duration_secs: u64) -> [u8; 48] {
        let mut msg = [0u8; 48];
        msg[..32].copy_from_slice(&peer_id.0);
        msg[32..40].copy_from_slice(&start_unix_s.to_le_bytes());
        msg[40..48].copy_from_slice(&duration_secs.to_le_bytes());
        msg
    }

    pub fn sign(peer_id: PeerId, start_unix_s: u64, duration_secs: u64, suite_id: u8, sig_vk: Vec<u8>, sk: &[u8]) -> Result<Self, DataError> {
        if duration_secs == 0 || duration_secs > MBML_HIBERNATION_MAX_SECS {
            return Err(DataError::Mbml(format!("hibernation duration {duration_secs}s exceeds 24h")));
        }
        let msg = Self::sign_bytes(&peer_id, start_unix_s, duration_secs);
        let composite_sig = substrate_for_suite(suite_id)?.sig_sign(sk, &msg, HIBERNATION_NOTICE_SIG_CTX)?;
        Ok(Self { peer_id, start_unix_s, duration_secs, suite_id, sig_vk, composite_sig })
    }

    #[must_use]
    pub fn covers_timestamp(&self, timestamp_s: u64) -> bool {
        if self.duration_secs == 0 || self.duration_secs > MBML_HIBERNATION_MAX_SECS || PeerId::from_device_vk(&self.sig_vk) != self.peer_id {
            return false;
        }
        let Ok(sub) = substrate_for_suite(self.suite_id) else { return false; };
        let msg = Self::sign_bytes(&self.peer_id, self.start_unix_s, self.duration_secs);
        sub.sig_verify(&self.sig_vk, &msg, &self.composite_sig, HIBERNATION_NOTICE_SIG_CTX)
            && timestamp_s >= self.start_unix_s
            && timestamp_s <= self.start_unix_s.saturating_add(self.duration_secs)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JustifiedDiscardProof {
    pub contract: SymbiosomeContract,
    pub missed_audits: Vec<(u64, Vec<u8>)>,
    pub audit_timestamps_s: Vec<u64>,
    pub custodian_hibernation: Option<HibernationNotice>,
    #[serde(with = "serde_bytes")]
    pub owner_discard_sig: Vec<u8>,
}

impl JustifiedDiscardProof {
    fn sign_bytes(contract_id: &[u8; 32], missed_audits: &[(u64, Vec<u8>)]) -> Result<Vec<u8>, DataError> {
        cbor_encode(&(contract_id, missed_audits))
    }

    pub fn create_signed(
        contract: SymbiosomeContract,
        missed_audits: Vec<(u64, [u8; 80])>,
        audit_timestamps_s: Vec<u64>,
        custodian_hibernation: Option<HibernationNotice>,
        owner_sk: &[u8],
    ) -> Result<Self, DataError> {
        if missed_audits.is_empty()
            || missed_audits.len() != audit_timestamps_s.len()
            || missed_audits.len() > MAX_SYMBIOSOME_CONSECUTIVE_MISSES_PER_CONTRACT
        {
            return Err(DataError::Mbml(format!(
                "JustifiedDiscardProof requires 1..={MAX_SYMBIOSOME_CONSECUTIVE_MISSES_PER_CONTRACT} missed audits with matching timestamps"
            )));
        }
        let audits_vec: Vec<(u64, Vec<u8>)> = missed_audits.into_iter().map(|(e, p)| (e, p.to_vec())).collect();
        let msg = Self::sign_bytes(&contract.contract_id, &audits_vec)?;
        let owner_discard_sig = substrate_for_suite(contract.owner_suite_id)?.sig_sign(owner_sk, &msg, JUSTIFIED_DISCARD_SIG_CTX)?;
        Ok(Self { contract, missed_audits: audits_vec, audit_timestamps_s, custodian_hibernation, owner_discard_sig })
    }

    pub fn verify_good_standing(&self) -> Result<Standing, DataError> {
        self.contract.verify()?;
        if self.missed_audits.is_empty()
            || self.missed_audits.len() != self.audit_timestamps_s.len()
            || self.missed_audits.len() > MAX_SYMBIOSOME_CONSECUTIVE_MISSES_PER_CONTRACT
        {
            return Err(DataError::Mbml("empty, oversized, or mismatched missed_audits".into()));
        }
        let msg = Self::sign_bytes(&self.contract.contract_id, &self.missed_audits)?;
        if !substrate_for_suite(self.contract.owner_suite_id)?.sig_verify(&self.contract.owner_sig_vk, &msg, &self.owner_discard_sig, JUSTIFIED_DISCARD_SIG_CTX) {
            return Err(DataError::Mbml("invalid owner_discard_sig".into()));
        }
        for ((epoch_h, pi_vec), &ts_s) in self.missed_audits.iter().zip(self.audit_timestamps_s.iter()) {
            if *epoch_h < self.contract.start_epoch_h || *epoch_h > self.contract.end_epoch_h {
                return Err(DataError::Mbml("missed audit epoch outside contract range".into()));
            }
            if let Some(hib) = &self.custodian_hibernation {
                if hib.peer_id == self.contract.custodian_peer_id && hib.covers_timestamp(ts_s) {
                    return Err(DataError::Mbml("custodian within pre-registered 24h hibernation window".into()));
                }
            }
            let pi: [u8; 80] = pi_vec.as_slice().try_into().map_err(|_| DataError::Mbml("ECVRF proof must be 80 bytes".into()))?;
            ecvrf_verify(&self.contract.owner_ecvrf_vk, &symbiosome_audit_vrf_input(*epoch_h, &self.contract.contract_id), &pi)?;
        }
        let (owner_ok, _, discard_ok, _) =
            VerifiedSymbiosomeMachine::evaluate_good_standing_after_discard(
                true,
                true,
                self.contract.owner_peer_id != self.contract.custodian_peer_id,
                self.contract.hops,
                self.missed_audits.len() as u32,
                false,
                0,
            );
        if !owner_ok || !discard_ok {
            return Err(DataError::Mbml("discard justification rejected".into()));
        }
        Ok(Standing::Good)
    }

    pub fn into_damp_symbiosome_default(&self) -> Result<DampCert, DataError> {
        self.verify_good_standing()?;
        let (_, custodian_ok, _, damp_ok) =
            VerifiedSymbiosomeMachine::evaluate_good_standing_after_discard(
                true,
                true,
                self.contract.owner_peer_id != self.contract.custodian_peer_id,
                self.contract.hops,
                self.missed_audits.len() as u32,
                false,
                0,
            );
        if custodian_ok || !damp_ok {
            return Err(DataError::Mbml(format!("SymbiosomeDefault requires >= 5 consecutive missed audits, got {}", self.missed_audits.len())));
        }
        let mut proofs = Vec::with_capacity(self.missed_audits.len());
        for (epoch, pi_vec) in &self.missed_audits {
            let arr: [u8; 80] = pi_vec.as_slice().try_into().map_err(|_| DataError::Mbml("ECVRF proof must be 80 bytes".into()))?;
            proofs.push((*epoch, arr));
        }
        let cert = DampCert::SymbiosomeDefault {
            contract_id: self.contract.contract_id, owner_peer_id: self.contract.owner_peer_id,
            owner_suite_id: self.contract.owner_suite_id, owner_sig_vk: self.contract.owner_sig_vk.clone(),
            owner_ecvrf_vk: self.contract.owner_ecvrf_vk, custodian_peer_id: self.contract.custodian_peer_id,
            custodian_suite_id: self.contract.custodian_suite_id, custodian_sig_vk: self.contract.custodian_sig_vk.clone(),
            owner_contract_sig: self.contract.owner_contract_sig.clone(),
            custodian_contract_sig: self.contract.custodian_contract_sig.clone(),
            start_epoch_h: self.contract.start_epoch_h, end_epoch_h: self.contract.end_epoch_h,
            consecutive_audit_proofs: proofs,
        };
        cert.verify_damp_cert()?;
        Ok(cert)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BilateralBalance {
    pub credit_remote_to_local: u128,
    pub credit_local_to_remote: u128,
}

type MissedAuditRecord = (u64, [u8; 80], u64);

#[derive(Debug)]
pub struct SymbiosomeLedger {
    local_peer: PeerId,
    contracts: BTreeMap<[u8; 32], SymbiosomeContract>,
    balances: BTreeMap<PeerId, BilateralBalance>,
    hibernations: BTreeMap<PeerId, HibernationNotice>,
    consecutive_misses: BTreeMap<[u8; 32], Vec<MissedAuditRecord>>,
    last_audited_epoch_h: BTreeMap<[u8; 32], u64>,
    machine: VerifiedSymbiosomeMachine,
}

impl Clone for SymbiosomeLedger {
    fn clone(&self) -> Self {
        let max_misses = self
            .consecutive_misses
            .values()
            .map(Vec::len)
            .max()
            .unwrap_or(0);
        let machine = VerifiedSymbiosomeMachine::from_verified_snapshot(
            self.contracts.len(),
            self.balances.len(),
            self.hibernations.len(),
            self.consecutive_misses.len(),
            max_misses,
            self.last_audited_epoch_h.len(),
        )
        .unwrap_or_else(VerifiedSymbiosomeMachine::new);
        Self {
            local_peer: self.local_peer,
            contracts: self.contracts.clone(),
            balances: self.balances.clone(),
            hibernations: self.hibernations.clone(),
            consecutive_misses: self.consecutive_misses.clone(),
            last_audited_epoch_h: self.last_audited_epoch_h.clone(),
            machine,
        }
    }
}

impl SymbiosomeLedger {
    #[must_use]
    pub fn new(local_peer: PeerId) -> Self {
        Self {
            local_peer,
            contracts: BTreeMap::new(),
            balances: BTreeMap::new(),
            hibernations: BTreeMap::new(),
            consecutive_misses: BTreeMap::new(),
            last_audited_epoch_h: BTreeMap::new(),
            machine: VerifiedSymbiosomeMachine::new(),
        }
    }

    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        let max_misses = self
            .consecutive_misses
            .values()
            .map(Vec::len)
            .max()
            .unwrap_or(0);
        self.machine.wf()
            && self.contracts.len() == self.machine.contract_count()
            && self.balances.len() == self.machine.balance_count()
            && self.hibernations.len() == self.machine.hibernation_count()
            && max_misses == self.machine.max_misses_per_contract()
            && self.consecutive_misses.len() <= MAX_SYMBIOSOME_TRACKED_MISS_CONTRACTS
            && self.last_audited_epoch_h.len() <= MAX_SYMBIOSOME_LAST_AUDITED_EPOCHS
    }

    fn commit_verified_machine(&mut self) -> Result<(), DataError> {
        let max_misses = self
            .consecutive_misses
            .values()
            .map(Vec::len)
            .max()
            .unwrap_or(0);
        let prev = core::mem::replace(&mut self.machine, VerifiedSymbiosomeMachine::new());
        let Some(next) = prev.commit_step(
            self.contracts.len(),
            self.balances.len(),
            self.hibernations.len(),
            self.consecutive_misses.len(),
            max_misses,
            self.last_audited_epoch_h.len(),
        ) else {
            return Err(DataError::Mbml(
                "SymbiosomeLedger finite capacity invariant exceeded".into(),
            ));
        };
        debug_assert!(next.wf());
        self.machine = next;
        Ok(())
    }

    /// Monotonic high-water audit epoch processed for `contract_id`.
    #[must_use]
    pub fn last_audited_epoch_h(&self, contract_id: &[u8; 32]) -> Option<u64> {
        self.last_audited_epoch_h.get(contract_id).copied()
    }

    /// Current count of consecutive unexcused missed audits recorded for `contract_id`.
    #[must_use]
    pub fn consecutive_miss_count(&self, contract_id: &[u8; 32]) -> u32 {
        self.consecutive_misses
            .get(contract_id)
            .map_or(0, |v| v.len() as u32)
    }

    pub fn register_contract(&mut self, contract: SymbiosomeContract) -> Result<(), DataError> {
        contract.verify()?;
        if contract.owner_peer_id != self.local_peer && contract.custodian_peer_id != self.local_peer {
            return Err(DataError::Mbml("strict 1-hop ledger only admits contracts involving local_peer".into()));
        }
        if !self.contracts.contains_key(&contract.contract_id)
            && self.contracts.len() >= MAX_SYMBIOSOME_CONTRACTS
        {
            let expired_victim = self
                .contracts
                .iter()
                .filter(|(_, c)| c.end_epoch_h < contract.start_epoch_h)
                .min_by_key(|&(&cid, c)| (c.end_epoch_h, cid))
                .map(|(&cid, _)| cid);
            if let Some(evict_cid) = expired_victim {
                self.contracts.remove(&evict_cid);
                self.consecutive_misses.remove(&evict_cid);
                self.last_audited_epoch_h.remove(&evict_cid);
            } else {
                return Err(DataError::Mbml(format!(
                    "SymbiosomeLedger contracts capacity ({MAX_SYMBIOSOME_CONTRACTS}) reached"
                )));
            }
        }
        self.contracts.insert(contract.contract_id, contract);
        self.commit_verified_machine()
    }

    pub fn register_hibernation(&mut self, notice: HibernationNotice) -> Result<(), DataError> {
        if !notice.covers_timestamp(notice.start_unix_s) {
            return Err(DataError::Mbml("invalid HibernationNotice".into()));
        }
        if !self.hibernations.contains_key(&notice.peer_id)
            && self.hibernations.len() >= MAX_SYMBIOSOME_HIBERNATIONS
        {
            let expired_victim = self
                .hibernations
                .iter()
                .filter_map(|(&pid, h)| {
                    let end_s = h.start_unix_s.saturating_add(h.duration_secs);
                    (end_s < notice.start_unix_s).then_some((end_s, pid))
                })
                .min()
                .map(|(_, pid)| pid);
            if let Some(evict_pid) = expired_victim {
                self.hibernations.remove(&evict_pid);
            } else {
                return Err(DataError::Mbml(format!(
                    "SymbiosomeLedger hibernations capacity ({MAX_SYMBIOSOME_HIBERNATIONS}) reached"
                )));
            }
        }
        self.hibernations.insert(notice.peer_id, notice);
        self.commit_verified_machine()
    }

    pub fn record_bilateral_service(
        &mut self,
        provider: PeerId,
        consumer: PeerId,
        delta_carbon: u64,
        u_c_q16: u32,
        delta_phosphorus: u64,
        u_p_q16: u32,
    ) -> Result<u128, DataError> {
        if provider != self.local_peer && consumer != self.local_peer {
            return Err(DataError::Mbml("strict 1-hop service requires local_peer".into()));
        }
        let remote_peer = if provider == self.local_peer {
            consumer
        } else {
            provider
        };
        if !self.balances.contains_key(&remote_peer)
            && self.balances.len() >= MAX_SYMBIOSOME_BALANCES
        {
            let zero_victim = self
                .balances
                .iter()
                .find_map(|(&pid, b)| {
                    (b.credit_remote_to_local == 0 && b.credit_local_to_remote == 0).then_some(pid)
                });
            if let Some(evict_pid) = zero_victim {
                self.balances.remove(&evict_pid);
            } else {
                return Err(DataError::Mbml(format!(
                    "SymbiosomeLedger balances capacity ({MAX_SYMBIOSOME_BALANCES}) reached"
                )));
            }
        }
        let credit = compute_bilateral_credit(delta_carbon, u_c_q16, delta_phosphorus, u_p_q16);
        if provider == self.local_peer {
            let bal = self.balances.entry(consumer).or_default();
            bal.credit_local_to_remote = bal.credit_local_to_remote.saturating_add(credit);
        } else {
            let bal = self.balances.entry(provider).or_default();
            bal.credit_remote_to_local = bal.credit_remote_to_local.saturating_add(credit);
        }
        self.commit_verified_machine()?;
        Ok(credit)
    }

    #[must_use]
    pub fn egress_cap_for_peer(&self, remote_peer: &PeerId, requested_bytes: u64) -> u64 {
        let bal = self.balances.get(remote_peer).cloned().unwrap_or_default();
        proportional_egress_cap(requested_bytes, bal.credit_remote_to_local, bal.credit_local_to_remote, Q16_UNIT as u128)
    }

    #[must_use]
    pub fn balance(&self, remote_peer: &PeerId) -> BilateralBalance {
        self.balances.get(remote_peer).cloned().unwrap_or_default()
    }

    pub fn issue_audit_challenge(&self, owner_vrf: &EcvrfKeypair, epoch_h: u64, contract_id: &[u8; 32]) -> Result<[u8; 80], DataError> {
        let contract = self.contracts.get(contract_id).ok_or_else(|| DataError::Mbml("unknown contract_id".into()))?;
        if *owner_vrf.public_key() != contract.owner_ecvrf_vk {
            return Err(DataError::Mbml("owner_vrf key mismatch".into()));
        }
        Ok(owner_vrf.prove(&symbiosome_audit_vrf_input(epoch_h, contract_id))?.0)
    }

    pub fn audit_custodian_store(&mut self, store: &SymbiosomeShardStore, contract_id: &[u8; 32], epoch_h: u64, vrf_proof_pi: &[u8; 80]) -> Result<Vec<u8>, DataError> {
        let contract = self.contracts.get(contract_id).ok_or_else(|| DataError::Mbml("unknown contract_id".into()))?;
        if epoch_h < contract.start_epoch_h || epoch_h > contract.end_epoch_h {
            return Err(DataError::Mbml("audit epoch outside contract range".into()));
        }
        let resp = store.answer_ecvrf_audit(&contract.owner_ecvrf_vk, epoch_h, contract_id, vrf_proof_pi)?;
        let chunk_bytes = verify_ecvrf_audit_response(&contract.owner_ecvrf_vk, vrf_proof_pi, &contract.bao_root, &resp)?;
        if self
            .last_audited_epoch_h
            .get(contract_id)
            .is_none_or(|&last| epoch_h > last)
        {
            if !self.last_audited_epoch_h.contains_key(contract_id)
                && self.last_audited_epoch_h.len() >= MAX_SYMBIOSOME_LAST_AUDITED_EPOCHS
            {
                return Err(DataError::Mbml(format!(
                    "SymbiosomeLedger last_audited_epoch_h capacity ({MAX_SYMBIOSOME_LAST_AUDITED_EPOCHS}) reached"
                )));
            }
            self.last_audited_epoch_h.insert(*contract_id, epoch_h);
            self.consecutive_misses.remove(contract_id);
        } else if let Some(misses) = self.consecutive_misses.get_mut(contract_id) {
            // Stale out-of-order response (`epoch_h <= last_audited_epoch_h`): clear at most any
            // miss <= epoch_h while strictly preserving newer consecutive misses (`> epoch_h`).
            misses.retain(|(missed_ep, _, _)| *missed_ep > epoch_h);
            if misses.is_empty() {
                self.consecutive_misses.remove(contract_id);
            }
        }
        self.commit_verified_machine()?;
        Ok(chunk_bytes)
    }

    pub fn record_missed_audit(&mut self, contract_id: &[u8; 32], epoch_h: u64, vrf_proof_pi: [u8; 80], audit_ts_s: u64) -> Result<(u32, u32), DataError> {
        let contract = self.contracts.get(contract_id).ok_or_else(|| DataError::Mbml("unknown contract_id".into()))?;
        let (start_epoch_h, end_epoch_h, owner_ecvrf_vk, custodian_peer_id) = (
            contract.start_epoch_h,
            contract.end_epoch_h,
            contract.owner_ecvrf_vk,
            contract.custodian_peer_id,
        );
        if epoch_h < start_epoch_h || epoch_h > end_epoch_h {
            return Err(DataError::Mbml("missed audit epoch outside contract range".into()));
        }
        ecvrf_verify(
            &owner_ecvrf_vk,
            &symbiosome_audit_vrf_input(epoch_h, contract_id),
            &vrf_proof_pi,
        )?;
        let (has_last, last_ep) = match self.last_audited_epoch_h.get(contract_id) {
            Some(&last) => (true, last),
            None => (false, 0),
        };
        let hibernating_exempt = self
            .hibernations
            .get(&custodian_peer_id)
            .is_some_and(|hib| hib.covers_timestamp(audit_ts_s));
        let prev_misses = self
            .consecutive_misses
            .get(contract_id)
            .map_or(0, Vec::len);
        let Some((expected_next_misses, prob_q16)) = self.machine.evaluate_missed_audit_window(
            epoch_h,
            start_epoch_h,
            end_epoch_h,
            has_last,
            last_ep,
            hibernating_exempt,
            prev_misses,
        ) else {
            return Err(DataError::Mbml(format!(
                "non-monotonic missed audit epoch {epoch_h} <= last_audited_epoch_h"
            )));
        };
        if !self.last_audited_epoch_h.contains_key(contract_id)
            && self.last_audited_epoch_h.len() >= MAX_SYMBIOSOME_LAST_AUDITED_EPOCHS
        {
            return Err(DataError::Mbml(format!(
                "SymbiosomeLedger last_audited_epoch_h capacity ({MAX_SYMBIOSOME_LAST_AUDITED_EPOCHS}) reached"
            )));
        }
        if hibernating_exempt {
            self.last_audited_epoch_h.insert(*contract_id, epoch_h);
            self.commit_verified_machine()?;
            return Ok((0, 0));
        }
        if !self.consecutive_misses.contains_key(contract_id)
            && self.consecutive_misses.len() >= MAX_SYMBIOSOME_TRACKED_MISS_CONTRACTS
        {
            return Err(DataError::Mbml(format!(
                "SymbiosomeLedger consecutive_misses capacity ({MAX_SYMBIOSOME_TRACKED_MISS_CONTRACTS}) reached"
            )));
        }
        self.last_audited_epoch_h.insert(*contract_id, epoch_h);
        let misses = self.consecutive_misses.entry(*contract_id).or_default();
        while misses.len() >= MAX_SYMBIOSOME_CONSECUTIVE_MISSES_PER_CONTRACT {
            misses.remove(0);
        }
        misses.push((epoch_h, vrf_proof_pi, audit_ts_s));
        debug_assert_eq!(misses.len(), expected_next_misses);
        let count = misses.len() as u32;
        self.commit_verified_machine()?;
        Ok((count, prob_q16))
    }

    pub fn build_justified_discard_proof(&self, contract_id: &[u8; 32], owner_sk: &[u8]) -> Result<JustifiedDiscardProof, DataError> {
        let contract = self.contracts.get(contract_id).ok_or_else(|| DataError::Mbml("unknown contract_id".into()))?.clone();
        let misses = self.consecutive_misses.get(contract_id).ok_or_else(|| DataError::Mbml("no unexcused missed audits".into()))?;
        let audits: Vec<(u64, [u8; 80])> = misses.iter().map(|(e, pi, _)| (*e, *pi)).collect();
        let timestamps: Vec<u64> = misses.iter().map(|(_, _, ts)| *ts).collect();
        let hib = self.hibernations.get(&contract.custodian_peer_id).cloned();
        JustifiedDiscardProof::create_signed(contract, audits, timestamps, hib, owner_sk)
    }
}

#[cfg(test)]
mod sm35_mbml_audit_tests {
    use super::*;
    use mycelium_crypto::{CryptoSubstrate, Suite01Frodo1344SlhSha2, SuiteId};

    #[test]
    fn record_missed_audit_verifies_ecvrf_and_stale_audit_cannot_reset_newer_misses() {
        let (owner_vk, owner_sk) = Suite01Frodo1344SlhSha2.sig_keygen(&[0x11; 64]).unwrap();
        let (cust_vk, cust_sk) = Suite01Frodo1344SlhSha2.sig_keygen(&[0x22; 64]).unwrap();
        let owner_id = PeerId::from_device_vk(&owner_vk);
        let cust_id = PeerId::from_device_vk(&cust_vk);
        let owner_vrf = EcvrfKeypair::from_device_master_seed(&[0x33; 32]);
        let wrong_vrf = EcvrfKeypair::from_device_master_seed(&[0x44; 32]);

        let tmp_dir = std::env::temp_dir().join(format!(
            "mycelium-mbml-sm35-{}-{}",
            std::process::id(),
            12345
        ));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        let shard_store = SymbiosomeShardStore::open(&tmp_dir).unwrap();
        let contract_id = [0x77u8; 32];
        let payload = vec![0x5Au8; 4096];
        let bao_root = shard_store.store_shard(contract_id, &payload, None).unwrap();

        let contract = SymbiosomeContract::create_signed(
            contract_id,
            1,
            owner_id,
            SuiteId::Frodo1344SlhSha2.as_byte(),
            owner_vk,
            &owner_sk,
            *owner_vrf.public_key(),
            cust_id,
            SuiteId::Frodo1344SlhSha2.as_byte(),
            cust_vk,
            &cust_sk,
            bao_root,
            payload.len() as u64,
            10,
            30,
        )
        .unwrap();

        let mut ledger = SymbiosomeLedger::new(owner_id);
        ledger.register_contract(contract).unwrap();

        // 1. Forged ECVRF proof (or wrong epoch proof) is rejected in record_missed_audit!
        let bad_pi = wrong_vrf
            .prove(&symbiosome_audit_vrf_input(12, &contract_id))
            .unwrap()
            .0;
        assert!(ledger.record_missed_audit(&contract_id, 12, bad_pi, 1_700_000_100).is_err());
        let pi_ep12 = ledger
            .issue_audit_challenge(&owner_vrf, 12, &contract_id)
            .unwrap();
        // Proof for epoch 12 presented as epoch 13 fails VRF verification!
        assert!(ledger.record_missed_audit(&contract_id, 13, pi_ep12, 1_700_000_100).is_err());

        // 2. Valid missed audits at epochs 12 and 13 advance monotonic last_audited_epoch_h.
        let (cnt1, _) = ledger
            .record_missed_audit(&contract_id, 12, pi_ep12, 1_700_000_120)
            .unwrap();
        assert_eq!(cnt1, 1);
        assert_eq!(ledger.last_audited_epoch_h(&contract_id), Some(12));
        // Duplicate / non-monotonic missed audit at epoch <= 12 is rejected.
        assert!(ledger.record_missed_audit(&contract_id, 12, pi_ep12, 1_700_000_121).is_err());
        assert!(
            ledger
                .record_missed_audit(
                    &contract_id,
                    11,
                    ledger.issue_audit_challenge(&owner_vrf, 11, &contract_id).unwrap(),
                    1_700_000_110,
                )
                .is_err()
        );

        let pi_ep13 = ledger
            .issue_audit_challenge(&owner_vrf, 13, &contract_id)
            .unwrap();
        let (cnt2, _) = ledger
            .record_missed_audit(&contract_id, 13, pi_ep13, 1_700_000_130)
            .unwrap();
        assert_eq!(cnt2, 2);
        assert_eq!(ledger.consecutive_miss_count(&contract_id), 2);

        // 3. Stale out-of-order successful audit response for epoch 10 (< 12, 13) MUST NOT wipe misses 12 & 13!
        let pi_ep10 = ledger
            .issue_audit_challenge(&owner_vrf, 10, &contract_id)
            .unwrap();
        let _ = ledger
            .audit_custodian_store(&shard_store, &contract_id, 10, &pi_ep10)
            .unwrap();
        assert_eq!(ledger.last_audited_epoch_h(&contract_id), Some(13));
        assert_eq!(ledger.consecutive_miss_count(&contract_id), 2);

        // 4. Newer successful audit at epoch 14 (> 13) resets consecutive_misses cleanly.
        let pi_ep14 = ledger
            .issue_audit_challenge(&owner_vrf, 14, &contract_id)
            .unwrap();
        let _ = ledger
            .audit_custodian_store(&shard_store, &contract_id, 14, &pi_ep14)
            .unwrap();
        assert_eq!(ledger.last_audited_epoch_h(&contract_id), Some(14));
        assert_eq!(ledger.consecutive_miss_count(&contract_id), 0);
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
