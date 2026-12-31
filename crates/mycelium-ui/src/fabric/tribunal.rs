// SPDX-License-Identifier: AGPL-3.0-or-later
//! Bounded Pseudonym RLN Flood-Slashing, Silent IndictmentBao-Root Tracking, and
//! Tier-3 Voucher-Chain EigenTrust Slashing (`fabric::tribunal`).
//!
//! Pure acyclic leaf module (`types + port -> tribunal -> kernel`).

use std::collections::{BTreeMap, BTreeSet};

use mycelium_crypto::pseudonym::{
    LocalFloodSlash, PseudonymPrincipalId, RlnBurstWindow, RlnShare, recover_rln_secret_from_shares,
    verify_flood_slash, verify_rln_share,
};

use super::port::{EigenTrustNetworkPort, NetworkTrustPort, bounded_btree_set_insert};
use super::types::{BaoRootDigest, DeviceId, KeyImage32, RecordCount, RootId, VoucherChain};
use crate::constellation::SignedDeviceManifest;
use crate::verified_fabric_fsm::{MAX_KERNEL_BLOCKED_PSEUDONYMS, MAX_PURGED_BAO_ROOTS};

const MAX_RLN_CACHE_BUCKETS: usize = 256;
const MAX_RLN_SHARES_PER_BUCKET: usize = 16;
const MAX_SLASHED_PSEUDONYMS: usize = 1_024;

/// Bounded per-kernel pseudonym block, RLN share recovery, flood-slash, and indicted Bao-root state.
#[derive(Clone, Debug, Default)]
pub(crate) struct PseudonymTribunalState {
    blocked_pseudonyms: BTreeSet<PseudonymPrincipalId>,
    rln_share_cache: BTreeMap<(KeyImage32, RlnBurstWindow), Vec<RlnShare>>,
    slashed_pseudonyms: BTreeMap<(KeyImage32, RlnBurstWindow), LocalFloodSlash>,
    indicted_bao_roots: BTreeSet<[u8; 32]>,
}

impl PseudonymTribunalState {
    #[must_use]
    pub(crate) fn from_persisted(
        blocked: BTreeSet<PseudonymPrincipalId>,
        slashed: Vec<(KeyImage32, RlnBurstWindow, LocalFloodSlash)>,
        indicted_roots: BTreeSet<[u8; 32]>,
    ) -> Self {
        let blocked_pseudonyms: BTreeSet<PseudonymPrincipalId> =
            blocked.into_iter().take(MAX_KERNEL_BLOCKED_PSEUDONYMS).collect();
        let slashed_pseudonyms: BTreeMap<(KeyImage32, RlnBurstWindow), LocalFloodSlash> = slashed
            .into_iter()
            .filter(|(_, _, s)| verify_flood_slash(s))
            .take(MAX_SLASHED_PSEUDONYMS)
            .map(|(ki, win, s)| ((ki, win), s))
            .collect();
        let indicted_bao_roots: BTreeSet<[u8; 32]> = indicted_roots
            .into_iter()
            .filter(|r| *r != [0u8; 32])
            .take(MAX_PURGED_BAO_ROOTS)
            .collect();
        Self {
            blocked_pseudonyms,
            rln_share_cache: BTreeMap::new(),
            slashed_pseudonyms,
            indicted_bao_roots,
        }
    }

    #[inline]
    #[must_use]
    pub(crate) fn blocked_pseudonyms(&self) -> &BTreeSet<PseudonymPrincipalId> {
        &self.blocked_pseudonyms
    }

    #[inline]
    #[must_use]
    pub(crate) fn slashed_pseudonyms(&self) -> &BTreeMap<(KeyImage32, RlnBurstWindow), LocalFloodSlash> {
        &self.slashed_pseudonyms
    }

    #[inline]
    #[must_use]
    pub(crate) fn indicted_bao_roots(&self) -> &BTreeSet<[u8; 32]> {
        &self.indicted_bao_roots
    }

    #[inline]
    #[must_use]
    pub(crate) fn is_bao_root_indicted(&self, root: &[u8; 32]) -> bool {
        *root != [0u8; 32] && self.indicted_bao_roots.contains(root)
    }

    pub(crate) fn record_indicted_bao_roots(&mut self, roots: &[BaoRootDigest]) {
        for root in roots {
            if !root.is_zero() {
                let _ = bounded_btree_set_insert(
                    &mut self.indicted_bao_roots,
                    root.into_bytes(),
                    super::types::TableSlotCap::new(MAX_PURGED_BAO_ROOTS),
                );
            }
        }
    }

    #[inline]
    #[must_use]
    pub(crate) fn is_pseudonym_blocked(&self, principal: PseudonymPrincipalId) -> bool {
        self.blocked_pseudonyms.contains(&principal)
    }

    #[inline]
    #[must_use]
    pub(crate) fn is_pseudonym_slashed_or_blocked(&self, key_image: KeyImage32, burst_window: RlnBurstWindow) -> bool {
        self.blocked_pseudonyms.contains(&key_image.pseudonym_principal_id())
            || self.slashed_pseudonyms.contains_key(&(key_image, burst_window))
    }

    #[must_use]
    pub(crate) fn is_author_pseudonym_blocked_or_slashed(&self, author_root: RootId) -> bool {
        let principal = PseudonymPrincipalId(*author_root.as_bytes());
        self.blocked_pseudonyms.contains(&principal)
            || self.slashed_pseudonyms.keys().any(|(ki, _)| ki.pseudonym_principal_id() == principal)
    }

    pub(crate) fn block_principal(&mut self, principal: PseudonymPrincipalId) {
        let _ = bounded_btree_set_insert(
            &mut self.blocked_pseudonyms,
            principal,
            super::types::TableSlotCap::new(MAX_KERNEL_BLOCKED_PSEUDONYMS),
        );
        self.rln_share_cache.retain(|(ki, _), _| ki.pseudonym_principal_id() != principal);
    }

    pub(crate) fn admit_flood_slash(&mut self, slash: LocalFloodSlash) -> bool {
        if !verify_flood_slash(&slash) {
            return false;
        }
        let key = (KeyImage32::from_raw_bytes(slash.key_image), slash.burst_window);
        if self.slashed_pseudonyms.contains_key(&key) {
            return false;
        }
        if self.slashed_pseudonyms.len() >= MAX_SLASHED_PSEUDONYMS {
            if let Some(oldest) = self.slashed_pseudonyms.keys().min_by_key(|(_, win)| win.0).copied() {
                self.slashed_pseudonyms.remove(&oldest);
            }
        }
        self.slashed_pseudonyms.insert(key, slash);
        self.rln_share_cache.remove(&key);
        true
    }

    /// Records a verified RLN share; returns `(Some(slash), newly_admitted)` once `K + 1` shares recover `a_0`.
    pub(crate) fn record_rln_share(&mut self, key_image: KeyImage32, share: RlnShare) -> (Option<LocalFloodSlash>, bool) {
        if !verify_rln_share(&share, key_image.as_bytes()) {
            return (None, false);
        }
        let bucket_key = (key_image, share.burst_window);
        if let Some(existing) = self.slashed_pseudonyms.get(&bucket_key) {
            return (Some(existing.clone()), false);
        }
        if !self.rln_share_cache.contains_key(&bucket_key) && self.rln_share_cache.len() >= MAX_RLN_CACHE_BUCKETS {
            if let Some(oldest_key) = self.rln_share_cache.keys().min_by_key(|(_, win)| win.0).copied() {
                self.rln_share_cache.remove(&oldest_key);
            }
        }
        let shares = self.rln_share_cache.entry(bucket_key).or_default();
        if !shares.iter().any(|s| s.x_scalar == share.x_scalar) && shares.len() < MAX_RLN_SHARES_PER_BUCKET {
            shares.push(share);
        }
        if let Some(slash) = recover_rln_secret_from_shares(shares, key_image.0).ok().flatten() {
            let admitted = self.admit_flood_slash(slash.clone());
            return (Some(slash), admitted);
        }
        (None, false)
    }
}

/// Resolves all known device limbs for `accused` and `vouchers` and applies Tier-3 EigenTrust slashing.
pub(crate) fn execute_tier3_voucher_chain_slash(
    accused: RootId,
    local_root_id: RootId,
    revoke_globally: bool,
    vouchers: &VoucherChain,
    peer_device_manifests: &BTreeMap<RootId, SignedDeviceManifest>,
    extra_known_devices: &BTreeMap<RootId, Vec<DeviceId>>,
    network_trust: &EigenTrustNetworkPort,
) -> (RecordCount, Vec<DeviceId>) {
    let known_devices_for = |rid: RootId| -> Vec<DeviceId> {
        let mut set = BTreeSet::new();
        if let Some(m) = peer_device_manifests.get(&rid) {
            for d in &m.devices {
                set.insert(DeviceId::from_raw_bytes(d.device_id));
            }
        }
        if let Some(extra) = extra_known_devices.get(&rid) {
            set.extend(extra.iter().copied());
        }
        set.into_iter().collect()
    };
    let mut severed_devices = Vec::new();
    if revoke_globally && accused != local_root_id {
        severed_devices.push(DeviceId::from_raw_bytes(*accused.as_bytes()));
        for did in known_devices_for(accused) {
            if !severed_devices.contains(&did) {
                severed_devices.push(did);
            }
        }
    }
    let mut slashed = network_trust.apply_tier3_indictment_slash(accused, vouchers);
    for &did in &severed_devices {
        let dev_as_root = RootId::from_raw_bytes(*did.as_bytes());
        if dev_as_root != accused {
            let limb_slashed = network_trust.apply_tier3_indictment_slash(dev_as_root, &VoucherChain::default());
            if limb_slashed.get() > slashed.get() {
                slashed = limb_slashed;
            }
        }
    }
    let voucher_limb_lists: Vec<Vec<RootId>> = vouchers
        .as_slice()
        .iter()
        .map(|&v_rid| {
            known_devices_for(v_rid)
                .into_iter()
                .map(|did| RootId::from_raw_bytes(*did.as_bytes()))
                .filter(|&d| d != v_rid)
                .collect()
        })
        .collect();
    let max_voucher_limbs = voucher_limb_lists.iter().map(Vec::len).max().unwrap_or(0);
    for limb_idx in 0..max_voucher_limbs {
        let mut any_distinct = false;
        let hop_chain: Vec<RootId> = voucher_limb_lists
            .iter()
            .map(|limbs| {
                if let Some(&d) = limbs.get(limb_idx) {
                    any_distinct = true;
                    d
                } else {
                    accused
                }
            })
            .collect();
        if any_distinct {
            let vc = VoucherChain::new(hop_chain);
            let limb_slashed = network_trust.apply_tier3_indictment_slash(accused, &vc);
            if limb_slashed.get() > slashed.get() {
                slashed = limb_slashed;
            }
        }
    }
    (slashed, severed_devices)
}
