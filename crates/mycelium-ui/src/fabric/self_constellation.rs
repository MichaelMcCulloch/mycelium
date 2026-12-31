// SPDX-License-Identifier: AGPL-3.0-or-later
//! Sovereign Constellation Manifest Merge, Device Provisioning, Revocation & Recovery Adoption
//! (`fabric::self_constellation`).
//!
//! Pure acyclic leaf module (`types + port -> self_constellation -> kernel`).

use std::collections::{BTreeMap, BTreeSet};

use mycelium_caps::{CAP_ADMIN_ROTATE, POSTURE_UNATTESTED_SOFTWARE, authorize_principal_speaks_for_kernel};

use super::port::{
    FabricIdentityAnchor, IncomingManifestEpochOrder, ProvisionDeviceRequest,
    make_local_constellation_entry, merge_constellation_device_entries,
};
use super::types::{
    AttestationPosture, CapabilityRights, DeviceId, DeviceLabel, HlcPhysicalMs, ManifestEpoch,
    MlDsaSigningKey, MlDsaVerifyingKey, MlKemDecapsKey, MlKemEncapsKey, OpaqueRecordPayload,
    PreimageMasterSeed, RootId, VerifiedDeviceManifest,
};
use crate::constellation::{ConstellationDeviceEntry, SignedDeviceManifest};
use crate::error::UiError;
use crate::verified_kernels::MAX_CONSTELLATION_DEVICES;

/// Outcome of merging an incoming verified sibling [`SignedDeviceManifest`] for `local_root_id`.
pub(crate) struct SiblingManifestMergeOutcome {
    pub merged_revoked: BTreeSet<[u8; 32]>,
    pub updated_local_manifest: Option<SignedDeviceManifest>,
    pub newly_signed_manifest: Option<SignedDeviceManifest>,
    pub mark_anchor_dirty: bool,
    pub mark_root_dirty: bool,
    pub mark_all_rateless_dirty: bool,
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn merge_sibling_constellation_manifest(
    local_root_id: RootId,
    local_peer_id: DeviceId,
    local_suite03_vk: &MlDsaVerifyingKey,
    local_suite03_sk: &MlDsaSigningKey,
    local: &SignedDeviceManifest,
    verified: &VerifiedDeviceManifest,
    now_ms: HlcPhysicalMs,
) -> SiblingManifestMergeOutcome {
    let incoming = verified.as_inner();
    let merged_revoked: BTreeSet<[u8; 32]> =
        local.revoked_device_ids.iter().chain(incoming.revoked_device_ids.iter()).copied().collect();
    let epoch_order = if incoming.epoch > local.epoch {
        IncomingManifestEpochOrder::Newer
    } else {
        IncomingManifestEpochOrder::EqualOrOlder
    };
    let mut merged_devices_map: BTreeMap<[u8; 32], ConstellationDeviceEntry> = BTreeMap::new();
    for d in &local.devices {
        if !merged_revoked.contains(&d.device_id) && merged_devices_map.len() < MAX_CONSTELLATION_DEVICES {
            merged_devices_map.insert(d.device_id, d.clone());
        }
    }
    for d in &incoming.devices {
        if merged_revoked.contains(&d.device_id) {
            continue;
        }
        if let Some(existing) = merged_devices_map.get(&d.device_id) {
            let merged_entry = merge_constellation_device_entries(existing, d, epoch_order);
            merged_devices_map.insert(d.device_id, merged_entry);
        } else if merged_devices_map.len() < MAX_CONSTELLATION_DEVICES {
            merged_devices_map.insert(d.device_id, d.clone());
        }
    }

    if merged_revoked.contains(local_peer_id.as_bytes()) {
        let adopt = !incoming.devices.is_empty()
            && (incoming.epoch >= local.epoch || incoming.is_device_revoked(local_peer_id.as_bytes()));
        return SiblingManifestMergeOutcome {
            merged_revoked,
            updated_local_manifest: adopt.then(|| incoming.clone()),
            newly_signed_manifest: None,
            mark_anchor_dirty: false,
            mark_root_dirty: adopt,
            mark_all_rateless_dirty: false,
        };
    }

    if merged_devices_map.is_empty() {
        return SiblingManifestMergeOutcome {
            merged_revoked,
            updated_local_manifest: None,
            newly_signed_manifest: None,
            mark_anchor_dirty: false,
            mark_root_dirty: false,
            mark_all_rateless_dirty: false,
        };
    }

    let local_map: BTreeMap<[u8; 32], &ConstellationDeviceEntry> =
        local.devices.iter().map(|d| (d.device_id, d)).collect();
    let incoming_map: BTreeMap<[u8; 32], &ConstellationDeviceEntry> =
        incoming.devices.iter().map(|d| (d.device_id, d)).collect();
    let local_rev: BTreeSet<[u8; 32]> = local.revoked_device_ids.iter().copied().collect();
    let incoming_rev: BTreeSet<[u8; 32]> = incoming.revoked_device_ids.iter().copied().collect();

    let matches_local = merged_revoked == local_rev
        && merged_devices_map.len() == local_map.len()
        && merged_devices_map.iter().all(|(k, v)| local_map.get(k) == Some(&v));
    let matches_incoming = merged_revoked == incoming_rev
        && merged_devices_map.len() == incoming_map.len()
        && merged_devices_map.iter().all(|(k, v)| incoming_map.get(k) == Some(&v));

    if matches_local {
        let adopt_higher = matches_incoming && incoming.epoch > local.epoch;
        return SiblingManifestMergeOutcome {
            merged_revoked,
            updated_local_manifest: adopt_higher.then(|| incoming.clone()),
            newly_signed_manifest: None,
            mark_anchor_dirty: adopt_higher,
            mark_root_dirty: false,
            mark_all_rateless_dirty: false,
        };
    }

    if matches_incoming && incoming.epoch >= local.epoch {
        return SiblingManifestMergeOutcome {
            merged_revoked,
            updated_local_manifest: Some(incoming.clone()),
            newly_signed_manifest: None,
            mark_anchor_dirty: true,
            mark_root_dirty: true,
            mark_all_rateless_dirty: false,
        };
    }

    let next_ep = ManifestEpoch::new(local.epoch.max(incoming.epoch).saturating_add(1));
    let next_devices: Vec<ConstellationDeviceEntry> = merged_devices_map.into_values().collect();
    let next_revoked: Vec<[u8; 32]> = merged_revoked.iter().copied().collect();
    if let Ok(signed) = SignedDeviceManifest::sign(
        *local_root_id.as_bytes(),
        local_suite03_vk.as_bytes().to_vec(),
        local_suite03_sk.as_bytes(),
        next_ep.get(),
        now_ms.get(),
        next_devices,
        next_revoked,
    ) {
        return SiblingManifestMergeOutcome {
            merged_revoked,
            updated_local_manifest: Some(signed.clone()),
            newly_signed_manifest: Some(signed),
            mark_anchor_dirty: true,
            mark_root_dirty: false,
            mark_all_rateless_dirty: true,
        };
    }
    SiblingManifestMergeOutcome {
        merged_revoked,
        updated_local_manifest: None,
        newly_signed_manifest: None,
        mark_anchor_dirty: false,
        mark_root_dirty: false,
        mark_all_rateless_dirty: false,
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn sign_provisioned_device_manifest(
    local_root_id: RootId,
    local_cap_rights: CapabilityRights,
    local_posture_tier: AttestationPosture,
    local_suite03_vk: &MlDsaVerifyingKey,
    local_suite03_sk: &MlDsaSigningKey,
    local_preimage_master_seed: &PreimageMasterSeed,
    current_manifest: &SignedDeviceManifest,
    req: ProvisionDeviceRequest,
    now_ms: HlcPhysicalMs,
) -> Result<SignedDeviceManifest, UiError> {
    if !authorize_principal_speaks_for_kernel(
        true,
        false,
        true,
        local_cap_rights.bits(),
        CAP_ADMIN_ROTATE,
        local_posture_tier.as_u8(),
        POSTURE_UNATTESTED_SOFTWARE,
    ) {
        return Err(UiError::InvalidIpcRequest(
            "local device lacks CAP_ADMIN_ROTATE to provision constellation devices".into(),
        ));
    }
    let expected_did = DeviceId::from_raw_bytes(*blake3::hash(req.device_sig_vk.as_bytes()).as_bytes());
    if expected_did != req.device_id {
        return Err(UiError::InvalidIpcRequest("device_id does not match BLAKE3(device_sig_vk)".into()));
    }
    if current_manifest.is_device_revoked(req.device_id.as_bytes()) {
        return Err(UiError::InvalidIpcRequest("cannot re-provision a revoked device".into()));
    }
    let entry = make_local_constellation_entry(
        local_root_id,
        req.device_id,
        local_preimage_master_seed,
        OpaqueRecordPayload::from_slice(req.device_sig_vk.as_bytes()),
        OpaqueRecordPayload::from_slice(req.static_kem_ek.as_bytes()),
        req.label,
        now_ms,
        req.cap_rights,
        req.posture_tier,
    );
    let mut next_devices: Vec<ConstellationDeviceEntry> = current_manifest
        .devices
        .iter()
        .filter(|d| d.device_id != *req.device_id.as_bytes())
        .cloned()
        .collect();
    if next_devices.len() >= MAX_CONSTELLATION_DEVICES {
        return Err(UiError::InvalidIpcRequest("constellation device capacity reached".into()));
    }
    next_devices.push(entry);
    SignedDeviceManifest::sign(
        *local_root_id.as_bytes(),
        local_suite03_vk.as_bytes().to_vec(),
        local_suite03_sk.as_bytes(),
        current_manifest.epoch.saturating_add(1),
        now_ms.get(),
        next_devices,
        current_manifest.revoked_device_ids.clone(),
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn sign_revoked_device_manifest(
    local_root_id: RootId,
    local_peer_id: DeviceId,
    local_cap_rights: CapabilityRights,
    local_posture_tier: AttestationPosture,
    local_suite03_vk: &MlDsaVerifyingKey,
    local_suite03_sk: &MlDsaSigningKey,
    current_manifest: &SignedDeviceManifest,
    target_device_id: DeviceId,
    now_ms: HlcPhysicalMs,
) -> Result<SignedDeviceManifest, UiError> {
    if !authorize_principal_speaks_for_kernel(
        true,
        false,
        true,
        local_cap_rights.bits(),
        CAP_ADMIN_ROTATE,
        local_posture_tier.as_u8(),
        POSTURE_UNATTESTED_SOFTWARE,
    ) {
        return Err(UiError::InvalidIpcRequest(
            "local device lacks CAP_ADMIN_ROTATE to revoke constellation devices".into(),
        ));
    }
    if target_device_id == local_peer_id {
        return Err(UiError::InvalidIpcRequest("cannot revoke the current device".into()));
    }
    if !current_manifest.devices.iter().any(|d| d.device_id == *target_device_id.as_bytes()) {
        return Err(UiError::InvalidIpcRequest("device not found in constellation".into()));
    }
    let next_devices: Vec<_> = current_manifest
        .devices
        .iter()
        .filter(|d| d.device_id != *target_device_id.as_bytes())
        .cloned()
        .collect();
    if next_devices.is_empty() {
        return Err(UiError::InvalidIpcRequest("cannot leave constellation with zero active devices".into()));
    }
    let mut next_revoked = current_manifest.revoked_device_ids.clone();
    if !next_revoked.contains(target_device_id.as_bytes()) {
        next_revoked.push(*target_device_id.as_bytes());
    }
    SignedDeviceManifest::sign(
        *local_root_id.as_bytes(),
        local_suite03_vk.as_bytes().to_vec(),
        local_suite03_sk.as_bytes(),
        current_manifest.epoch.saturating_add(1),
        now_ms.get(),
        next_devices,
        next_revoked,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn sign_adopted_recovered_manifest(
    anchor: &FabricIdentityAnchor,
    local_peer_id: DeviceId,
    local_device_sig_vk: &MlDsaVerifyingKey,
    local_kem_pair: Option<&(MlKemEncapsKey, MlKemDecapsKey)>,
    current_local_manifest: &SignedDeviceManifest,
    is_local_pid_revoked: bool,
    device_label: Option<DeviceLabel>,
    local_cap_rights: CapabilityRights,
    local_posture_tier: AttestationPosture,
    now_ms: HlcPhysicalMs,
) -> Result<(SignedDeviceManifest, Vec<[u8; 32]>), UiError> {
    if anchor.suite03_vk.derive_root_id() != anchor.root_id {
        return Err(UiError::InvalidIpcRequest(
            "recovered identity anchor root_id does not match suite03_vk".into(),
        ));
    }
    let (base_epoch, mut next_devices, base_revoked): (u64, Vec<ConstellationDeviceEntry>, Vec<[u8; 32]>) =
        if anchor.device_manifest_cbor.as_bytes().is_empty() {
            (0, Vec::new(), Vec::new())
        } else {
            let parsed: SignedDeviceManifest =
                ciborium::from_reader(anchor.device_manifest_cbor.as_bytes()).map_err(|e| {
                    UiError::InvalidIpcRequest(format!("invalid recovered device manifest CBOR: {e}"))
                })?;
            let verified = VerifiedDeviceManifest::verify(parsed)?;
            if verified.root_id() != anchor.root_id {
                return Err(UiError::InvalidIpcRequest(
                    "recovered device manifest root_id does not match anchor".into(),
                ));
            }
            let m = verified.into_inner();
            (m.epoch, m.devices, m.revoked_device_ids)
        };

    let local_pid_bytes = *local_peer_id.as_bytes();
    if base_revoked.contains(&local_pid_bytes) || is_local_pid_revoked {
        return Err(UiError::InvalidIpcRequest(
            "local device is revoked in recovered constellation manifest".into(),
        ));
    }
    if !next_devices.iter().any(|d| d.device_id == local_pid_bytes) {
        if next_devices.len() >= MAX_CONSTELLATION_DEVICES {
            return Err(UiError::InvalidIpcRequest(
                "recovered constellation device capacity reached".into(),
            ));
        }
        let fallback_kem = local_kem_pair.map(|(ek, _)| ek.as_bytes().to_vec()).unwrap_or_default();
        let (kem_ek, sig_vk) = current_local_manifest
            .devices
            .iter()
            .find(|d| d.device_id == local_pid_bytes)
            .map_or_else(
                || (fallback_kem.clone(), local_device_sig_vk.as_bytes().to_vec()),
                |d| {
                    (
                        if d.static_kem_ek.is_empty() { fallback_kem.clone() } else { d.static_kem_ek.clone() },
                        d.device_sig_vk.clone(),
                    )
                },
            );
        next_devices.push(make_local_constellation_entry(
            anchor.root_id,
            local_peer_id,
            &anchor.preimage_master_seed,
            OpaqueRecordPayload::from_vec(sig_vk),
            OpaqueRecordPayload::from_vec(kem_ek),
            device_label.unwrap_or_default(),
            now_ms,
            local_cap_rights,
            local_posture_tier,
        ));
    }
    let next_epoch = ManifestEpoch::new(base_epoch.saturating_add(1));
    let signed = SignedDeviceManifest::sign(
        *anchor.root_id.as_bytes(),
        anchor.suite03_vk.as_bytes().to_vec(),
        anchor.suite03_sk.as_bytes(),
        next_epoch.get(),
        now_ms.get(),
        next_devices,
        base_revoked.clone(),
    )?;
    Ok((signed, base_revoked))
}
