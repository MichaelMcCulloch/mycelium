//! Elephant-before-Rider Perceptual Symbiosis Aura Classifier backed by [`crate::verified_kernels::classify_symbiosis_aura_kernel`].
use serde::{Deserialize, Serialize};
use crate::verified_kernels::{MBML_DEFECTOR_Q16, MBML_GOOD_Q16, classify_symbiosis_aura_kernel};
/// Q16.16 unit (`1.0` reciprocity ratio) required for Solid Crystalline Ring.
pub const MBML_GOOD_RATIO_Q16: u32 = MBML_GOOD_Q16;
/// Q16.16 ceiling (`0.30 * 65536 = 19660.8 -> 19661`) so `< 19_661` strictly indicates
pub const MBML_DEFECTOR_RATIO_Q16: u32 = MBML_DEFECTOR_Q16;
/// Hardware/software identity attestation tier of the peer.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)] pub enum AttestationTier {
    /// Hardware TPM / Secure Enclave attested node.
    HardwareBacked,
    /// Inherited attestation via local `SELF_MESH` root chain.
    SelfMeshInherited,
    /// Standalone software-only node (`Missing-Self` clamped at `tau <= 0.08`).
    SoftwareOnlyUnlinked,
}
/// Layer 3 EigenTrust peer standing used by the Aura classifier.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)] pub enum PeerStanding {
    /// Attested peer meeting `TAU_TRUSTED_Q32` (`0.1500`).
    Good,
    /// Probationary / below-threshold peer.
    Probationary,
    /// Excised / revoked / DAMP-slashed peer.
    Bad, } impl From<mycelium_trust::Standing> for PeerStanding {
    fn from(value: mycelium_trust::Standing) -> Self {
        match value {
            mycelium_trust::Standing::Good => Self::Good,
            mycelium_trust::Standing::Probationary | mycelium_trust::Standing::MissingSelf => { Self::Probationary }
            mycelium_trust::Standing::Bad => Self::Bad,
        }
    }
}
/// Mandatory reason attached to [`AuraBadgeState::AmberQuarantinedGate`].
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)] pub enum QuarantineReason {
    /// Capability delegation chain is invalid, expired, or tombstoned via `CapRevoke`.
    InvalidOrRevokedCapChain,
    /// Peer EigenTrust standing is [`PeerStanding::Bad`].
    BadStanding,
    /// Peer bilateral MBML exchange ratio fell below `0.30` (`< 19_661` in Q16.16).
    MetabolicDefector {
        /// Observed bilateral exchange ratio in Q16.16.
        mbml_ratio_q16: u32,
    },
}
/// Perceptual Symbiosis Aura badge rendered in the immutable outer shell gutter
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)] #[serde(tag = "variant")] pub enum AuraBadgeState {
    /// `Standing::Good`, hardware/self-mesh attested, `mbml_ratio_q16 >= 65_536`,
    SolidCrystallineRing {
        /// Mandatory 2-hop FoAF voucher provenance pill when `hop_depth >= 2`.
        voucher_provenance: Option<String>,
    },
    /// `19_661 <= mbml_ratio_q16 < 65_536` or `Standing::Probationary` (attested).
    ProbationarySubtleRing {
        /// Mandatory 2-hop FoAF voucher provenance pill when `hop_depth >= 2`.
        voucher_provenance: Option<String>,
    },
    /// `SoftwareOnlyUnlinked` (`tau <= 0.08`), `mbml_ratio_q16 >= 19_661`, `capchain_valid == true`.
    HollowDashedMembrane,
    /// `!capchain_valid || standing == Bad || mbml_ratio_q16 < 19_661`, forcing the
    AmberQuarantinedGate {
        /// Deterministic quarantine trigger.
        reason: QuarantineReason,
    },
}
impl AuraBadgeState {
    /// Canonical variant name matching `assets/app.js` `AURA_METADATA`.
    #[must_use] pub const fn js_variant_name(&self) -> &'static str {
        match self {
            Self::SolidCrystallineRing { .. } => "SolidCrystallineRing", Self::ProbationarySubtleRing { .. } => "ProbationarySubtleRing",
            Self::HollowDashedMembrane => "HollowDashedMembrane", Self::AmberQuarantinedGate { .. } => "AmberQuarantinedDialogGate",
        }
    }
    /// Returns `true` when the shell MUST collapse content behind a click-through `<dialog>` gate.
    #[must_use] pub const fn requires_click_through_dialog(&self) -> bool { matches!(self, Self::AmberQuarantinedGate { .. }) }
    /// Returns `true` when a 2-hop FoAF voucher pill must be displayed.
    #[must_use] pub const fn show_foaf_voucher_pill(&self) -> bool {
        match self {
            Self::SolidCrystallineRing { voucher_provenance }
            | Self::ProbationarySubtleRing { voucher_provenance } => voucher_provenance.is_some(),
            Self::HollowDashedMembrane | Self::AmberQuarantinedGate { .. } => false,
        }
    }
}
/// Scalar Copy classification backed by [`crate::verified_kernels::classify_symbiosis_aura_kernel`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)] pub enum SymbiosisAuraScalar {
    /// `SolidCrystallineRing`
    SolidCrystallineRing {
        /// `true` iff `hop_depth >= 2`.
        show_foaf_voucher_pill: bool,
    },
    /// `ProbationarySubtleRing`
    ProbationarySubtleRing {
        /// `true` iff `hop_depth >= 2`.
        show_foaf_voucher_pill: bool,
    },
    /// `HollowDashedMembrane`
    HollowDashedMembrane,
    /// `AmberQuarantinedDialogGate`
    AmberQuarantinedDialogGate {
        /// Always `true` when quarantined.
        requires_click_through_dialog: bool,
    },
}
/// Untrusted peer-authored payload envelope that MUST have zero influence on Aura classification.
#[derive(Copy, Clone, Debug, PartialEq, Eq)] pub struct UntrustedRoomEnvelope {
    /// Untrusted Room payload digest.
    pub room_payload_hash: u64,
    /// Untrusted Wasm applet view-model digest.
    pub applet_viewmodel_hash: u64,
    /// Untrusted claimed aura tag spoofed by peer payload.
    pub claimed_aura_tag: u8,
}
/// Pure scalar Aura classifier backed by [`crate::verified_kernels::classify_symbiosis_aura_kernel`].
#[must_use] pub const fn classify_symbiosis_aura_scalar(
    attestation: AttestationTier, standing: PeerStanding, mbml_ratio_q16: u32, capchain_valid: bool, hop_depth: u8,
) -> SymbiosisAuraScalar {
    let tier_code = match attestation {
        AttestationTier::HardwareBacked => 0,
        AttestationTier::SelfMeshInherited => 1,
        AttestationTier::SoftwareOnlyUnlinked => 2,
    };
    let standing_code = match standing {
        PeerStanding::Good => 0,
        PeerStanding::Probationary => 1,
        PeerStanding::Bad => 2,
    };
    let (variant, show_pill) = classify_symbiosis_aura_kernel(
        tier_code, standing_code, mbml_ratio_q16, capchain_valid, hop_depth, 0, 0, 0,
    );
    match variant {
        0 => SymbiosisAuraScalar::SolidCrystallineRing { show_foaf_voucher_pill: show_pill },
        1 => SymbiosisAuraScalar::ProbationarySubtleRing { show_foaf_voucher_pill: show_pill },
        2 => SymbiosisAuraScalar::HollowDashedMembrane,
        _ => SymbiosisAuraScalar::AmberQuarantinedDialogGate { requires_click_through_dialog: true },
    }
}
/// Scalar Room-card Aura classifier that explicitly ignores untrusted peer payloads.
#[must_use] pub const fn classify_room_card_aura_scalar(
    attestation: AttestationTier, standing: PeerStanding, mbml_ratio_q16: u32, capchain_valid: bool, hop_depth: u8, untrusted: &UntrustedRoomEnvelope,
) -> SymbiosisAuraScalar {
    let tier_code = match attestation {
        AttestationTier::HardwareBacked => 0,
        AttestationTier::SelfMeshInherited => 1,
        AttestationTier::SoftwareOnlyUnlinked => 2,
    };
    let standing_code = match standing {
        PeerStanding::Good => 0,
        PeerStanding::Probationary => 1,
        PeerStanding::Bad => 2,
    };
    let (variant, show_pill) = classify_symbiosis_aura_kernel(
        tier_code,
        standing_code,
        mbml_ratio_q16,
        capchain_valid,
        hop_depth,
        untrusted.room_payload_hash,
        untrusted.applet_viewmodel_hash,
        untrusted.claimed_aura_tag,
    );
    match variant {
        0 => SymbiosisAuraScalar::SolidCrystallineRing { show_foaf_voucher_pill: show_pill },
        1 => SymbiosisAuraScalar::ProbationarySubtleRing { show_foaf_voucher_pill: show_pill },
        2 => SymbiosisAuraScalar::HollowDashedMembrane,
        _ => SymbiosisAuraScalar::AmberQuarantinedDialogGate { requires_click_through_dialog: true },
    }
}
/// Full [`AuraBadgeState`] classifier with 2-hop FoAF voucher provenance enforcement.
#[must_use] pub fn classify_symbiosis_aura(
    attestation: AttestationTier, standing: PeerStanding, mbml_ratio_q16: u32, capchain_valid: bool, hop_depth: u8, voucher_handle: Option<&str>,
) -> AuraBadgeState {
    match classify_symbiosis_aura_scalar(attestation, standing, mbml_ratio_q16, capchain_valid, hop_depth,) {
        SymbiosisAuraScalar::AmberQuarantinedDialogGate { .. } => {
            let reason = if !capchain_valid {
                QuarantineReason::InvalidOrRevokedCapChain } else if standing == PeerStanding::Bad { QuarantineReason::BadStanding } else {
                QuarantineReason::MetabolicDefector { mbml_ratio_q16 }
            };
            AuraBadgeState::AmberQuarantinedGate { reason }
        }
        SymbiosisAuraScalar::HollowDashedMembrane => AuraBadgeState::HollowDashedMembrane,
        SymbiosisAuraScalar::SolidCrystallineRing { show_foaf_voucher_pill, } => AuraBadgeState::SolidCrystallineRing {
            voucher_provenance: resolve_voucher_provenance(show_foaf_voucher_pill, voucher_handle),
        }, SymbiosisAuraScalar::ProbationarySubtleRing { show_foaf_voucher_pill, } => AuraBadgeState::ProbationarySubtleRing {
            voucher_provenance: resolve_voucher_provenance(show_foaf_voucher_pill, voucher_handle),
        },
    }
}
fn resolve_voucher_provenance(show_pill: bool, voucher_handle: Option<&str>) -> Option<String> {
    if !show_pill { return None; }
    let label = voucher_handle.map(str::trim).filter(|s| !s.is_empty()).unwrap_or("2-hop FoAF Voucher");
    Some(label.to_string())
}
