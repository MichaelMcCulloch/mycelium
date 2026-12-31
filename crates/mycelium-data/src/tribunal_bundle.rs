// SPDX-License-Identifier: AGPL-3.0-or-later
//! Section 2.1 Structural `18 U.S.C. § 2252A` Non-Violation Tribunal Evidence Bundles,
//! `IntentionalAbsenceStub` Causal Slots, Handle/PII Scrubbing, and Quiet Indictment Purges
//! (`mycelium-data::tribunal_bundle`).
//!
//! By algebraic type construction, [`TribunalEvidenceEntry`], [`TribunalEvidenceBundle`], and
//! [`TribunalJurorDiscoveryView`] possess **zero** fields capable of carrying raw media bytes,
//! `MYCBAO11` slices, `Cid`s, raw `BaoRoot`s (in juror/discovery views), or `BlobMediaKey`s.
//! Every item (primary target AND every `±5` surrounding causal context item) passes through
//! the single-AST Verus-verified [`classify_2252a_evidence_admission_kernel`].

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::blob_store::VerifiedBlobStore;
use crate::error::{DataError, cbor_decode, cbor_encode};
use crate::relational::{Cid, SpacetimeRelStore};
use crate::spacetime_capsule::{SpacetimeCapsule, VerifiedEntangledHlcMachine};
pub use crate::verified_frontier_data::{
    CAPSULE_AUTH_ENVELOPE_BYTES, CAPSULE_TOMBSTONE_WIRE_BYTES, EvidenceFirewallDecision,
    Firewall2252aCleanPermit, MAX_TRIBUNAL_BUNDLE_ENTRIES, REPORT_CAT_ABUSE_HARASSMENT_HATE,
    REPORT_CAT_CHILD_SAFETY, REPORT_CAT_EXPLICIT_ADULT_MEDIA,
    REPORT_CAT_ILLEGAL_REGULATED_BEHAVIOR, REPORT_CAT_IMPERSONATION, REPORT_CAT_NOT_A_HUMAN,
    REPORT_CAT_PERSONAL_INFO_DOXXING, REPORT_CAT_PRIVATE_NON_CONSENSUAL_CONTENT,
    REPORT_CAT_SCAM_AND_FRAUD, REPORT_CAT_SELF_HARM_ENCOURAGEMENT, REPORT_CAT_SPAM_BOT_FLOOD,
    REPORT_CAT_TERRORISM_EXTREME_GORE, REPORT_CAT_UNALIVING_SELF_HARM,
    REPORT_TRACK_A_STATUTORY_CONTRABAND, REPORT_TRACK_B_VICTIM_PRIVACY_CRISIS,
    REPORT_TRACK_C_LABELING_AND_FLOOD, REPORT_TRACK_D_BLIND_TRIBUNAL,
    TRIBUNAL_CAUSAL_CONTEXT_RADIUS, VerdictStorageAction, Verified2252aFirewall,
};

/// Routing track for user-flagged content or actors.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ReportTrack {
    /// Statutory contraband & extreme gore (immediate § 2252A firewall + local block + CAS zeroize).
    TrackAStatutoryContraband = REPORT_TRACK_A_STATUTORY_CONTRABAND,
    /// Victim privacy & crisis (NCII/self-harm media stripped to `IntentionalAbsenceStub`; text PII masked).
    TrackBVictimPrivacyCrisis = REPORT_TRACK_B_VICTIM_PRIVACY_CRISIS,
    /// Content labeling (untagged adult media blur-gate) & spam/bot flood conductance attenuation.
    TrackCLabelingAndFlood = REPORT_TRACK_C_LABELING_AND_FLOOD,
    /// Blind bridging tribunal over signed, handle-blinded transcripts + `IntentionalAbsenceStub`s.
    TrackDBlindTribunal = REPORT_TRACK_D_BLIND_TRIBUNAL,
}

impl ReportTrack {
    /// Returns the canonical 1-based numeric wire code (`1..=4`).
    #[inline]
    #[must_use]
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// Decodes a 1-based numeric track code (`1..=4`).
    #[inline]
    #[must_use]
    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            REPORT_TRACK_A_STATUTORY_CONTRABAND => Some(Self::TrackAStatutoryContraband),
            REPORT_TRACK_B_VICTIM_PRIVACY_CRISIS => Some(Self::TrackBVictimPrivacyCrisis),
            REPORT_TRACK_C_LABELING_AND_FLOOD => Some(Self::TrackCLabelingAndFlood),
            REPORT_TRACK_D_BLIND_TRIBUNAL => Some(Self::TrackDBlindTribunal),
            _ => None,
        }
    }
}

/// Canonical report category taxonomy (`1..=13`) partitioned into named statutory/trauma
/// channels (`1..=4`, structurally barred from any bundle payload) and non-contraband channels (`5..=13`).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ReportCategoryCode {
    /// Track A (Named statutory contraband): CSAM / CSAE (`18 U.S.C. § 2252A` / `§ 2258A`).
    ChildSafety = REPORT_CAT_CHILD_SAFETY,
    /// Track A (Named statutory/trauma contraband): Terrorism & extreme gore media.
    TerrorismExtremeGore = REPORT_CAT_TERRORISM_EXTREME_GORE,
    /// Track B (Named trauma contraband): Non-consensual intimate imagery (NCII).
    PrivateNonConsensualContent = REPORT_CAT_PRIVATE_NON_CONSENSUAL_CONTENT,
    /// Track B (Named trauma contraband): Unaliving & self-harm gore/media.
    UnalivingSelfHarm = REPORT_CAT_UNALIVING_SELF_HARM,
    /// Track B: Personal info / doxxing (text PII masked; any attached media stripped to `IntentionalAbsenceStub`).
    PersonalInfoDoxxing = REPORT_CAT_PERSONAL_INFO_DOXXING,
    /// Track C: Untagged explicit adult media (opt-in adult labeling, not tribunal dossier).
    ExplicitAdultMedia = REPORT_CAT_EXPLICIT_ADULT_MEDIA,
    /// Track C: Spam & bot floods (conductance attenuation + RLN flux cap).
    SpamBotFlood = REPORT_CAT_SPAM_BOT_FLOOD,
    /// Track D: Scam & fraud (blind bridging tribunal over signed transcripts).
    ScamAndFraud = REPORT_CAT_SCAM_AND_FRAUD,
    /// Track D: Impersonation.
    Impersonation = REPORT_CAT_IMPERSONATION,
    /// Track D: Automated / not-a-human account behavior.
    NotAHuman = REPORT_CAT_NOT_A_HUMAN,
    /// Track D: Targeted abuse, harassment, hate, or violent speech.
    AbuseHarassmentHate = REPORT_CAT_ABUSE_HARASSMENT_HATE,
    /// Track D: Illegal or regulated goods/behaviors.
    IllegalRegulatedBehavior = REPORT_CAT_ILLEGAL_REGULATED_BEHAVIOR,
    /// Track D: Self-harm encouragement (media withheld, signed text transcript adjudicated).
    SelfHarmEncouragement = REPORT_CAT_SELF_HARM_ENCOURAGEMENT,
}

impl ReportCategoryCode {
    /// All 13 canonical report categories in ascending code order.
    pub const ALL: [Self; 13] = [
        Self::ChildSafety,
        Self::TerrorismExtremeGore,
        Self::PrivateNonConsensualContent,
        Self::UnalivingSelfHarm,
        Self::PersonalInfoDoxxing,
        Self::ExplicitAdultMedia,
        Self::SpamBotFlood,
        Self::ScamAndFraud,
        Self::Impersonation,
        Self::NotAHuman,
        Self::AbuseHarassmentHate,
        Self::IllegalRegulatedBehavior,
        Self::SelfHarmEncouragement,
    ];

    /// Returns the canonical numeric wire code (`1..=13`).
    #[inline]
    #[must_use]
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// Decodes a canonical numeric category code (`1..=13`).
    #[inline]
    #[must_use]
    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            REPORT_CAT_CHILD_SAFETY => Some(Self::ChildSafety),
            REPORT_CAT_TERRORISM_EXTREME_GORE => Some(Self::TerrorismExtremeGore),
            REPORT_CAT_PRIVATE_NON_CONSENSUAL_CONTENT => Some(Self::PrivateNonConsensualContent),
            REPORT_CAT_UNALIVING_SELF_HARM => Some(Self::UnalivingSelfHarm),
            REPORT_CAT_PERSONAL_INFO_DOXXING => Some(Self::PersonalInfoDoxxing),
            REPORT_CAT_EXPLICIT_ADULT_MEDIA => Some(Self::ExplicitAdultMedia),
            REPORT_CAT_SPAM_BOT_FLOOD => Some(Self::SpamBotFlood),
            REPORT_CAT_SCAM_AND_FRAUD => Some(Self::ScamAndFraud),
            REPORT_CAT_IMPERSONATION => Some(Self::Impersonation),
            REPORT_CAT_NOT_A_HUMAN => Some(Self::NotAHuman),
            REPORT_CAT_ABUSE_HARASSMENT_HATE => Some(Self::AbuseHarassmentHate),
            REPORT_CAT_ILLEGAL_REGULATED_BEHAVIOR => Some(Self::IllegalRegulatedBehavior),
            REPORT_CAT_SELF_HARM_ENCOURAGEMENT => Some(Self::SelfHarmEncouragement),
            _ => None,
        }
    }

    /// Routes this category to its [`ReportTrack`] via the Verus-verified [`Verified2252aFirewall::report_category_track`].
    #[inline]
    #[must_use]
    pub const fn track(self) -> ReportTrack {
        match ReportTrack::from_code(Verified2252aFirewall::report_category_track(self.code())) {
            Some(t) => t,
            None => ReportTrack::TrackDBlindTribunal,
        }
    }

    /// Returns `true` iff this category is one of the 4 named statutory/trauma channels (`1..=4`)
    /// via the Verus-verified [`Verified2252aFirewall::is_named_2252a_or_trauma_channel`].
    #[inline]
    #[must_use]
    pub const fn is_named_2252a_or_trauma_channel(self) -> bool {
        Verified2252aFirewall::is_named_2252a_or_trauma_channel(self.code())
    }

    /// Returns `true` iff this category is epistemically eligible for civilian tribunal presentation
    /// (`5` PersonalInfoDoxxing or `8..=13` Track D; `false` for `1..=4` named statutory/trauma and `6..=7` Track C).
    #[inline]
    #[must_use]
    pub const fn is_civilian_presentable_tribunal_category(self) -> bool {
        Verified2252aFirewall::is_civilian_presentable_category(self.code())
    }

    /// Returns `true` iff text transcripts under this category require automatic PII masking
    /// (SSNs, phone numbers, email addresses, and street addresses).
    #[inline]
    #[must_use]
    pub const fn requires_doxxing_pii_mask(self) -> bool {
        matches!(self, Self::PersonalInfoDoxxing)
    }
}

// Compile-time exhaustive dispatch & Verus-kernel correspondence check across all 256 `u8` codes.
const _: () = {
    assert!(CAPSULE_TOMBSTONE_WIRE_BYTES == 152);
    assert!(MAX_TRIBUNAL_BUNDLE_ENTRIES == TRIBUNAL_CAUSAL_CONTEXT_RADIUS * 2 + 1);
    let mut c: u16 = 0;
    while c <= 255 {
        let b = c as u8;
        match ReportCategoryCode::from_code(b) {
            Some(cat) => {
                assert!(b >= 1 && b <= 13);
                assert!(cat.code() == b);
                assert!(cat.track().code() == Verified2252aFirewall::report_category_track(b));
                assert!(
                    cat.is_named_2252a_or_trauma_channel()
                        == Verified2252aFirewall::is_named_2252a_or_trauma_channel(b)
                );
                assert!(
                    cat.is_civilian_presentable_tribunal_category()
                        == Verified2252aFirewall::is_civilian_presentable_category(b)
                );
                if cat.is_named_2252a_or_trauma_channel() {
                    assert!(!cat.is_civilian_presentable_tribunal_category());
                }
            }
            None => {
                assert!(b == 0 || b > 13);
                assert!(Verified2252aFirewall::report_category_track(b) == 0);
                assert!(!Verified2252aFirewall::is_named_2252a_or_trauma_channel(b));
                assert!(!Verified2252aFirewall::is_civilian_presentable_category(b));
            }
        }
        c += 1;
    }
};

/// Cryptographically bound causal placeholder attesting that an item (or attached media) was
/// intentionally withheld by the statutory/trauma firewall while preserving unbroken `parent_fold`
/// and `EntangledHlc` causal continuity.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntentionalAbsenceStub {
    pub entity_id: [u8; 32],
    pub entangled_hlc_ms: u64,
    pub entangled_hlc_logical: u32,
    pub parent_fold_digest: [u8; 16],
    pub firewall_track: u8,
    pub category_code: u8,
    pub blinded_bao_commitment: [u8; 32],
    pub withheld_media_count: u8,
}

/// Derives an irreversible, domain-separated BLAKE3 blinded commitment binding `bao_roots` to
/// `(case_id, entity_id, entangled_hlc, parent_fold_digest, firewall_track, category_code)`
/// without exposing raw `BaoRoot` lookup keys to civilian jurors.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn derive_blinded_bao_commitment(
    case_id: &[u8; 32],
    entity_id: &[u8; 32],
    entangled_hlc_ms: u64,
    entangled_hlc_logical: u32,
    parent_fold_digest: &[u8; 16],
    firewall_track: u8,
    category_code: u8,
    bao_roots: &[[u8; 32]],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key("mycelium-intentional-absence-bao-commit");
    hasher.update(case_id);
    hasher.update(entity_id);
    hasher.update(&entangled_hlc_ms.to_le_bytes());
    hasher.update(&entangled_hlc_logical.to_le_bytes());
    hasher.update(parent_fold_digest);
    hasher.update(&[firewall_track, category_code]);
    hasher.update(&(bao_roots.len() as u32).to_le_bytes());
    for root in bao_roots {
        hasher.update(root);
    }
    *hasher.finalize().as_bytes()
}

/// Derives the canonical 16-byte cumulative causal `parent_fold` step chaining `prev_entity_id`
/// and `(prev_hlc_ms, prev_hlc_logical)` from `prev_fold`.
#[must_use]
pub fn derive_causal_parent_fold_16(
    prev_fold: &[u8; 16],
    prev_entity_id: &[u8; 32],
    prev_hlc_ms: u64,
    prev_hlc_logical: u32,
) -> [u8; 16] {
    let mut hasher = blake3::Hasher::new_derive_key("mycelium-causal-parent-fold-16");
    hasher.update(prev_fold);
    hasher.update(prev_entity_id);
    hasher.update(&prev_hlc_ms.to_le_bytes());
    hasher.update(&prev_hlc_logical.to_le_bytes());
    let digest = hasher.finalize();
    let bytes = digest.as_bytes();
    core::array::from_fn(|i| bytes[i])
}

/// Handle-blinded speaker role in a tribunal transcript (`0` `@handle` or display-name fields).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum AnonymizedPartyRole {
    /// The accused author whose primary item triggered the report.
    Respondent,
    /// Zero-indexed anonymized context participant (`0 -> "Participant A"`, `1 -> "Participant B"`, ...).
    Participant(u8),
}

impl AnonymizedPartyRole {
    /// Renders the anonymized transcript placeholder (`"Respondent"`, `"Participant A"`, `"Participant B"`, ...).
    #[must_use]
    pub fn label(self) -> String {
        match self {
            Self::Respondent => "Respondent".to_string(),
            Self::Participant(idx) => {
                if idx < 26 {
                    format!("Participant {}", char::from(b'A' + idx))
                } else {
                    format!("Participant {}", u16::from(idx) + 1)
                }
            }
        }
    }
}

/// Single causal slot inside a [`TribunalEvidenceBundle`].
///
/// **Structural `18 U.S.C. § 2252A` Non-Violation Invariant:**
/// Neither variant contains a raw media `Vec<u8>`, `MYCBAO11` slice, [`Cid`], raw `BaoRoot`, or
/// `BlobMediaKey` field. By type construction, zero binary media or decryption keys can ever
/// exist inside any [`TribunalEvidenceBundle`] or [`TribunalJurorDiscoveryView`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TribunalEvidenceEntry {
    /// Scrubbed, handle-blinded signed text transcript excerpt (with any attached media stripped
    /// to `omitted_media: Some(IntentionalAbsenceStub)`).
    SignedTranscriptExcerpt {
        entity_id: [u8; 32],
        speaker: AnonymizedPartyRole,
        entangled_hlc_ms: u64,
        entangled_hlc_logical: u32,
        parent_fold_digest: [u8; 16],
        scrubbed_text: String,
        capsule_auth_digest: [u8; 32],
        omitted_media: Option<IntentionalAbsenceStub>,
    },
    /// Item completely withheld by the statutory/trauma firewall (`1..=4` or flagged context contraband).
    WithheldByStatutoryFirewall(IntentionalAbsenceStub),
}

impl TribunalEvidenceEntry {
    /// Returns the 32-byte `entity_id` occupying this causal slot.
    #[inline]
    #[must_use]
    pub const fn entity_id(&self) -> [u8; 32] {
        match self {
            Self::SignedTranscriptExcerpt { entity_id, .. } => *entity_id,
            Self::WithheldByStatutoryFirewall(stub) => stub.entity_id,
        }
    }

    /// Returns the `(entangled_hlc_ms, entangled_hlc_logical)` timestamp of this causal slot.
    #[inline]
    #[must_use]
    pub const fn entangled_hlc(&self) -> (u64, u32) {
        match self {
            Self::SignedTranscriptExcerpt {
                entangled_hlc_ms,
                entangled_hlc_logical,
                ..
            } => (*entangled_hlc_ms, *entangled_hlc_logical),
            Self::WithheldByStatutoryFirewall(stub) => {
                (stub.entangled_hlc_ms, stub.entangled_hlc_logical)
            }
        }
    }

    /// Returns the 16-byte `parent_fold_digest` linking this slot to its causal predecessor.
    #[inline]
    #[must_use]
    pub const fn parent_fold_digest(&self) -> [u8; 16] {
        match self {
            Self::SignedTranscriptExcerpt {
                parent_fold_digest, ..
            } => *parent_fold_digest,
            Self::WithheldByStatutoryFirewall(stub) => stub.parent_fold_digest,
        }
    }

    /// Returns the [`IntentionalAbsenceStub`] if this entry (or its attached media) was withheld.
    #[inline]
    #[must_use]
    pub const fn intentional_absence_stub(&self) -> Option<&IntentionalAbsenceStub> {
        match self {
            Self::SignedTranscriptExcerpt { omitted_media, .. } => omitted_media.as_ref(),
            Self::WithheldByStatutoryFirewall(stub) => Some(stub),
        }
    }

    /// Always returns `0` — structurally incapable of carrying egress media bytes.
    #[inline]
    #[must_use]
    pub const fn egress_media_bytes(&self) -> u64 {
        0
    }

    /// Always returns `false` — structurally incapable of carrying a `BlobMediaKey`.
    #[inline]
    #[must_use]
    pub const fn has_blob_media_key(&self) -> bool {
        false
    }

    /// Returns `true` iff this causal slot is an authenticated (`capsule_auth_digest != [0u8; 32]`),
    /// non-empty (`!scrubbed_text.trim().is_empty()`) transcript excerpt authored by [`AnonymizedPartyRole::Respondent`].
    #[inline]
    #[must_use]
    pub fn is_authenticated_nonempty_respondent_excerpt(&self) -> bool {
        matches!(
            self,
            Self::SignedTranscriptExcerpt {
                speaker: AnonymizedPartyRole::Respondent,
                scrubbed_text,
                capsule_auth_digest,
                ..
            } if *capsule_auth_digest != [0u8; 32] && !scrubbed_text.trim().is_empty()
        )
    }
}

fn verify_entries_causal_parent_fold_chain(entries: &[TribunalEvidenceEntry]) -> bool {
    let mut hlc_machine = VerifiedEntangledHlcMachine::new(0, 0, 0);
    for (idx, entry) in entries.iter().enumerate() {
        let (ms, log) = entry.entangled_hlc();
        let Some(next_machine) = hlc_machine.advance_causal_slot(ms, log, idx == 0) else {
            return false;
        };
        hlc_machine = next_machine;
    }
    entries.windows(2).all(|pair| {
        let (prev, curr) = (&pair[0], &pair[1]);
        let (prev_ms, prev_log) = prev.entangled_hlc();
        let prev_eid = prev.entity_id();
        let expected_cumulative = derive_causal_parent_fold_16(
            &prev.parent_fold_digest(),
            &prev_eid,
            prev_ms,
            prev_log,
        );
        let direct_prefix: [u8; 16] = core::array::from_fn(|i| prev_eid[i]);
        let curr_fold = curr.parent_fold_digest();
        curr_fold == expected_cumulative || curr_fold == direct_prefix
    })
}

fn hash_intentional_absence_stub(hasher: &mut blake3::Hasher, stub: &IntentionalAbsenceStub) {
    hasher.update(&stub.entity_id);
    hasher.update(&stub.entangled_hlc_ms.to_le_bytes());
    hasher.update(&stub.entangled_hlc_logical.to_le_bytes());
    hasher.update(&stub.parent_fold_digest);
    hasher.update(&[
        stub.firewall_track,
        stub.category_code,
        stub.withheld_media_count,
    ]);
    hasher.update(&stub.blinded_bao_commitment);
}

/// Sealed target registered for automatic, silent network-wide relational & CAS zeroize upon indictment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SilentPurgeTarget {
    pub entity_id: [u8; 32],
    pub bao_roots: Vec<[u8; 32]>,
}

const fn is_false(b: &bool) -> bool {
    !*b
}

/// Discovery & civilian juror projection DTO stripped of raw `indictment_purge_targets` (`BaoRoot`s)
/// and possessing **zero respondent free-text prose statement field**.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TribunalJurorDiscoveryView {
    pub case_id: [u8; 32],
    pub primary_entity_id: [u8; 32],
    pub category_code: u8,
    pub track: ReportTrack,
    pub entries: Vec<TribunalEvidenceEntry>,
    pub absence_commitments: Vec<[u8; 32]>,
    pub excerpt_auth_digests: Vec<[u8; 32]>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub is_account_level_target: bool,
}

impl TribunalJurorDiscoveryView {
    /// Verifies unbroken causal continuity (`EntangledHlc` monotonicity + `parent_fold_digest` linkage)
    /// across all entries in this discovery view.
    #[must_use]
    pub fn verify_causal_parent_fold_chain(&self) -> bool {
        verify_entries_causal_parent_fold_chain(&self.entries)
    }

    /// Computes the canonical domain-separated 32-byte BLAKE3 digest binding every causal slot,
    /// signed excerpt digest, absence commitment, and target mode of this discovery view.
    #[must_use]
    pub fn canonical_digest(&self) -> [u8; 32] {
        let mut hasher =
            blake3::Hasher::new_derive_key("mycelium-tribunal-discovery-view-digest-v1");
        hasher.update(&self.case_id);
        hasher.update(&self.primary_entity_id);
        hasher.update(&[
            self.category_code,
            self.track.code(),
            u8::from(self.is_account_level_target),
        ]);
        hasher.update(&(self.entries.len() as u32).to_le_bytes());
        for entry in &self.entries {
            match entry {
                TribunalEvidenceEntry::SignedTranscriptExcerpt {
                    entity_id,
                    speaker,
                    entangled_hlc_ms,
                    entangled_hlc_logical,
                    parent_fold_digest,
                    scrubbed_text,
                    capsule_auth_digest,
                    omitted_media,
                } => {
                    hasher.update(&[0x01]);
                    hasher.update(entity_id);
                    match speaker {
                        AnonymizedPartyRole::Respondent => {
                            hasher.update(&[0x00, 0x00]);
                        }
                        AnonymizedPartyRole::Participant(idx) => {
                            hasher.update(&[0x01, *idx]);
                        }
                    }
                    hasher.update(&entangled_hlc_ms.to_le_bytes());
                    hasher.update(&entangled_hlc_logical.to_le_bytes());
                    hasher.update(parent_fold_digest);
                    hasher.update(&(scrubbed_text.len() as u32).to_le_bytes());
                    hasher.update(scrubbed_text.as_bytes());
                    hasher.update(capsule_auth_digest);
                    match omitted_media {
                        Some(stub) => {
                            hasher.update(&[0x01]);
                            hash_intentional_absence_stub(&mut hasher, stub);
                        }
                        None => {
                            hasher.update(&[0x00]);
                        }
                    }
                }
                TribunalEvidenceEntry::WithheldByStatutoryFirewall(stub) => {
                    hasher.update(&[0x02]);
                    hash_intentional_absence_stub(&mut hasher, stub);
                }
            }
        }
        hasher.update(&(self.absence_commitments.len() as u32).to_le_bytes());
        for c in &self.absence_commitments {
            hasher.update(c);
        }
        hasher.update(&(self.excerpt_auth_digests.len() as u32).to_le_bytes());
        for d in &self.excerpt_auth_digests {
            hasher.update(d);
        }
        *hasher.finalize().as_bytes()
    }

    /// Evaluates Verus-verified epistemic admissibility for civilian tribunal adjudication:
    /// - Rejects `1..=4` named statutory/trauma channels and `6..=7` Track C labeling/flood channels,
    /// - Enforces zero egress media bytes and zero `BlobMediaKey` presence,
    /// - Verifies causal `parent_fold` continuity, commitment/digest projection consistency, and primary slot presence,
    /// - Prevents blind cancellation by requiring at least 1 authenticated non-empty respondent transcript
    ///   excerpt (and requiring the primary target itself to have authenticated non-empty respondent text
    ///   whenever `!self.is_account_level_target`).
    #[must_use]
    pub fn is_epistemically_admissible_for_civilian_tribunal(&self) -> bool {
        let track_consistent = ReportTrack::from_code(
            Verified2252aFirewall::report_category_track(self.category_code),
        ) == Some(self.track);
        let expected_absence_count = self
            .entries
            .iter()
            .filter(|e| e.intentional_absence_stub().is_some())
            .count();
        let absence_consistent = self.absence_commitments.len() == expected_absence_count
            && self
                .entries
                .iter()
                .filter_map(|e| e.intentional_absence_stub().map(|s| s.blinded_bao_commitment))
                .eq(self.absence_commitments.iter().copied());
        let expected_excerpt_count = self
            .entries
            .iter()
            .filter(|e| matches!(e, TribunalEvidenceEntry::SignedTranscriptExcerpt { .. }))
            .count();
        let digests_consistent = self.excerpt_auth_digests.len() == expected_excerpt_count
            && self
                .entries
                .iter()
                .filter_map(|e| match e {
                    TribunalEvidenceEntry::SignedTranscriptExcerpt {
                        capsule_auth_digest,
                        ..
                    } => Some(*capsule_auth_digest),
                    TribunalEvidenceEntry::WithheldByStatutoryFirewall(_) => None,
                })
                .eq(self.excerpt_auth_digests.iter().copied());
        let primary_matches = self
            .entries
            .iter()
            .filter(|e| e.entity_id() == self.primary_entity_id)
            .count();
        let max_window_len = TRIBUNAL_CAUSAL_CONTEXT_RADIUS * 2 + 1;
        let causal_chain_valid = track_consistent
            && absence_consistent
            && digests_consistent
            && !self.entries.is_empty()
            && self.entries.len() <= max_window_len
            && primary_matches == 1
            && self.verify_causal_parent_fold_chain();
        let egress_media_bytes = self
            .entries
            .iter()
            .fold(0u64, |acc, e| acc.saturating_add(e.egress_media_bytes()));
        let egress_blob_key_present = self
            .entries
            .iter()
            .any(TribunalEvidenceEntry::has_blob_media_key);
        let primary_has_authenticated_nonempty_respondent_text = self
            .entries
            .iter()
            .find(|e| e.entity_id() == self.primary_entity_id)
            .is_some_and(TribunalEvidenceEntry::is_authenticated_nonempty_respondent_excerpt);
        let authenticated_nonempty_respondent_excerpt_count = u32::try_from(
            self.entries
                .iter()
                .filter(|e| e.is_authenticated_nonempty_respondent_excerpt())
                .count(),
        )
        .unwrap_or(u32::MAX);

        Verified2252aFirewall::authorize_civilian_bundle_admissibility(
            self.category_code,
            egress_media_bytes,
            egress_blob_key_present,
            causal_chain_valid,
            self.is_account_level_target,
            primary_has_authenticated_nonempty_respondent_text,
            authenticated_nonempty_respondent_excerpt_count,
        )
    }

    /// Serializes this juror/discovery packet to canonical CBOR bytes.
    pub fn encode_cbor(&self) -> Result<Vec<u8>, DataError> {
        cbor_encode(self)
    }

    /// Decodes a juror/discovery packet from CBOR bytes, enforcing finite window bounds.
    pub fn decode_cbor(bytes: &[u8]) -> Result<Self, DataError> {
        let view: Self = cbor_decode(bytes)?;
        if view.entries.len() > MAX_TRIBUNAL_BUNDLE_ENTRIES
            || view.absence_commitments.len() > MAX_TRIBUNAL_BUNDLE_ENTRIES
            || view.excerpt_auth_digests.len() > MAX_TRIBUNAL_BUNDLE_ENTRIES
        {
            return Err(DataError::TribunalBundle(format!(
                "TribunalJurorDiscoveryView exceeds MAX_TRIBUNAL_BUNDLE_ENTRIES ({MAX_TRIBUNAL_BUNDLE_ENTRIES})"
            )));
        }
        Ok(view)
    }
}

/// Terminal or intermediate verdict state of a symmetric Wald `SPRT` tribunal panel.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TribunalVerdictOutcome {
    /// Gray-zone `-B < Lambda < +A`: panel automatically expands (`7 -> 15 -> 23`), zero storage mutation.
    PendingPanelExpansion,
    /// Exonerated (`Lambda <= -B` or negative bridging): dossier immediately converts to `152 B` tombstone.
    Exonerated,
    /// Indicted (`Lambda >= +A` and positive cross-cluster bridging): silent network-wide purge executes.
    Indicted,
}

/// Summary of storage & CAS mutations executed for a finalized [`TribunalVerdictOutcome`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecutedVerdictPurgeReport {
    pub action: VerdictStorageAction,
    pub dossier_tombstoned_152b: bool,
    pub purged_rel_entities: usize,
    pub purged_cas_bao_roots: usize,
    pub orphaned_cids: Vec<Cid>,
}

/// Cryptographic tribunal evidence bundle containing handle-scrubbed transcript excerpts,
/// causal [`IntentionalAbsenceStub`]s, and sealed [`SilentPurgeTarget`]s for indictment enforcement.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TribunalEvidenceBundle {
    pub case_id: [u8; 32],
    pub primary_entity_id: [u8; 32],
    pub category_code: u8,
    pub track: ReportTrack,
    pub entries: Vec<TribunalEvidenceEntry>,
    pub indictment_purge_targets: Vec<SilentPurgeTarget>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub is_account_level_target: bool,
}

impl TribunalEvidenceBundle {
    /// Seals a [`TribunalEvidenceBundle`] by consuming a linear [`Firewall2252aCleanPermit`]
    /// minted by [`Verified2252aFirewall::seal_clean_permit`], guaranteeing `0` contraband or
    /// binary media bytes egress and verifying all [`IntentionalAbsenceStub`] markers.
    pub fn seal_with_clean_permit(
        permit: Firewall2252aCleanPermit,
        case_id: [u8; 32],
        primary_entity_id: [u8; 32],
        entries: Vec<TribunalEvidenceEntry>,
        indictment_purge_targets: Vec<SilentPurgeTarget>,
    ) -> Result<Self, DataError> {
        if !permit.wf() || permit.egress_contraband_media_bytes() != 0 {
            return Err(DataError::TribunalBundle(
                "invalid Firewall2252aCleanPermit invariant".into(),
            ));
        }
        let Some(track) = ReportTrack::from_code(permit.track_code()) else {
            return Err(DataError::TribunalBundle(
                "invalid Firewall2252aCleanPermit track_code".into(),
            ));
        };
        if entries.len() != permit.window_entries() as usize {
            return Err(DataError::TribunalBundle(
                "evidence entry count mismatch against Firewall2252aCleanPermit".into(),
            ));
        }
        if entries
            .iter()
            .any(|e| e.egress_media_bytes() != 0 || e.has_blob_media_key())
        {
            return Err(DataError::TribunalBundle(
                "evidence entry violated zero-media / zero-key § 2252A invariant".into(),
            ));
        }
        let stub_count = entries
            .iter()
            .filter(|e| e.intentional_absence_stub().is_some())
            .count();
        if stub_count != permit.intentional_absence_stubs_emitted() as usize {
            return Err(DataError::TribunalBundle(
                "intentional-absence stub count mismatch against Firewall2252aCleanPermit".into(),
            ));
        }
        if Verified2252aFirewall::is_named_2252a_or_trauma_channel(permit.category_code())
            && (permit.intentional_absence_stubs_emitted() == 0
                || permit.indictment_nuke_targets() == 0
                || !entries.iter().any(|e| {
                    e.entity_id() == primary_entity_id
                        && matches!(e, TribunalEvidenceEntry::WithheldByStatutoryFirewall(_))
                }))
        {
            return Err(DataError::TribunalBundle(
                "named § 2252A channel missing WithheldByStatutoryFirewall attestation marker".into(),
            ));
        }
        Ok(Self {
            case_id,
            primary_entity_id,
            category_code: permit.category_code(),
            track,
            entries,
            indictment_purge_targets,
            is_account_level_target: false,
        })
    }

    /// Marks whether this evidence bundle targets an account-level report anchor (`true`)
    /// or a specific content entity (`false`).
    #[inline]
    #[must_use]
    pub const fn with_account_level_target(mut self, is_account_level_target: bool) -> Self {
        self.is_account_level_target = is_account_level_target;
        self
    }

    /// Projects the sealed [`TribunalJurorDiscoveryView`] shared identically with drafted jurors
    /// and the accused in Discovery:
    /// - Strips `indictment_purge_targets` so raw `BaoRoot`s are never distributed,
    /// - Exposes only blinded [`IntentionalAbsenceStub`] commitments and signed excerpt digests,
    /// - Carries **zero respondent free-text prose statement field**.
    #[must_use]
    pub fn to_juror_discovery_view(&self) -> TribunalJurorDiscoveryView {
        let absence_commitments = self
            .entries
            .iter()
            .filter_map(|e| e.intentional_absence_stub().map(|s| s.blinded_bao_commitment))
            .collect();
        let excerpt_auth_digests = self
            .entries
            .iter()
            .filter_map(|e| match e {
                TribunalEvidenceEntry::SignedTranscriptExcerpt {
                    capsule_auth_digest,
                    ..
                } => Some(*capsule_auth_digest),
                TribunalEvidenceEntry::WithheldByStatutoryFirewall(_) => None,
            })
            .collect();
        TribunalJurorDiscoveryView {
            case_id: self.case_id,
            primary_entity_id: self.primary_entity_id,
            category_code: self.category_code,
            track: self.track,
            entries: self.entries.clone(),
            absence_commitments,
            excerpt_auth_digests,
            is_account_level_target: self.is_account_level_target,
        }
    }

    /// Verifies unbroken causal continuity (`EntangledHlc` monotonicity + `parent_fold_digest` linkage)
    /// across all entries, including across [`TribunalEvidenceEntry::WithheldByStatutoryFirewall`]
    /// [`IntentionalAbsenceStub`] slots.
    #[must_use]
    pub fn verify_causal_parent_fold_chain(&self) -> bool {
        verify_entries_causal_parent_fold_chain(&self.entries)
    }

    /// Evaluates Verus-verified epistemic admissibility for civilian tribunal adjudication
    /// via [`TribunalJurorDiscoveryView::is_epistemically_admissible_for_civilian_tribunal`].
    #[must_use]
    pub fn is_epistemically_admissible_for_civilian_tribunal(&self) -> bool {
        self.to_juror_discovery_view()
            .is_epistemically_admissible_for_civilian_tribunal()
    }

    /// Computes the Verus-verified [`VerdictStorageAction`] for `verdict`.
    #[must_use]
    pub fn plan_verdict_storage_action(
        &self,
        verdict: TribunalVerdictOutcome,
    ) -> VerdictStorageAction {
        let is_indicted = matches!(verdict, TribunalVerdictOutcome::Indicted);
        let is_exonerated = matches!(verdict, TribunalVerdictOutcome::Exonerated);
        let target_count = u32::try_from(self.indictment_purge_targets.len()).unwrap_or(u32::MAX);
        Verified2252aFirewall::finalize_verdict_storage_action(
            is_indicted,
            is_exonerated,
            target_count,
        )
    }

    /// Executes the Verus-verified [`VerdictStorageAction`] across the dossier [`SpacetimeCapsule`],
    /// [`SpacetimeRelStore`], and [`VerifiedBlobStore`]:
    /// - **Exoneration**: immediately converts `dossier_capsule` into a `152 B` absorbing tombstone
    ///   (`96 B` header + `56 B` auth, `0` payload bytes retained) and purges `0` user items.
    /// - **Indictment**: quietly zeroizes and permanently tombstones all `indictment_purge_targets`
    ///   in `rel_store` and zeroizes all associated `bao_roots` in `blob_store` (`emit_user_toast == false`).
    #[allow(clippy::too_many_arguments)]
    pub fn apply_verdict_to_stores(
        &self,
        verdict: TribunalVerdictOutcome,
        fallback_scope_id: [u8; 32],
        verdict_hlc_ms: u64,
        verdict_hlc_logical: u32,
        verdict_auth_56: [u8; 56],
        dossier_capsule: Option<&mut SpacetimeCapsule>,
        rel_store: &mut SpacetimeRelStore,
        blob_store: &mut VerifiedBlobStore,
    ) -> ExecutedVerdictPurgeReport {
        let action = self.plan_verdict_storage_action(verdict);
        debug_assert!(!action.emit_user_toast);

        if action.tombstone_dossier_152b {
            let dossier_tombstoned_152b = if let Some(cap) = dossier_capsule {
                cap.into_tombstone(verdict_hlc_ms, verdict_hlc_logical, verdict_auth_56);
                cap.header.is_tombstone()
                    && cap.encrypted_payload.is_empty()
                    && (cap.header.to_bytes().len() + cap.auth_envelope_56.len()
                        == action.tombstone_wire_bytes)
            } else {
                false
            };
            return ExecutedVerdictPurgeReport {
                action,
                dossier_tombstoned_152b,
                purged_rel_entities: 0,
                purged_cas_bao_roots: 0,
                orphaned_cids: Vec::new(),
            };
        }

        if action.network_purge_count > 0 {
            let entity_ids: Vec<[u8; 32]> = self
                .indictment_purge_targets
                .iter()
                .map(|t| t.entity_id)
                .collect();
            let all_bao_roots: Vec<[u8; 32]> = self
                .indictment_purge_targets
                .iter()
                .flat_map(|t| t.bao_roots.iter().copied())
                .collect();
            let rel_out = rel_store.silent_indictment_purge_entities(
                fallback_scope_id,
                &entity_ids,
                verdict_hlc_ms,
                verdict_hlc_logical,
            );
            let purged_cas_bao_roots = blob_store.silent_purge_bao_roots(&all_bao_roots);
            return ExecutedVerdictPurgeReport {
                action,
                dossier_tombstoned_152b: false,
                purged_rel_entities: entity_ids.len(),
                purged_cas_bao_roots,
                orphaned_cids: rel_out.orphaned_cids,
            };
        }

        ExecutedVerdictPurgeReport {
            action,
            dossier_tombstoned_152b: false,
            purged_rel_entities: 0,
            purged_cas_bao_roots: 0,
            orphaned_cids: Vec::new(),
        }
    }

    /// Serializes this bundle to canonical CBOR bytes.
    pub fn encode_cbor(&self) -> Result<Vec<u8>, DataError> {
        cbor_encode(self)
    }

    /// Decodes a bundle from CBOR bytes, enforcing finite window bounds.
    pub fn decode_cbor(bytes: &[u8]) -> Result<Self, DataError> {
        let bundle: Self = cbor_decode(bytes)?;
        if bundle.entries.len() > MAX_TRIBUNAL_BUNDLE_ENTRIES
            || bundle.indictment_purge_targets.len() > MAX_TRIBUNAL_BUNDLE_ENTRIES
        {
            return Err(DataError::TribunalBundle(format!(
                "TribunalEvidenceBundle exceeds MAX_TRIBUNAL_BUNDLE_ENTRIES ({MAX_TRIBUNAL_BUNDLE_ENTRIES})"
            )));
        }
        Ok(bundle)
    }
}

/// Pre-firewall metadata describing a media attachment on a candidate message.
///
/// Raw media bytes and raw `BlobMediaKey` material are never accepted into [`TribunalEvidenceBundle`];
/// `build_tribunal_evidence_bundle` strips 100% of media attachments into [`IntentionalAbsenceStub`]s.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CandidateMediaAttachment {
    pub bao_root: [u8; 32],
    pub media_bytes_len: u64,
    pub has_media_key: bool,
}

/// Raw candidate message (`primary` target or one of the `±5` surrounding causal context items)
/// fed into [`build_tribunal_evidence_bundle`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TribunalCandidateItem {
    pub entity_id: [u8; 32],
    pub speaker: AnonymizedPartyRole,
    pub entangled_hlc_ms: u64,
    pub entangled_hlc_logical: u32,
    pub parent_fold_digest: [u8; 16],
    pub raw_text: String,
    pub capsule_auth_digest: [u8; 32],
    pub media_attachments: Vec<CandidateMediaAttachment>,
    pub is_flagged_named_channel: bool,
    pub flagged_category_override: Option<ReportCategoryCode>,
}

impl TribunalCandidateItem {
    /// Constructs a text-only candidate item (use `.with_media(...)` / `.with_named_channel_flag(...)`
    /// to attach pre-firewall media metadata or context contraband flags).
    #[must_use]
    pub fn new(
        entity_id: [u8; 32],
        speaker: AnonymizedPartyRole,
        entangled_hlc_ms: u64,
        entangled_hlc_logical: u32,
        parent_fold_digest: [u8; 16],
        raw_text: impl Into<String>,
        capsule_auth_digest: [u8; 32],
    ) -> Self {
        Self {
            entity_id,
            speaker,
            entangled_hlc_ms,
            entangled_hlc_logical,
            parent_fold_digest,
            raw_text: raw_text.into(),
            capsule_auth_digest,
            media_attachments: Vec::new(),
            is_flagged_named_channel: false,
            flagged_category_override: None,
        }
    }

    /// Attaches pre-firewall media metadata `(bao_root, media_bytes_len, has_media_key)`.
    #[must_use]
    pub fn with_media(
        mut self,
        bao_root: [u8; 32],
        media_bytes_len: u64,
        has_media_key: bool,
    ) -> Self {
        self.media_attachments.push(CandidateMediaAttachment {
            bao_root,
            media_bytes_len,
            has_media_key,
        });
        self
    }

    /// Flags this candidate item as named statutory/trauma contraband (e.g., a `±5` context item
    /// separately flagged as `CSAM` / `NCII` / extreme gore).
    #[must_use]
    pub fn with_named_channel_flag(
        mut self,
        flagged_category_override: Option<ReportCategoryCode>,
    ) -> Self {
        self.is_flagged_named_channel = true;
        self.flagged_category_override = flagged_category_override;
        self
    }
}

/// Builds a [`TribunalEvidenceBundle`] over `primary` + at most `±5` surrounding causal context items,
/// invoking the Verus-verified [`classify_2252a_evidence_admission_kernel`] on **every** item:
/// 1. Strips 100% of media bytes and `BlobMediaKey`s (`egress_media_bytes == 0`, `!egress_blob_key_present`),
/// 2. Emits [`TribunalEvidenceEntry::WithheldByStatutoryFirewall`] for any named-channel item
///    (primary OR flagged `±5` context neighbor!),
/// 3. Emits `omitted_media: Some(IntentionalAbsenceStub)` on every [`TribunalEvidenceEntry::SignedTranscriptExcerpt`]
///    that had any media attachment or `BlobMediaKey`,
/// 4. Scrubs all `@handles` / display names (and masks SSN/phone/email/street-address PII when
///    `mask_doxxing_pii || category.requires_doxxing_pii_mask()`),
/// 5. Registers sealed [`SilentPurgeTarget`]s for automatic silent network-wide nuke upon indictment.
pub fn build_tribunal_evidence_bundle(
    case_id: [u8; 32],
    primary_entity_id: [u8; 32],
    category: ReportCategoryCode,
    candidates: &[TribunalCandidateItem],
    handle_to_role: &[(&str, AnonymizedPartyRole)],
    mask_doxxing_pii: bool,
) -> Result<TribunalEvidenceBundle, DataError> {
    let primary_idx = candidates
        .iter()
        .position(|c| c.entity_id == primary_entity_id)
        .ok_or_else(|| {
            DataError::TribunalBundle(
                "primary_entity_id must be present in tribunal candidate items".into(),
            )
        })?;

    let win_start = primary_idx.saturating_sub(TRIBUNAL_CAUSAL_CONTEXT_RADIUS);
    let win_end = (primary_idx + TRIBUNAL_CAUSAL_CONTEXT_RADIUS + 1).min(candidates.len());
    let window = &candidates[win_start..win_end];

    let effective_mask_pii = mask_doxxing_pii || category.requires_doxxing_pii_mask();
    let track = category.track();
    let primary_rel_idx = primary_idx - win_start;
    let mut firewall = Verified2252aFirewall::new(category.code()).ok_or_else(|| {
        DataError::TribunalBundle("invalid ReportCategoryCode for Verified2252aFirewall".into())
    })?;
    debug_assert!(firewall.wf());

    let mut entries = Vec::with_capacity(window.len());
    let mut indictment_purge_targets = Vec::new();
    let mut registered_target_entities = BTreeSet::new();

    for (win_offset, item) in window.iter().enumerate() {
        let is_primary = win_offset == primary_rel_idx;
        let item_cat_opt = if is_primary {
            Some(category)
        } else {
            item.flagged_category_override
        };
        let effective_cat_code = item_cat_opt.map_or(0, ReportCategoryCode::code);
        let item_is_named_contraband = item.is_flagged_named_channel
            || item_cat_opt.is_some_and(ReportCategoryCode::is_named_2252a_or_trauma_channel);

        let total_media_bytes = item
            .media_attachments
            .iter()
            .fold(0u64, |acc, m| acc.saturating_add(m.media_bytes_len));
        let any_blob_key = item.media_attachments.iter().any(|m| m.has_media_key);

        let (next_fw, decision) = firewall
            .inspect_candidate_item(
                is_primary,
                effective_cat_code,
                item_is_named_contraband,
                total_media_bytes,
                any_blob_key,
            )
            .ok_or_else(|| {
                DataError::TribunalBundle(
                    "Verified2252aFirewall rejected candidate window slot".into(),
                )
            })?;
        firewall = next_fw;
        debug_assert!(firewall.wf());
        debug_assert_eq!(decision.egress_media_bytes, 0);
        debug_assert!(!decision.egress_blob_key_present);

        let bao_roots: Vec<[u8; 32]> = item.media_attachments.iter().map(|m| m.bao_root).collect();
        let withheld_media_count = u8::try_from(bao_roots.len()).unwrap_or(u8::MAX);

        let (stub_track, stub_cat_code) = match item_cat_opt {
            Some(cat) => (cat.track().code(), cat.code()),
            None if item_is_named_contraband => {
                if category.is_named_2252a_or_trauma_channel() {
                    (track.code(), category.code())
                } else {
                    (
                        ReportTrack::TrackAStatutoryContraband.code(),
                        ReportCategoryCode::ChildSafety.code(),
                    )
                }
            }
            None => (track.code(), category.code()),
        };

        let maybe_stub = decision.emit_intentional_absence_stub.then(|| IntentionalAbsenceStub {
            entity_id: item.entity_id,
            entangled_hlc_ms: item.entangled_hlc_ms,
            entangled_hlc_logical: item.entangled_hlc_logical,
            parent_fold_digest: item.parent_fold_digest,
            firewall_track: stub_track,
            category_code: stub_cat_code,
            blinded_bao_commitment: derive_blinded_bao_commitment(
                &case_id,
                &item.entity_id,
                item.entangled_hlc_ms,
                item.entangled_hlc_logical,
                &item.parent_fold_digest,
                stub_track,
                stub_cat_code,
                &bao_roots,
            ),
            withheld_media_count,
        });

        if decision.register_indictment_nuke_target {
            if let Some(stub) = maybe_stub {
                entries.push(TribunalEvidenceEntry::WithheldByStatutoryFirewall(stub));
            }
        } else {
            let scrubbed_text = scrub_handles_and_doxxing_pii(
                &item.raw_text,
                handle_to_role,
                effective_mask_pii,
            );
            entries.push(TribunalEvidenceEntry::SignedTranscriptExcerpt {
                entity_id: item.entity_id,
                speaker: item.speaker,
                entangled_hlc_ms: item.entangled_hlc_ms,
                entangled_hlc_logical: item.entangled_hlc_logical,
                parent_fold_digest: item.parent_fold_digest,
                scrubbed_text,
                capsule_auth_digest: item.capsule_auth_digest,
                omitted_media: maybe_stub,
            });
        }

        if (decision.register_indictment_nuke_target || is_primary)
            && registered_target_entities.insert(item.entity_id)
        {
            indictment_purge_targets.push(SilentPurgeTarget {
                entity_id: item.entity_id,
                bao_roots,
            });
        }
    }

    let clean_permit = firewall.seal_clean_permit().ok_or_else(|| {
        DataError::TribunalBundle("Verified2252aFirewall refused to mint clean permit".into())
    })?;
    TribunalEvidenceBundle::seal_with_clean_permit(
        clean_permit,
        case_id,
        primary_entity_id,
        entries,
        indictment_purge_targets,
    )
}

// ---------------------------------------------------------------------------
// Pure-Rust Zero-Regex Handle & Doxxing PII Scrubber (`#![forbid(unsafe_code)]`)
// ---------------------------------------------------------------------------

struct CompiledRolePattern {
    lower_chars: Vec<char>,
    starts_with_at: bool,
    replacement: String,
}

fn build_role_patterns(handle_to_role: &[(&str, AnonymizedPartyRole)]) -> Vec<CompiledRolePattern> {
    let mut patterns = Vec::new();
    for &(raw, role) in handle_to_role {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let replacement = role.label();
        let has_whitespace = trimmed.chars().any(char::is_whitespace);
        if has_whitespace {
            let lower_chars: Vec<char> = trimmed.chars().flat_map(char::to_lowercase).collect();
            patterns.push(CompiledRolePattern {
                lower_chars,
                starts_with_at: trimmed.starts_with('@'),
                replacement,
            });
        } else {
            let without_at = trimmed.trim_start_matches('@');
            let lower_no_at = without_at.to_lowercase();
            let stem = lower_no_at.strip_suffix(".myc").unwrap_or(&lower_no_at);
            if !stem.is_empty() {
                for (candidate, starts_at) in [
                    (format!("@{stem}.myc"), true),
                    (format!("@{stem}"), true),
                    (format!("{stem}.myc"), false),
                    (stem.to_string(), false),
                ] {
                    patterns.push(CompiledRolePattern {
                        lower_chars: candidate.chars().collect(),
                        starts_with_at: starts_at,
                        replacement: replacement.clone(),
                    });
                }
            }
        }
    }
    patterns.sort_by_key(|a| std::cmp::Reverse(a.lower_chars.len()));
    patterns
}

#[inline]
fn is_word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

#[inline]
fn is_email_local_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '%' | '+' | '-')
}

#[inline]
fn is_email_domain_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '.' | '-')
}

/// Matches an email address `local@domain.tld` starting at `idx`, returning the exclusive end char index.
fn match_email_at(chars: &[(usize, char)], idx: usize) -> Option<usize> {
    if idx > 0 && is_email_local_char(chars[idx - 1].1) {
        return None;
    }
    let mut i = idx;
    while i < chars.len() && is_email_local_char(chars[i].1) {
        i += 1;
    }
    if i == idx || chars.get(i).map(|x| x.1) != Some('@') {
        return None;
    }
    if chars[idx].1 == '.' || chars[i - 1].1 == '.' {
        return None;
    }
    let domain_start = i + 1;
    let mut j = domain_start;
    while j < chars.len() && is_email_domain_char(chars[j].1) {
        j += 1;
    }
    // Trim any trailing sentence period or hyphen (`alice@example.org.`).
    while j > domain_start && matches!(chars[j - 1].1, '.' | '-') {
        j -= 1;
    }
    if j <= domain_start {
        return None;
    }
    let domain_slice = &chars[domain_start..j];
    let last_dot_rel = domain_slice.iter().rposition(|&(_, c)| c == '.')?;
    if last_dot_rel == 0 {
        return None;
    }
    let tld = &domain_slice[last_dot_rel + 1..];
    if tld.len() < 2 || !tld.iter().all(|&(_, c)| c.is_ascii_alphabetic()) {
        return None;
    }
    if domain_slice
        .windows(2)
        .any(|w| w[0].1 == '.' && w[1].1 == '.')
    {
        return None;
    }
    Some(j)
}

/// Matches a US SSN `DDD-DD-DDDD` starting at `idx`, returning the exclusive end char index.
fn match_ssn_at(chars: &[(usize, char)], idx: usize) -> Option<usize> {
    if idx > 0 && (chars[idx - 1].1.is_ascii_alphanumeric() || chars[idx - 1].1 == '-') {
        return None;
    }
    if idx + 11 > chars.len() {
        return None;
    }
    let sep1 = chars[idx + 3].1;
    let sep2 = chars[idx + 6].1;
    if sep1 != '-' || sep2 != '-' {
        return None;
    }
    let digit_positions = [0, 1, 2, 4, 5, 7, 8, 9, 10];
    if !digit_positions
        .iter()
        .all(|&off| chars[idx + off].1.is_ascii_digit())
    {
        return None;
    }
    let end = idx + 11;
    if end < chars.len() && (chars[end].1.is_ascii_alphanumeric() || chars[end].1 == '-') {
        return None;
    }
    Some(end)
}

/// Matches common domestic & international phone number patterns starting at `idx`,
/// returning the exclusive end char index.
fn match_phone_at(chars: &[(usize, char)], idx: usize) -> Option<usize> {
    if idx > 0 && chars[idx - 1].1.is_ascii_alphanumeric() {
        return None;
    }
    let first = chars[idx].1;
    if !(first.is_ascii_digit() || first == '+' || first == '(') {
        return None;
    }
    let mut i = idx;
    let has_plus = if chars[i].1 == '+' {
        i += 1;
        let cc_start = i;
        while i < chars.len() && i - cc_start < 3 && chars[i].1.is_ascii_digit() {
            i += 1;
        }
        if i == cc_start {
            return None;
        }
        if i < chars.len() && matches!(chars[i].1, ' ' | '-' | '.') {
            i += 1;
        }
        true
    } else {
        false
    };

    // Optional leading trunk `1-` or `1.` or `1 ` before `(AAA)` when no `+` was present.
    if !has_plus
        && i + 2 < chars.len()
        && chars[i].1 == '1'
        && matches!(chars[i + 1].1, '-' | '.' | ' ')
        && (chars[i + 2].1 == '(' || chars[i + 2].1.is_ascii_digit())
    {
        // Only consume leading `1<sep>` if at least 10 more digits follow.
        let mut probe = i + 2;
        let mut rem_digits = 0usize;
        while probe < chars.len()
            && (chars[probe].1.is_ascii_digit()
                || matches!(chars[probe].1, '(' | ')' | ' ' | '-' | '.'))
        {
            if chars[probe].1.is_ascii_digit() {
                rem_digits += 1;
            }
            probe += 1;
        }
        if rem_digits >= 10 {
            i += 2;
        }
    }

    // Area code: `(DDD)` or `DDD`.
    let has_parens = if i < chars.len() && chars[i].1 == '(' {
        if i + 4 >= chars.len()
            || !chars[i + 1].1.is_ascii_digit()
            || !chars[i + 2].1.is_ascii_digit()
            || !chars[i + 3].1.is_ascii_digit()
            || chars[i + 4].1 != ')'
        {
            return None;
        }
        i += 5;
        if i < chars.len() && matches!(chars[i].1, ' ' | '-' | '.') {
            i += 1;
        }
        true
    } else {
        if i + 3 >= chars.len()
            || !chars[i].1.is_ascii_digit()
            || !chars[i + 1].1.is_ascii_digit()
            || !chars[i + 2].1.is_ascii_digit()
            || !matches!(chars[i + 3].1, '-' | '.' | ' ')
        {
            return None;
        }
        // Require consistent separator or `+` prefix so arbitrary plain spaces between numbers don't over-match.
        let sep = chars[i + 3].1;
        if sep == ' ' && !has_plus {
            return None;
        }
        i += 4;
        false
    };
    let _ = has_parens;

    // Exchange `DDD` + separator (`-`, `.`, or ` `) + subscriber `DDDD`.
    if i + 8 > chars.len() {
        return None;
    }
    if !chars[i].1.is_ascii_digit()
        || !chars[i + 1].1.is_ascii_digit()
        || !chars[i + 2].1.is_ascii_digit()
        || !matches!(chars[i + 3].1, '-' | '.' | ' ')
        || !chars[i + 4].1.is_ascii_digit()
        || !chars[i + 5].1.is_ascii_digit()
        || !chars[i + 6].1.is_ascii_digit()
        || !chars[i + 7].1.is_ascii_digit()
    {
        return None;
    }
    let end = i + 8;
    if end < chars.len() && chars[end].1.is_ascii_alphanumeric() {
        return None;
    }
    Some(end)
}

fn is_street_suffix(word_lower: &str) -> bool {
    matches!(
        word_lower,
        "st"
            | "street"
            | "ave"
            | "avenue"
            | "rd"
            | "road"
            | "blvd"
            | "boulevard"
            | "dr"
            | "drive"
            | "ln"
            | "lane"
            | "ct"
            | "court"
            | "ter"
            | "terrace"
            | "pl"
            | "place"
            | "way"
            | "pkwy"
            | "parkway"
            | "cir"
            | "circle"
            | "hwy"
            | "highway"
    )
}

fn is_unit_designator(word_lower: &str) -> bool {
    matches!(word_lower, "apt" | "apartment" | "suite" | "ste" | "unit")
}

/// Matches a street-number physical address (e.g. `742 Evergreen Terrace`, `123 N. Main St Apt 4B`)
/// starting at `idx`, returning the exclusive end char index.
fn match_street_address_at(chars: &[(usize, char)], idx: usize) -> Option<usize> {
    if idx > 0 && (chars[idx - 1].1.is_alphanumeric() || matches!(chars[idx - 1].1, '-' | '+')) {
        return None;
    }
    let mut i = idx;
    let mut digit_count = 0usize;
    while i < chars.len() && chars[i].1.is_ascii_digit() {
        digit_count += 1;
        i += 1;
    }
    if digit_count == 0 || digit_count > 6 {
        return None;
    }
    // Optional single building suffix letter (`45B Oak St`).
    if i < chars.len() && chars[i].1.is_ascii_alphabetic() {
        if i + 1 < chars.len() && chars[i + 1].1.is_alphanumeric() {
            return None;
        }
        i += 1;
    }
    if i >= chars.len() || chars[i].1 != ' ' {
        return None;
    }

    // Scan up to 5 space-separated tokens on the same line looking for `<1..4 name words> <street_suffix>`.
    let mut matched_end: Option<usize> = None;
    let mut cursor = i;
    for word_idx in 0..5 {
        while cursor < chars.len() && chars[cursor].1 == ' ' {
            cursor += 1;
        }
        let w_start = cursor;
        while cursor < chars.len()
            && (chars[cursor].1.is_alphanumeric() || matches!(chars[cursor].1, '-' | '\''))
        {
            cursor += 1;
        }
        if cursor == w_start {
            break;
        }
        let lower_word: String = chars[w_start..cursor]
            .iter()
            .flat_map(|&(_, c)| c.to_lowercase())
            .collect();

        // Allow abbreviation dot on directional/title word (e.g. `N.` or `St.`).
        let mut after_word = cursor;
        if after_word < chars.len()
            && chars[after_word].1 == '.'
            && (after_word + 1 == chars.len() || !chars[after_word + 1].1.is_alphanumeric())
        {
            after_word += 1;
        }

        if word_idx >= 1 && is_street_suffix(&lower_word) {
            let mut end_pos = after_word;
            // Optional `, Apt 4B` / `Suite 200` / `#12`.
            let mut unit_probe = end_pos;
            if unit_probe < chars.len() && chars[unit_probe].1 == ',' {
                unit_probe += 1;
            }
            let sp_start = unit_probe;
            while unit_probe < chars.len() && chars[unit_probe].1 == ' ' {
                unit_probe += 1;
            }
            if unit_probe > sp_start && unit_probe < chars.len() {
                if chars[unit_probe].1 == '#' {
                    let num_start = unit_probe + 1;
                    let mut num_end = num_start;
                    while num_end < chars.len()
                        && (chars[num_end].1.is_ascii_alphanumeric() || chars[num_end].1 == '-')
                    {
                        num_end += 1;
                    }
                    if num_end > num_start {
                        end_pos = num_end;
                    }
                } else {
                    let u_start = unit_probe;
                    while unit_probe < chars.len() && chars[unit_probe].1.is_ascii_alphabetic() {
                        unit_probe += 1;
                    }
                    let u_word: String = chars[u_start..unit_probe]
                        .iter()
                        .flat_map(|&(_, c)| c.to_lowercase())
                        .collect();
                    if is_unit_designator(&u_word) {
                        if unit_probe < chars.len() && chars[unit_probe].1 == '.' {
                            unit_probe += 1;
                        }
                        while unit_probe < chars.len() && chars[unit_probe].1 == ' ' {
                            unit_probe += 1;
                        }
                        if unit_probe < chars.len() && chars[unit_probe].1 == '#' {
                            unit_probe += 1;
                        }
                        let num_start = unit_probe;
                        while unit_probe < chars.len()
                            && (chars[unit_probe].1.is_ascii_alphanumeric()
                                || chars[unit_probe].1 == '-')
                        {
                            unit_probe += 1;
                        }
                        if unit_probe > num_start {
                            end_pos = unit_probe;
                        }
                    }
                }
            }
            matched_end = Some(end_pos);
            break;
        }
        cursor = after_word;
    }
    matched_end
}

fn match_known_role_at<'a>(
    chars: &[(usize, char)],
    idx: usize,
    patterns: &'a [CompiledRolePattern],
) -> Option<(usize, &'a str)> {
    let prev_char = if idx > 0 {
        Some(chars[idx - 1].1)
    } else {
        None
    };
    for pat in patterns {
        let plen = pat.lower_chars.len();
        if idx + plen > chars.len() {
            continue;
        }
        if let Some(pc) = prev_char {
            if is_word_char(pc) || (!pat.starts_with_at && pc == '@') {
                continue;
            }
        }
        let end = idx + plen;
        if let Some(&(_, nc)) = chars.get(end) {
            // Do not split words (`alice` inside `malice`) or email local-parts (`alice@domain.org`).
            if is_word_char(nc) || nc == '@' {
                continue;
            }
        }
        let matched = chars[idx..end]
            .iter()
            .zip(pat.lower_chars.iter())
            .all(|(&(_, actual), &expected)| {
                let mut lower_it = actual.to_lowercase();
                lower_it.next() == Some(expected) && lower_it.next().is_none()
            });
        if matched {
            return Some((end, pat.replacement.as_str()));
        }
    }
    None
}

fn match_unmapped_at_handle(chars: &[(usize, char)], idx: usize) -> Option<usize> {
    if chars[idx].1 != '@' {
        return None;
    }
    if idx > 0 && is_word_char(chars[idx - 1].1) {
        return None;
    }
    let mut end = idx + 1;
    while end < chars.len()
        && (chars[end].1.is_alphanumeric() || matches!(chars[end].1, '_' | '.' | '-'))
    {
        end += 1;
    }
    // Trim trailing sentence periods/hyphens (`@stranger.` -> match `@stranger`, keep `.`).
    while end > idx + 1 && matches!(chars[end - 1].1, '.' | '-') {
        end -= 1;
    }
    (end > idx + 1).then_some(end)
}

/// Replaces `@handles` and display names with anonymized party labels (`Respondent`, `Participant A`,
/// `Participant B`, ...) and, when `mask_doxxing_pii` is `true`, masks SSNs (`XXX-XX-XXXX`), phone
/// numbers (`[REDACTED-PHONE]`), email addresses (`[REDACTED-EMAIL]`), and street-number addresses
/// (`[REDACTED-ADDRESS]`).
#[must_use]
pub fn scrub_handles_and_doxxing_pii(
    raw_text: &str,
    handle_to_role: &[(&str, AnonymizedPartyRole)],
    mask_doxxing_pii: bool,
) -> String {
    if raw_text.is_empty() {
        return String::new();
    }
    let chars: Vec<(usize, char)> = raw_text.char_indices().collect();
    let role_patterns = build_role_patterns(handle_to_role);
    let mut out = String::with_capacity(raw_text.len());
    let mut idx = 0usize;

    while idx < chars.len() {
        if mask_doxxing_pii {
            if let Some(end) = match_email_at(&chars, idx) {
                out.push_str("[REDACTED-EMAIL]");
                idx = end;
                continue;
            }
            if let Some(end) = match_ssn_at(&chars, idx) {
                out.push_str("XXX-XX-XXXX");
                idx = end;
                continue;
            }
            if let Some(end) = match_phone_at(&chars, idx) {
                out.push_str("[REDACTED-PHONE]");
                idx = end;
                continue;
            }
            if let Some(end) = match_street_address_at(&chars, idx) {
                out.push_str("[REDACTED-ADDRESS]");
                idx = end;
                continue;
            }
        }

        if let Some((end, replacement)) = match_known_role_at(&chars, idx, &role_patterns) {
            out.push_str(replacement);
            idx = end;
            continue;
        }

        if let Some(end) = match_unmapped_at_handle(&chars, idx) {
            out.push_str("[REDACTED-HANDLE]");
            idx = end;
            continue;
        }

        out.push(chars[idx].1);
        idx += 1;
    }

    out
}

#[cfg(test)]
mod tribunal_statutory_firewall_tests {
    use super::*;
    use crate::relational::{AttrTag, EDGE_MEDIA_CID, RelEdgeRef, RelWireFact};
    use crate::spacetime_capsule::SpacetimeScope;

    fn digest(label: &str, n: u64) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(label.as_bytes());
        h.update(&n.to_le_bytes());
        *h.finalize().as_bytes()
    }

    #[test]
    fn taxonomy_routes_all_13_categories_across_tracks_a_b_c_d() {
        assert_eq!(
            ReportCategoryCode::ChildSafety.track(),
            ReportTrack::TrackAStatutoryContraband
        );
        assert_eq!(
            ReportCategoryCode::TerrorismExtremeGore.track(),
            ReportTrack::TrackAStatutoryContraband
        );
        assert_eq!(
            ReportCategoryCode::PrivateNonConsensualContent.track(),
            ReportTrack::TrackBVictimPrivacyCrisis
        );
        assert_eq!(
            ReportCategoryCode::UnalivingSelfHarm.track(),
            ReportTrack::TrackBVictimPrivacyCrisis
        );
        assert_eq!(
            ReportCategoryCode::PersonalInfoDoxxing.track(),
            ReportTrack::TrackBVictimPrivacyCrisis
        );
        assert_eq!(
            ReportCategoryCode::ExplicitAdultMedia.track(),
            ReportTrack::TrackCLabelingAndFlood
        );
        assert_eq!(
            ReportCategoryCode::SpamBotFlood.track(),
            ReportTrack::TrackCLabelingAndFlood
        );
        for cat in [
            ReportCategoryCode::ScamAndFraud,
            ReportCategoryCode::Impersonation,
            ReportCategoryCode::NotAHuman,
            ReportCategoryCode::AbuseHarassmentHate,
            ReportCategoryCode::IllegalRegulatedBehavior,
            ReportCategoryCode::SelfHarmEncouragement,
        ] {
            assert_eq!(cat.track(), ReportTrack::TrackDBlindTribunal);
            assert!(!cat.is_named_2252a_or_trauma_channel());
        }
        for named in [
            ReportCategoryCode::ChildSafety,
            ReportCategoryCode::TerrorismExtremeGore,
            ReportCategoryCode::PrivateNonConsensualContent,
            ReportCategoryCode::UnalivingSelfHarm,
        ] {
            assert!(named.is_named_2252a_or_trauma_channel());
        }
    }

    #[test]
    fn context_window_contraband_smuggling_is_stripped_to_absence_stub_preserving_parent_fold() {
        let case_id = digest("case", 1);
        let roles = [
            ("@bad_actor.myc", AnonymizedPartyRole::Respondent),
            ("@alice", AnonymizedPartyRole::Participant(0)),
            ("Bob Builder", AnonymizedPartyRole::Participant(1)),
        ];

        // Build 13 items (`-6 ..= +6` around primary at index 6) chained via `derive_causal_parent_fold_16`.
        let mut items = Vec::new();
        let mut fold = [0u8; 16];
        for i in 0..13u64 {
            let eid = digest("msg", i);
            let hlc_ms = 1_700_000_000_000 + i * 100;
            let speaker = match i {
                6 | 8 => AnonymizedPartyRole::Respondent,
                5 => AnonymizedPartyRole::Participant(0),
                _ => AnonymizedPartyRole::Participant(1),
            };
            let text = format!("msg {i} from @alice and Bob Builder mentioning @bad_actor");
            let mut item = TribunalCandidateItem::new(
                eid,
                speaker,
                hlc_ms,
                0,
                fold,
                text,
                digest("auth", i),
            );
            // Context offset -2 (i == 4): innocent bystander attaches a normal photo -> must become omitted_media stub!
            if i == 4 {
                item = item.with_media(digest("innocent-bao", 4), 65_536, true);
            }
            // Context offset +2 (i == 8): respondent attempts to smuggle Track-A ChildSafety contraband inside Track-D scam context!
            if i == 8 {
                item = item
                    .with_media(digest("contraband-bao", 8), 2_097_152, true)
                    .with_named_channel_flag(Some(ReportCategoryCode::ChildSafety));
            }
            // Primary item (i == 6): Track-D ScamAndFraud with an attached scam QR image.
            if i == 6 {
                item = item.with_media(digest("scam-qr-bao", 6), 16_384, true);
            }
            fold = derive_causal_parent_fold_16(&fold, &eid, hlc_ms, 0);
            items.push(item);
        }

        let primary_eid = items[6].entity_id;
        let smuggled_eid = items[8].entity_id;
        let bystander_eid = items[4].entity_id;

        let bundle = build_tribunal_evidence_bundle(
            case_id,
            primary_eid,
            ReportCategoryCode::ScamAndFraud,
            &items,
            &roles,
            false,
        )
        .unwrap();

        // Clamped strictly to `primary` + `±5` surrounding items = 11 entries (`items[1..=11]`).
        assert_eq!(bundle.entries.len(), 11);
        assert!(bundle.verify_causal_parent_fold_chain());

        // Zero media bytes and zero keys across every entry!
        assert!(
            bundle
                .entries
                .iter()
                .all(|e| e.egress_media_bytes() == 0 && !e.has_blob_media_key())
        );

        // Smuggled context item (index 8 -> bundle index 7) is completely withheld as `WithheldByStatutoryFirewall`.
        match &bundle.entries[7] {
            TribunalEvidenceEntry::WithheldByStatutoryFirewall(stub) => {
                assert_eq!(stub.entity_id, smuggled_eid);
                assert_eq!(
                    stub.firewall_track,
                    ReportTrack::TrackAStatutoryContraband.code()
                );
                assert_eq!(stub.category_code, ReportCategoryCode::ChildSafety.code());
                assert_eq!(stub.withheld_media_count, 1);
                assert_ne!(stub.blinded_bao_commitment, digest("contraband-bao", 8));
            }
            other => panic!("expected WithheldByStatutoryFirewall, got {other:?}"),
        }

        // Innocent bystander context item (index 4 -> bundle index 3) keeps scrubbed text, strips media to `omitted_media`,
        // and is NOT added to `indictment_purge_targets`!
        match &bundle.entries[3] {
            TribunalEvidenceEntry::SignedTranscriptExcerpt {
                entity_id,
                scrubbed_text,
                omitted_media,
                ..
            } => {
                assert_eq!(*entity_id, bystander_eid);
                assert!(!scrubbed_text.contains("@alice"));
                assert!(!scrubbed_text.contains("Bob Builder"));
                assert!(!scrubbed_text.contains("@bad_actor"));
                assert!(scrubbed_text.contains("Participant A"));
                assert!(scrubbed_text.contains("Participant B"));
                assert!(scrubbed_text.contains("Respondent"));
                assert!(omitted_media.is_some());
            }
            other => panic!("expected SignedTranscriptExcerpt, got {other:?}"),
        }

        // Indictment purge targets include ONLY primary scam post + smuggled contraband post (NOT innocent bystander!).
        let target_ids: Vec<[u8; 32]> = bundle
            .indictment_purge_targets
            .iter()
            .map(|t| t.entity_id)
            .collect();
        assert_eq!(target_ids, vec![primary_eid, smuggled_eid]);

        // Discovery / Juror view strips `indictment_purge_targets` and has zero respondent prose field.
        let juror_view = bundle.to_juror_discovery_view();
        assert_eq!(juror_view.absence_commitments.len(), 3);
        assert_eq!(juror_view.excerpt_auth_digests.len(), 10);
        let cbor = juror_view.encode_cbor().unwrap();
        // Raw BaoRoots must NOT appear anywhere in the serialized Juror/Discovery CBOR bytes!
        assert!(
            !cbor
                .windows(32)
                .any(|w| w == digest("contraband-bao", 8) || w == digest("scam-qr-bao", 6))
        );
    }

    #[test]
    fn scrub_handles_and_doxxing_pii_masks_ssn_phone_email_and_street_address() {
        let roles = [
            ("@doxxer_99.myc", AnonymizedPartyRole::Respondent),
            ("Jane Doe", AnonymizedPartyRole::Participant(0)),
        ];
        let raw = "Hey @doxxer_99, Jane Doe's SSN is 123-45-6789, phone +1 (415) 867-5309 or 555-234-5678, email jane.doe+home@proton.me, living at 742 Evergreen Terrace Apt 4B! Ping @unlisted_peer.";
        let scrubbed = scrub_handles_and_doxxing_pii(raw, &roles, true);

        assert!(!scrubbed.contains("doxxer_99"));
        assert!(!scrubbed.contains("Jane Doe"));
        assert!(!scrubbed.contains("123-45-6789"));
        assert!(!scrubbed.contains("867-5309"));
        assert!(!scrubbed.contains("555-234-5678"));
        assert!(!scrubbed.contains("jane.doe+home@proton.me"));
        assert!(!scrubbed.contains("742 Evergreen Terrace"));
        assert!(!scrubbed.contains("@unlisted_peer"));

        assert!(scrubbed.contains("Respondent"));
        assert!(scrubbed.contains("Participant A"));
        assert!(scrubbed.contains("XXX-XX-XXXX"));
        assert!(scrubbed.contains("[REDACTED-PHONE]"));
        assert!(scrubbed.contains("[REDACTED-EMAIL]"));
        assert!(scrubbed.contains("[REDACTED-ADDRESS]"));
        assert!(scrubbed.contains("[REDACTED-HANDLE]"));
    }

    #[test]
    fn verdict_execution_152b_tombstones_exonerated_dossier_and_quietly_nukes_on_indictment() {
        let scope = SpacetimeScope::system_control(&digest("author", 1));
        let bad_author = digest("bad", 1);
        let primary_eid = digest("ncii-entity", 1);
        let k_media = [0x99u8; 32];
        let contraband_pt = vec![0xEEu8; 12_288];

        let mut blobs = VerifiedBlobStore::new();
        let (bao_root, _) = blobs.put_media(&k_media, &contraband_pt).unwrap();
        assert!(blobs.contains(&bao_root));

        let cid = Cid::from_mime_and_bytes("image/webp", &contraband_pt);
        let mut rel = SpacetimeRelStore::new();
        let wf = RelWireFact::new_cbor(
            AttrTag(1),
            primary_eid,
            0,
            vec![RelEdgeRef {
                kind: EDGE_MEDIA_CID,
                target: cid.0,
            }],
            &"ncii-caption".to_string(),
        )
        .unwrap();
        assert!(
            rel.apply_record(scope, primary_eid, bad_author, 1_000, 0, false, 1, Some(wf))
                .accepted
        );

        let candidate = TribunalCandidateItem::new(
            primary_eid,
            AnonymizedPartyRole::Respondent,
            1_000,
            0,
            [0u8; 16],
            "ncii-caption",
            digest("auth", 1),
        )
        .with_media(bao_root, contraband_pt.len() as u64, true);

        let bundle = build_tribunal_evidence_bundle(
            digest("case-ncii", 1),
            primary_eid,
            ReportCategoryCode::PrivateNonConsensualContent,
            &[candidate],
            &[],
            false,
        )
        .unwrap();

        // 1. Exoneration converts dossier capsule into 152 B tombstone (96 B header + 56 B auth, 0 B payload)
        //    and leaves user stores untouched.
        let mut dossier_cap = SpacetimeCapsule::new_live(
            scope,
            bundle.case_id,
            [0u8; 16],
            2_000,
            0,
            false,
            bad_author,
            bad_author,
            digest("dossier-bao", 1),
            bundle.encode_cbor().unwrap(),
            [0x11u8; 56],
        );
        assert!(!dossier_cap.encrypted_payload.is_empty());

        let exon_rep = bundle.apply_verdict_to_stores(
            TribunalVerdictOutcome::Exonerated,
            scope,
            3_000,
            0,
            [0x22u8; 56],
            Some(&mut dossier_cap),
            &mut rel,
            &mut blobs,
        );
        assert!(exon_rep.action.tombstone_dossier_152b);
        assert_eq!(exon_rep.action.tombstone_wire_bytes, 152);
        assert!(!exon_rep.action.emit_user_toast);
        assert!(exon_rep.dossier_tombstoned_152b);
        assert!(dossier_cap.header.is_tombstone());
        assert!(dossier_cap.encrypted_payload.is_empty());
        assert!(blobs.contains(&bao_root));
        assert_eq!(rel.entity_facts(&primary_eid).len(), 1);

        // 2. Indictment quietly nukes relational entity + zeroizes CAS BaoRoot with zero UI toast.
        let indict_rep = bundle.apply_verdict_to_stores(
            TribunalVerdictOutcome::Indicted,
            scope,
            4_000,
            0,
            [0x33u8; 56],
            None,
            &mut rel,
            &mut blobs,
        );
        assert!(!indict_rep.action.emit_user_toast);
        assert_eq!(indict_rep.action.network_purge_count, 1);
        assert_eq!(indict_rep.purged_rel_entities, 1);
        assert_eq!(indict_rep.purged_cas_bao_roots, 1);
        assert_eq!(indict_rep.orphaned_cids, vec![cid]);
        assert!(!blobs.contains(&bao_root));
        assert_eq!(blobs.total_stored_bytes(), 0);
        assert!(rel.entity_facts(&primary_eid).is_empty());
        assert!(rel.is_entity_indicted(&primary_eid));
    }
}
