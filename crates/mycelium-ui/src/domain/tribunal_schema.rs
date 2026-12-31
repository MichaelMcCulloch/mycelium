// SPDX-License-Identifier: AGPL-3.0-or-later
//! Mycelium Factorized-6NF Negative Trust, Community Notes, 4-Track Reporting,
//! Blind Bridging Tribunals, Bifurcated Sentencing & Self-Verifying Indictment Schema
//! (`mycelium-ui::domain::tribunal_schema`).
//!
//! Pure acyclic leaf module under `domain`: imports only `mycelium_crypto`, `mycelium_data`,
//! `mycelium_trust`, `serde`, and `crate::error::UiError`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

use mycelium_crypto::{
    CryptoSubstrate, JurorDraftTicket, PeerId, Suite01Frodo1344SlhSha2, Suite03MlKem1024MlDsa87,
    is_valid_ecvrf_public_key,
};
use mycelium_data::relational::{
    AttrTag, EDGE_AUTHOR, EDGE_PARENT, EDGE_PEER, EDGE_ROOT, REL_LATTICE_LWW_HLC, RelEdgeRef,
    RelWireFact, SpacetimeRelStore, derive_facet_record_id,
};
use mycelium_data::{
    ReportCategoryCode, ReportTrack, TribunalEvidenceBundle, TribunalEvidenceEntry,
    TribunalJurorDiscoveryView,
};
use mycelium_trust::{
    CommunityNoteRating, IndependentReportSignal, IndictmentCert, LOG_DURATION_ETERNITY_Q16,
    MAX_FINITE_LOG_DURATION_Q16, MIN_INDEPENDENT_REPORT_DISTANCE, ReachTier, TribunalVoteChoice,
    count_independent_report_clusters, qualifies_tribunal_independent_reports,
};
use serde::{Deserialize, Serialize};

use crate::error::UiError;

// ---------------------------------------------------------------------------
// Factorized-6NF Negative Trust & Tribunal Attribute Tags (15..=23, 26)
// ---------------------------------------------------------------------------

/// Pairwise directional `PairNoContact` block seal (`initiator_root -> target_root`).
pub const ATTR_PAIR_NO_CONTACT: AttrTag = AttrTag(15);
/// Non-punitive bridging Community Note attached to a feed post (`primary_entity = post_id`).
pub const ATTR_CONTEXT_NOTE: AttrTag = AttrTag(16);
/// Per-(note, rater) rating (`Helpful | Somewhat | NotHelpful`) (`primary_entity = note_id`).
pub const ATTR_CONTEXT_NOTE_RATING: AttrTag = AttrTag(17);
/// Media blur label (`"mature"` only on wire) (`primary_entity = target_entity_id`).
pub const ATTR_MEDIA_LABEL: AttrTag = AttrTag(18);
/// Graph-independent Suite-`0x03`-signed report signal (`primary_entity = accused_root`).
pub const ATTR_REPORT_SIGNAL: AttrTag = AttrTag(19);
/// Blind Bridging Tribunal dossier & Discovery view (`record_id == primary_entity == case_id`;
/// converted to `152 B` absorbing tombstone upon `Exonerate`).
pub const ATTR_TRIBUNAL_DOSSIER: AttrTag = AttrTag(20);
/// Two-phase bifurcated Suite-`0x03`-signed juror ballot (`primary_entity = case_id`).
pub const ATTR_TRIBUNAL_BALLOT: AttrTag = AttrTag(21);
/// Self-verifying quorum indictment certificate triggering silent network-wide purge & two-axis
/// reach enforcement (`primary_entity = cert.accused_peer_id.0`).
pub const ATTR_INDICTMENT_CERT: AttrTag = AttrTag(22);
/// Opt-in civic evaluator Suite-`0x03`-signed ECVRF registration & CA standing facet (`primary_entity = juror_root`).
pub const ATTR_CIVIC_JUROR_ROLL: AttrTag = AttrTag(23);
/// 1-hop `AuthorContacts1Hop` privacy-preserving 16-byte blinded social vertex (`primary_entity = owner_root`).
/// Allocated at `AttrTag(26)` because `24` (`ATTR_EVENT_CHECKIN`) and `25` (`ATTR_GROUP_INDUCTION`) are occupied.
pub const ATTR_PEER_BLIND_VERTEX: AttrTag = AttrTag(26);

/// Suite-`0x03` domain-separation contexts for self-verifying tribunal artifacts.
pub const TRIBUNAL_CASE_SCOPE_CONTEXT: &str = "mycelium-tribunal-case-scope-v1";
pub const REPORT_SIGNAL_SIG_CTX: &[u8] = b"mycelium-tribunal-report-signal-sig-v1";
pub const CIVIC_JUROR_ROLL_SIG_CTX: &[u8] = b"mycelium-civic-juror-roll-sig-v1";
pub const TRIBUNAL_BALLOT_SIG_CTX: &[u8] = b"mycelium-tribunal-ballot-sig-v1";
pub const STATUTORY_COUNCIL_TRACK_A_SIG_CTX: &[u8] =
    b"MYCELIUM-STATUTORY-COUNCIL-TRACK-A-SUITE01-V1";

/// Maximum wait (`120_000 ms`) for an `Indict` juror's Phase-2 sentence before defaulting
/// their interval to `[1 day, Tier 1]` so 1 withholding juror can never deadlock resolution.
pub const PHASE2_SENTENCE_TIMEOUT_MS: u64 = 120_000;

/// Community Note rating codes (`ATTR_CONTEXT_NOTE_RATING`).
pub const NOTE_RATING_CODE_HELPFUL: u8 = 1;
pub const NOTE_RATING_CODE_SOMEWHAT: u8 = 2;
pub const NOTE_RATING_CODE_NOT_HELPFUL: u8 = 3;

/// Tribunal dossier status codes (`ATTR_TRIBUNAL_DOSSIER`).
pub const DOSSIER_STATUS_OPEN: u8 = 0;
pub const DOSSIER_STATUS_EXONERATED: u8 = 1;
pub const DOSSIER_STATUS_INDICTED: u8 = 2;

/// Phase-1 blind fact vote codes (`ATTR_TRIBUNAL_BALLOT`).
pub const BALLOT_CHOICE_INDICT: u8 = 1;
pub const BALLOT_CHOICE_EXONERATE: u8 = 2;
pub const BALLOT_CHOICE_ABSTAIN: u8 = 3;

/// Registers all `MYR5` 6NF negative-trust and tribunal attributes (`15..=23`, `26`) in `store`.
pub fn register_tribunal_schema(store: &mut SpacetimeRelStore) {
    store.register_attr(ATTR_PAIR_NO_CONTACT, REL_LATTICE_LWW_HLC);
    store.register_attr(ATTR_CONTEXT_NOTE, REL_LATTICE_LWW_HLC);
    store.register_attr(ATTR_CONTEXT_NOTE_RATING, REL_LATTICE_LWW_HLC);
    store.register_attr(ATTR_MEDIA_LABEL, REL_LATTICE_LWW_HLC);
    store.register_attr(ATTR_REPORT_SIGNAL, REL_LATTICE_LWW_HLC);
    store.register_attr(ATTR_TRIBUNAL_DOSSIER, REL_LATTICE_LWW_HLC);
    store.register_attr(ATTR_TRIBUNAL_BALLOT, REL_LATTICE_LWW_HLC);
    store.register_attr(ATTR_INDICTMENT_CERT, REL_LATTICE_LWW_HLC);
    store.register_attr(ATTR_CIVIC_JUROR_ROLL, REL_LATTICE_LWW_HLC);
    store.register_attr(ATTR_PEER_BLIND_VERTEX, REL_LATTICE_LWW_HLC);
}

// ---------------------------------------------------------------------------
// Deterministic 6NF Record-ID, Blind-Vertex & Case-ID Derivations
// ---------------------------------------------------------------------------

#[must_use]
pub fn derive_pair_no_contact_record_id(
    initiator_root: &[u8; 32],
    target_root: &[u8; 32],
) -> [u8; 32] {
    let mut pk = [0u8; 64];
    pk[0..32].copy_from_slice(initiator_root);
    pk[32..64].copy_from_slice(target_root);
    derive_facet_record_id(ATTR_PAIR_NO_CONTACT, &pk)
}

#[must_use]
pub fn derive_context_note_record_id(
    post_id: &[u8; 32],
    author_root: &[u8; 32],
    created_ms: u64,
) -> [u8; 32] {
    let mut pk = [0u8; 72];
    pk[0..32].copy_from_slice(post_id);
    pk[32..64].copy_from_slice(author_root);
    pk[64..72].copy_from_slice(&created_ms.to_le_bytes());
    derive_facet_record_id(ATTR_CONTEXT_NOTE, &pk)
}

#[must_use]
pub fn derive_context_note_rating_record_id(
    note_id: &[u8; 32],
    rater_root: &[u8; 32],
) -> [u8; 32] {
    let mut pk = [0u8; 64];
    pk[0..32].copy_from_slice(note_id);
    pk[32..64].copy_from_slice(rater_root);
    derive_facet_record_id(ATTR_CONTEXT_NOTE_RATING, &pk)
}

#[must_use]
pub fn derive_media_label_record_id(
    target_entity_id: &[u8; 32],
    reporter_root: &[u8; 32],
) -> [u8; 32] {
    let mut pk = [0u8; 64];
    pk[0..32].copy_from_slice(target_entity_id);
    pk[32..64].copy_from_slice(reporter_root);
    derive_facet_record_id(ATTR_MEDIA_LABEL, &pk)
}

#[must_use]
pub fn derive_report_signal_record_id(
    accused_root: &[u8; 32],
    target_entity_id: &[u8; 32],
    category_code: u8,
    reporter_root: &[u8; 32],
) -> [u8; 32] {
    let mut pk = [0u8; 97];
    pk[0..32].copy_from_slice(accused_root);
    pk[32..64].copy_from_slice(target_entity_id);
    pk[64..96].copy_from_slice(reporter_root);
    pk[96] = category_code;
    derive_facet_record_id(ATTR_REPORT_SIGNAL, &pk)
}

#[must_use]
pub fn derive_account_report_target_id(accused_root: &[u8; 32], category_code: u8) -> [u8; 32] {
    let mut acct_buf = [0u8; 33];
    acct_buf[..32].copy_from_slice(accused_root);
    acct_buf[32] = category_code;
    blake3::derive_key("mycelium-account-report-target-v1", &acct_buf)
}

#[must_use]
pub fn derive_tribunal_case_id(
    accused_root: &[u8; 32],
    primary_entity_id: &[u8; 32],
) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key("mycelium-tribunal-case-id-v1");
    h.update(accused_root);
    h.update(primary_entity_id);
    *h.finalize().as_bytes()
}

#[must_use]
pub fn derive_tribunal_ballot_record_id(
    case_id: &[u8; 32],
    juror_root: &[u8; 32],
) -> [u8; 32] {
    let mut pk = [0u8; 64];
    pk[0..32].copy_from_slice(case_id);
    pk[32..64].copy_from_slice(juror_root);
    derive_facet_record_id(ATTR_TRIBUNAL_BALLOT, &pk)
}

#[must_use]
pub fn derive_indictment_cert_record_id(case_id: &[u8; 32]) -> [u8; 32] {
    derive_facet_record_id(ATTR_INDICTMENT_CERT, case_id)
}

#[must_use]
pub fn derive_civic_juror_roll_record_id(juror_root: &[u8; 32]) -> [u8; 32] {
    derive_facet_record_id(ATTR_CIVIC_JUROR_ROLL, juror_root)
}

#[must_use]
pub fn derive_peer_blind_vertex_record_id(owner_root: &[u8; 32]) -> [u8; 32] {
    derive_facet_record_id(ATTR_PEER_BLIND_VERTEX, owner_root)
}

/// Derives a principal's non-zero 16-byte secret-keyed blinded social vertex `V(u)`
/// shared exclusively with 1-hop contacts over `AuthorContacts1Hop`.
#[must_use]
pub fn derive_blind_vertex_from_sk(suite03_sk: &[u8]) -> [u8; 16] {
    let full = blake3::derive_key("mycelium-peer-blind-vertex-sk-v1", suite03_sk);
    let mut out = [0u8; 16];
    out.copy_from_slice(&full[..16]);
    if out == [0u8; 16] {
        out[0] = 1;
    }
    out
}

/// Looks up a peer's 16-byte `blind_vertex` from `ATTR_PEER_BLIND_VERTEX` (or fallback from
/// `ATTR_CIVIC_JUROR_ROLL` / `ATTR_REPORT_SIGNAL` if already declared on wire).
#[must_use]
pub fn lookup_peer_blind_vertex_in_rel(
    rel: &SpacetimeRelStore,
    root_id: &[u8; 32],
) -> Option<[u8; 16]> {
    if let Some(f) = rel
        .first_entity_attr_fact(root_id, ATTR_PEER_BLIND_VERTEX)
        .filter(|f| !f.is_tombstone)
        && let Ok(pbv) = f.decode_value::<PeerBlindVertexFacet>()
        && pbv.owner_root == *root_id
        && pbv.blind_vertex != [0u8; 16]
    {
        return Some(pbv.blind_vertex);
    }
    if let Some(f) = rel
        .first_entity_attr_fact(root_id, ATTR_CIVIC_JUROR_ROLL)
        .filter(|f| !f.is_tombstone)
        && let Ok(jr) = f.decode_value::<CivicJurorRollFacet>()
        && jr.juror_root == *root_id
        && jr.blind_vertex != [0u8; 16]
    {
        return Some(jr.blind_vertex);
    }
    None
}

// ---------------------------------------------------------------------------
// Taxonomy, Rating, Vote & Duration Conversion Helpers
// ---------------------------------------------------------------------------

pub fn parse_community_note_rating(raw: &str) -> Result<(u8, CommunityNoteRating), UiError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "helpful" => Ok((NOTE_RATING_CODE_HELPFUL, CommunityNoteRating::Helpful)),
        "somewhat" | "somewhat_helpful" => {
            Ok((NOTE_RATING_CODE_SOMEWHAT, CommunityNoteRating::Somewhat))
        }
        "not_helpful" | "nothelpful" => Ok((
            NOTE_RATING_CODE_NOT_HELPFUL,
            CommunityNoteRating::NotHelpful,
        )),
        other => Err(UiError::InvalidIpcRequest(format!(
            "unsupported context note rating `{other}`"
        ))),
    }
}

#[must_use]
pub const fn rating_code_to_enum(code: u8) -> Option<CommunityNoteRating> {
    match code {
        NOTE_RATING_CODE_HELPFUL => Some(CommunityNoteRating::Helpful),
        NOTE_RATING_CODE_SOMEWHAT => Some(CommunityNoteRating::Somewhat),
        NOTE_RATING_CODE_NOT_HELPFUL => Some(CommunityNoteRating::NotHelpful),
        _ => None,
    }
}

#[must_use]
pub const fn rating_code_as_str(code: u8) -> Option<&'static str> {
    match code {
        NOTE_RATING_CODE_HELPFUL => Some("helpful"),
        NOTE_RATING_CODE_SOMEWHAT => Some("somewhat"),
        NOTE_RATING_CODE_NOT_HELPFUL => Some("not_helpful"),
        _ => None,
    }
}

/// Maps consumer IPC category slug to `(is_non_punitive_self_harm_ideation, Option<ReportCategoryCode>)`.
pub fn parse_report_category_slug(
    raw: &str,
) -> Result<(bool, Option<ReportCategoryCode>), UiError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "self_harm" | "self_harm_crisis" => Ok((true, None)),
        "child_safety" | "csam" | "csae" => Ok((false, Some(ReportCategoryCode::ChildSafety))),
        "terrorism_gore" | "terrorism_extreme_gore" | "violent_extremism" => {
            Ok((false, Some(ReportCategoryCode::TerrorismExtremeGore)))
        }
        "ncii" | "private_non_consensual" | "private_non_consensual_content" => {
            Ok((false, Some(ReportCategoryCode::PrivateNonConsensualContent)))
        }
        "unaliving_gore" | "self_harm_gore" | "unaliving_self_harm" => {
            Ok((false, Some(ReportCategoryCode::UnalivingSelfHarm)))
        }
        "doxxing" | "personal_info" | "personal_info_doxxing" => {
            Ok((false, Some(ReportCategoryCode::PersonalInfoDoxxing)))
        }
        "explicit_media" | "explicit_adult_media" | "nsfw" => {
            Ok((false, Some(ReportCategoryCode::ExplicitAdultMedia)))
        }
        "spam" | "spam_bot_flood" => Ok((false, Some(ReportCategoryCode::SpamBotFlood))),
        "scam_fraud" | "scam_and_fraud" | "scam" | "fraud" => {
            Ok((false, Some(ReportCategoryCode::ScamAndFraud)))
        }
        "impersonation" => Ok((false, Some(ReportCategoryCode::Impersonation))),
        "not_a_human" | "bot" => Ok((false, Some(ReportCategoryCode::NotAHuman))),
        "harassment_hate" | "abuse_harassment_hate" | "harassment" | "hate" | "abuse" => {
            Ok((false, Some(ReportCategoryCode::AbuseHarassmentHate)))
        }
        "illegal_behavior" | "illegal_regulated_behavior" => {
            Ok((false, Some(ReportCategoryCode::IllegalRegulatedBehavior)))
        }
        "self_harm_encouragement" => Ok((false, Some(ReportCategoryCode::SelfHarmEncouragement))),
        "misinformation" => Err(UiError::InvalidIpcRequest(
            "Factual disputes use non-punitive Community Notes rather than punitive reports.".into(),
        )),
        other => Err(UiError::InvalidIpcRequest(format!(
            "unsupported report category `{other}`"
        ))),
    }
}

#[must_use]
pub const fn report_category_slug(cat: ReportCategoryCode) -> &'static str {
    match cat {
        ReportCategoryCode::ChildSafety => "child_safety",
        ReportCategoryCode::TerrorismExtremeGore => "terrorism_gore",
        ReportCategoryCode::PrivateNonConsensualContent => "ncii",
        ReportCategoryCode::UnalivingSelfHarm => "unaliving_gore",
        ReportCategoryCode::PersonalInfoDoxxing => "doxxing",
        ReportCategoryCode::ExplicitAdultMedia => "explicit_media",
        ReportCategoryCode::SpamBotFlood => "spam",
        ReportCategoryCode::ScamAndFraud => "scam_fraud",
        ReportCategoryCode::Impersonation => "impersonation",
        ReportCategoryCode::NotAHuman => "not_a_human",
        ReportCategoryCode::AbuseHarassmentHate => "harassment_hate",
        ReportCategoryCode::IllegalRegulatedBehavior => "illegal_behavior",
        ReportCategoryCode::SelfHarmEncouragement => "self_harm_encouragement",
    }
}

#[must_use]
pub const fn report_track_letter(track: ReportTrack) -> &'static str {
    match track {
        ReportTrack::TrackAStatutoryContraband => "A",
        ReportTrack::TrackBVictimPrivacyCrisis => "B",
        ReportTrack::TrackCLabelingAndFlood => "C",
        ReportTrack::TrackDBlindTribunal => "D",
    }
}

pub fn parse_ballot_choice(raw: &str) -> Result<(u8, TribunalVoteChoice), UiError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "indict" => Ok((BALLOT_CHOICE_INDICT, TribunalVoteChoice::Indict)),
        "exonerate" => Ok((BALLOT_CHOICE_EXONERATE, TribunalVoteChoice::Exonerate)),
        "abstain" => Ok((BALLOT_CHOICE_ABSTAIN, TribunalVoteChoice::Abstain)),
        other => Err(UiError::InvalidIpcRequest(format!(
            "unsupported tribunal vote choice `{other}`"
        ))),
    }
}

#[must_use]
pub const fn ballot_choice_from_code(code: u8) -> Option<TribunalVoteChoice> {
    match code {
        BALLOT_CHOICE_INDICT => Some(TribunalVoteChoice::Indict),
        BALLOT_CHOICE_EXONERATE => Some(TribunalVoteChoice::Exonerate),
        BALLOT_CHOICE_ABSTAIN => Some(TribunalVoteChoice::Abstain),
        _ => None,
    }
}

#[must_use]
pub const fn ballot_choice_as_str(code: u8) -> Option<&'static str> {
    match code {
        BALLOT_CHOICE_INDICT => Some("indict"),
        BALLOT_CHOICE_EXONERATE => Some("exonerate"),
        BALLOT_CHOICE_ABSTAIN => Some("abstain"),
        _ => None,
    }
}

pub fn parse_reach_tier(code: u8) -> Result<ReachTier, UiError> {
    match code {
        1 => Ok(ReachTier::Tier1CommonsQuarantine),
        2 => Ok(ReachTier::Tier2SocialFreeze),
        3 => Ok(ReachTier::Tier3NetworkTombstone),
        other => Err(UiError::InvalidIpcRequest(format!(
            "unsupported reach tier `{other}` (expected 1, 2, or 3)"
        ))),
    }
}

/// Convert duration in hours (`0..=8_760+`) or `is_permanent == true` into `Q16` log-duration
/// `ln(1 + seconds) * 65_536` matching `mycelium_trust::tribunal::LOG_DURATION_*_Q16`.
#[must_use]
pub fn hours_to_log_duration_q16(hours: u64, is_permanent: bool) -> u32 {
    if is_permanent {
        return LOG_DURATION_ETERNITY_Q16;
    }
    if hours == 0 {
        return 0;
    }
    let secs = (hours as f64) * 3_600.0;
    let scaled = ((1.0 + secs).ln() * 65_536.0).round();
    if !scaled.is_finite() || scaled <= 0.0 {
        0
    } else if scaled >= f64::from(MAX_FINITE_LOG_DURATION_Q16) {
        MAX_FINITE_LOG_DURATION_Q16
    } else {
        scaled as u32
    }
}

/// Inverse of [`hours_to_log_duration_q16`]: convert finalized `Q16` log-duration to milliseconds.
#[must_use]
pub fn log_duration_q16_to_duration_ms(log_duration_q16: u32, is_permanent: bool) -> Option<u64> {
    if is_permanent || log_duration_q16 == LOG_DURATION_ETERNITY_Q16 {
        return None;
    }
    if log_duration_q16 == 0 {
        return Some(0);
    }
    let x = f64::from(log_duration_q16) / 65_536.0;
    let secs = (x.exp() - 1.0).max(0.0);
    let ms = (secs * 1_000.0).round();
    if !ms.is_finite() || ms >= (u64::MAX as f64) {
        Some(365 * 86_400 * 1_000)
    } else {
        Some(ms as u64)
    }
}

fn verify_suite03_root_sig(
    root_id: &[u8; 32],
    sig_vk: &[u8],
    msg: &[u8],
    sig: &[u8],
    ctx: &[u8],
) -> bool {
    if sig_vk.is_empty()
        || sig.is_empty()
        || blake3::hash(sig_vk) != blake3::Hash::from_bytes(*root_id)
    {
        return false;
    }
    const SHARDS: usize = 16;
    const CAP_PER_SHARD: usize = 256;
    type SigShard = (std::collections::HashSet<[u8; 32]>, std::collections::VecDeque<[u8; 32]>);
    static VERIFIED_SIG_CACHE: std::sync::OnceLock<[std::sync::Mutex<SigShard>; SHARDS]> =
        std::sync::OnceLock::new();

    let mut h = blake3::Hasher::new_derive_key("mycelium-suite03-root-sig-memo-v1");
    h.update(root_id);
    h.update(&(ctx.len() as u64).to_le_bytes());
    h.update(ctx);
    h.update(&(sig_vk.len() as u64).to_le_bytes());
    h.update(sig_vk);
    h.update(&(msg.len() as u64).to_le_bytes());
    h.update(msg);
    h.update(&(sig.len() as u64).to_le_bytes());
    h.update(sig);
    let cache_key = *h.finalize().as_bytes();
    let shard_idx = usize::from(cache_key[0]) & (SHARDS - 1);
    let shards = VERIFIED_SIG_CACHE.get_or_init(|| {
        std::array::from_fn(|_| {
            std::sync::Mutex::new((
                std::collections::HashSet::with_capacity(CAP_PER_SHARD),
                std::collections::VecDeque::with_capacity(CAP_PER_SHARD),
            ))
        })
    });
    if shards[shard_idx]
        .lock()
        .is_ok_and(|g| g.0.contains(&cache_key))
    {
        return true;
    }
    let valid = Suite03MlKem1024MlDsa87.sig_verify(sig_vk, msg, sig, ctx);
    if valid && let Ok(mut g) = shards[shard_idx].lock() && g.0.insert(cache_key) {
        if g.1.len() >= CAP_PER_SHARD
            && let Some(evicted) = g.1.pop_front()
        {
            g.0.remove(&evicted);
        }
        g.1.push_back(cache_key);
    }
    valid
}

// ---------------------------------------------------------------------------
// 6NF Negative Trust & Self-Verifying Blind Tribunal Domain Tuple Types
// ---------------------------------------------------------------------------

/// `ATTR_PEER_BLIND_VERTEX`: 1-hop blinded social vertex shared over `AuthorContacts1Hop`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerBlindVertexFacet {
    pub owner_root: [u8; 32],
    pub blind_vertex: [u8; 16],
}

/// `ATTR_PAIR_NO_CONTACT`: Directional pairwise no-contact block seal.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairNoContactFacet {
    pub initiator_root: [u8; 32],
    pub target_root: [u8; 32],
    pub active: bool,
    pub updated_ms: u64,
}

/// `ATTR_CONTEXT_NOTE`: Non-punitive bridging Community Note attached to a post.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextNoteFacet {
    pub post_id: [u8; 32],
    pub author_root: [u8; 32],
    pub body: String,
    #[serde(default)]
    pub source_url: String,
    pub created_ms: u64,
}

/// `ATTR_CONTEXT_NOTE_RATING`: Per-(note, rater) Community Note rating.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextNoteRatingFacet {
    pub note_id: [u8; 32],
    pub post_id: [u8; 32],
    pub rater_root: [u8; 32],
    pub rating_code: u8,
}

/// `ATTR_MEDIA_LABEL`: Media blur label (`"mature"` only on wire; never `"withheld"`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaLabelFacet {
    pub target_entity_id: [u8; 32],
    pub reporter_root: [u8; 32],
    pub label: String,
}

#[derive(Serialize)]
struct ReportTriggerSignPreimage<'a> {
    report_id: [u8; 32],
    category_code: u8,
    track_code: u8,
    target_entity_id: [u8; 32],
    accused_root: [u8; 32],
    reporter_root: [u8; 32],
    provenance_cluster_id: [u8; 32],
    reporter_blind_vertex: [u8; 16],
    reporter_blind_neighbors: &'a [[u8; 16]],
    purge_entity_ids: &'a [[u8; 32]],
    created_ms: u64,
}

/// Suite-`0x03`-signed independent report trigger proof embedded in [`TribunalDossierFacet`]
/// and [`IndictmentCertFacet`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedReportTriggerProof {
    pub report_id: [u8; 32],
    pub category_code: u8,
    pub track_code: u8,
    pub target_entity_id: [u8; 32],
    pub accused_root: [u8; 32],
    pub reporter_root: [u8; 32],
    pub provenance_cluster_id: [u8; 32],
    pub reporter_blind_vertex: [u8; 16],
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reporter_blind_neighbors: Vec<[u8; 16]>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub purge_entity_ids: Vec<[u8; 32]>,
    pub created_ms: u64,
    #[serde(with = "serde_bytes")]
    pub reporter_sig_vk: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub report_sig: Vec<u8>,
}

impl SignedReportTriggerProof {
    pub fn canonical_sign_bytes(&self) -> Result<Vec<u8>, UiError> {
        let pre = ReportTriggerSignPreimage {
            report_id: self.report_id,
            category_code: self.category_code,
            track_code: self.track_code,
            target_entity_id: self.target_entity_id,
            accused_root: self.accused_root,
            reporter_root: self.reporter_root,
            provenance_cluster_id: self.provenance_cluster_id,
            reporter_blind_vertex: self.reporter_blind_vertex,
            reporter_blind_neighbors: &self.reporter_blind_neighbors,
            purge_entity_ids: &self.purge_entity_ids,
            created_ms: self.created_ms,
        };
        let mut out = Vec::new();
        ciborium::into_writer(&pre, &mut out)
            .map_err(|e| UiError::InvalidIpcRequest(format!("report sign preimage: {e}")))?;
        Ok(out)
    }

    #[must_use]
    pub fn verify(&self) -> bool {
        let Some(cat) = ReportCategoryCode::from_code(self.category_code) else {
            return false;
        };
        if self.reporter_root == [0u8; 32]
            || self.accused_root == [0u8; 32]
            || self.reporter_root == self.accused_root
            || self.reporter_blind_vertex == [0u8; 16]
            || self.track_code != cat.track().code()
            || self.report_id
                != derive_report_signal_record_id(
                    &self.accused_root,
                    &self.target_entity_id,
                    self.category_code,
                    &self.reporter_root,
                )
        {
            return false;
        }
        let Ok(msg) = self.canonical_sign_bytes() else {
            return false;
        };
        verify_suite03_root_sig(
            &self.reporter_root,
            &self.reporter_sig_vk,
            &msg,
            &self.report_sig,
            REPORT_SIGNAL_SIG_CTX,
        )
    }
}

/// `ATTR_REPORT_SIGNAL`: Graph-independent Suite-`0x03`-signed report signal
/// (`0` franked ESP envelopes on wire, `0` raw `BaoRoot`s, `0` cleartext direct contact lists).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportSignalFacet {
    pub report_id: [u8; 32],
    pub category_code: u8,
    pub track_code: u8,
    pub target_kind: String,
    pub target_entity_id: [u8; 32],
    pub accused_root: [u8; 32],
    pub reporter_root: [u8; 32],
    pub provenance_cluster_id: [u8; 32],
    pub reporter_blind_vertex: [u8; 16],
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reporter_blind_neighbors: Vec<[u8; 16]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discovery_preview: Option<TribunalJurorDiscoveryView>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub purge_entity_ids: Vec<[u8; 32]>,
    pub created_ms: u64,
    #[serde(with = "serde_bytes")]
    pub reporter_sig_vk: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub report_sig: Vec<u8>,
}

impl ReportSignalFacet {
    #[must_use]
    pub fn to_trigger_proof(&self) -> SignedReportTriggerProof {
        SignedReportTriggerProof {
            report_id: self.report_id,
            category_code: self.category_code,
            track_code: self.track_code,
            target_entity_id: self.target_entity_id,
            accused_root: self.accused_root,
            reporter_root: self.reporter_root,
            provenance_cluster_id: self.provenance_cluster_id,
            reporter_blind_vertex: self.reporter_blind_vertex,
            reporter_blind_neighbors: self.reporter_blind_neighbors.clone(),
            purge_entity_ids: self.purge_entity_ids.clone(),
            created_ms: self.created_ms,
            reporter_sig_vk: self.reporter_sig_vk.clone(),
            report_sig: self.report_sig.clone(),
        }
    }

    pub fn sign(mut self, reporter_sig_vk: Vec<u8>, reporter_sig_sk: &[u8]) -> Result<Self, UiError> {
        self.reporter_sig_vk = reporter_sig_vk;
        let msg = self.to_trigger_proof().canonical_sign_bytes()?;
        self.report_sig =
            Suite03MlKem1024MlDsa87.sig_sign(reporter_sig_sk, &msg, REPORT_SIGNAL_SIG_CTX)?;
        Ok(self)
    }

    #[must_use]
    pub fn verify_signature(&self) -> bool {
        self.to_trigger_proof().verify()
    }
}

/// `ATTR_TRIBUNAL_DOSSIER`: Blind Bridging Tribunal dossier & Discovery view (`0` media bytes,
/// `0` `BlobMediaKey`s, `0` raw `BaoRoot`s in discovery view, `0` respondent prose reply field).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TribunalDossierFacet {
    pub case_id: [u8; 32],
    pub accused_root: [u8; 32],
    pub primary_entity_id: [u8; 32],
    pub category_code: u8,
    pub track_code: u8,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub category_counts: Vec<(u8, u32)>,
    pub reporter_roots: Vec<[u8; 32]>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trigger_reports: Vec<SignedReportTriggerProof>,
    pub discovery_view: TribunalJurorDiscoveryView,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub purge_entity_ids: Vec<[u8; 32]>,
    pub drafted_jurors: Vec<[u8; 32]>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub draft_tickets: Vec<JurorDraftTicket>,
    pub panel_round: u8,
    pub panel_target_size: u8,
    /// Wire/CBOR compatibility field (`0 = OPEN`); authoritative lifecycle status is projected
    /// purely from CRDT facts via [`project_dossier_status_in_rel`] (`SM-23`).
    #[serde(default)]
    pub status_code: u8,
    pub created_ms: u64,
    #[serde(default)]
    pub accused_blind_vertex: [u8; 16],
}

/// Pure CRDT-derived tribunal dossier lifecycle projection (`SM-23`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProjectedDossierStatus {
    Open,
    Exonerated,
    Indicted,
}

impl ProjectedDossierStatus {
    #[inline]
    #[must_use]
    pub const fn is_open(self) -> bool {
        matches!(self, Self::Open)
    }

    #[inline]
    #[must_use]
    pub const fn is_exonerated(self) -> bool {
        matches!(self, Self::Exonerated)
    }

    #[inline]
    #[must_use]
    pub const fn is_indicted(self) -> bool {
        matches!(self, Self::Indicted)
    }
}

/// Collects all finalized [`IndictmentCert`] `case_id`s currently materialized in `rel`.
#[must_use]
pub fn collect_finalized_indictment_case_ids_in_rel(rel: &SpacetimeRelStore) -> HashSet<[u8; 32]> {
    rel.attr_facts(ATTR_INDICTMENT_CERT)
        .into_iter()
        .filter(|f| !f.is_tombstone)
        .filter_map(|f| f.decode_value::<IndictmentCertFacet>().ok())
        .map(|ic| ic.cert.case_id)
        .collect()
}

/// Projects dossier status purely from CRDT facts (`finalized_cases` + dossier tombstones/dominance)
/// without trusting or branching on mutable `dossier.status_code` (`SM-23`).
#[must_use]
pub fn project_dossier_status_in_rel(
    rel: &SpacetimeRelStore,
    case_id: &[u8; 32],
    finalized_cases: Option<&HashSet<[u8; 32]>>,
) -> ProjectedDossierStatus {
    let is_finalized = match finalized_cases {
        Some(set) => set.contains(case_id),
        None => rel
            .attr_facts(ATTR_INDICTMENT_CERT)
            .into_iter()
            .filter(|f| !f.is_tombstone)
            .filter_map(|f| f.decode_value::<IndictmentCertFacet>().ok())
            .any(|ic| &ic.cert.case_id == case_id),
    };
    if is_finalized {
        return ProjectedDossierStatus::Indicted;
    }
    let case_scope = blake3::derive_key(TRIBUNAL_CASE_SCOPE_CONTEXT, case_id);
    let tombstoned_in_derived_scope = rel
        .get_record(&case_scope, case_id)
        .is_some_and(|r| r.is_tombstone);
    let tombstoned_in_stored_scope = rel
        .first_entity_attr_fact(case_id, ATTR_TRIBUNAL_DOSSIER)
        .is_some_and(|df| {
            df.is_tombstone
                || (df.scope_id != [0u8; 32]
                    && rel
                        .get_record(&df.scope_id, case_id)
                        .is_some_and(|r| r.is_tombstone))
        });
    if tombstoned_in_derived_scope || tombstoned_in_stored_scope || rel.is_entity_dominated(case_id)
    {
        return ProjectedDossierStatus::Exonerated;
    }
    ProjectedDossierStatus::Open
}

impl TribunalDossierFacet {
    /// Construct from a verified [`TribunalEvidenceBundle`], immediately projecting the
    /// raw-`BaoRoot`-free [`TribunalJurorDiscoveryView`] while retaining only 32-byte `entity_id`s
    /// for silent relational tombstoning on indictment.
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn from_evidence_bundle(
        accused_root: [u8; 32],
        category_counts: Vec<(u8, u32)>,
        reporter_roots: Vec<[u8; 32]>,
        trigger_reports: Vec<SignedReportTriggerProof>,
        bundle: &TribunalEvidenceBundle,
        drafted_jurors: Vec<[u8; 32]>,
        draft_tickets: Vec<JurorDraftTicket>,
        panel_round: u8,
        panel_target_size: u8,
        created_ms: u64,
    ) -> Self {
        let dv = bundle.to_juror_discovery_view();
        let purge_entity_ids: Vec<[u8; 32]> =
            allowed_discovery_purge_entity_ids(&accused_root, &bundle.primary_entity_id, &dv)
                .into_iter()
                .collect();
        Self {
            case_id: bundle.case_id,
            accused_root,
            primary_entity_id: bundle.primary_entity_id,
            category_code: bundle.category_code,
            track_code: bundle.track.code(),
            category_counts,
            reporter_roots,
            trigger_reports,
            discovery_view: dv,
            purge_entity_ids,
            drafted_jurors,
            draft_tickets,
            panel_round,
            panel_target_size,
            status_code: DOSSIER_STATUS_OPEN,
            created_ms,
            accused_blind_vertex: [0u8; 16],
        }
    }

    #[inline]
    #[must_use]
    pub const fn with_accused_blind_vertex(mut self, bv: [u8; 16]) -> Self {
        self.accused_blind_vertex = bv;
        self
    }
}

#[derive(Serialize)]
struct CivicJurorRollSignPreimage<'a> {
    juror_root: [u8; 32],
    opted_in: bool,
    vrf_pk: [u8; 32],
    standing_q16: u32,
    cluster_id: [u8; 32],
    blind_vertex: [u8; 16],
    blind_neighbor_vertices: &'a [[u8; 16]],
    registered_ms: u64,
    updated_ms: u64,
}

/// `ATTR_CIVIC_JUROR_ROLL`: Opt-in civic evaluator Suite-`0x03`-signed ECVRF registration
/// & CA standing facet (`0` cleartext direct contacts on wire).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CivicJurorRollFacet {
    pub juror_root: [u8; 32],
    pub opted_in: bool,
    pub vrf_pk: [u8; 32],
    pub standing_q16: u32,
    pub cluster_id: [u8; 32],
    pub blind_vertex: [u8; 16],
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blind_neighbor_vertices: Vec<[u8; 16]>,
    pub registered_ms: u64,
    pub updated_ms: u64,
    #[serde(with = "serde_bytes")]
    pub juror_sig_vk: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub roll_sig: Vec<u8>,
}

impl CivicJurorRollFacet {
    pub fn canonical_sign_bytes(&self) -> Result<Vec<u8>, UiError> {
        let pre = CivicJurorRollSignPreimage {
            juror_root: self.juror_root,
            opted_in: self.opted_in,
            vrf_pk: self.vrf_pk,
            standing_q16: self.standing_q16,
            cluster_id: self.cluster_id,
            blind_vertex: self.blind_vertex,
            blind_neighbor_vertices: &self.blind_neighbor_vertices,
            registered_ms: self.registered_ms,
            updated_ms: self.updated_ms,
        };
        let mut out = Vec::new();
        ciborium::into_writer(&pre, &mut out)
            .map_err(|e| UiError::InvalidIpcRequest(format!("juror roll sign preimage: {e}")))?;
        Ok(out)
    }

    pub fn sign(mut self, juror_sig_vk: Vec<u8>, juror_sig_sk: &[u8]) -> Result<Self, UiError> {
        if !is_valid_ecvrf_public_key(&self.vrf_pk) {
            return Err(UiError::InvalidIpcRequest(
                "invalid ECVRF public key on civic juror roll".into(),
            ));
        }
        self.juror_sig_vk = juror_sig_vk;
        let msg = self.canonical_sign_bytes()?;
        self.roll_sig =
            Suite03MlKem1024MlDsa87.sig_sign(juror_sig_sk, &msg, CIVIC_JUROR_ROLL_SIG_CTX)?;
        Ok(self)
    }

    #[must_use]
    pub fn verify_signature(&self) -> bool {
        if self.juror_root == [0u8; 32]
            || self.blind_vertex == [0u8; 16]
            || self.standing_q16 > 65_536
            || !is_valid_ecvrf_public_key(&self.vrf_pk)
        {
            return false;
        }
        let Ok(msg) = self.canonical_sign_bytes() else {
            return false;
        };
        verify_suite03_root_sig(
            &self.juror_root,
            &self.juror_sig_vk,
            &msg,
            &self.roll_sig,
            CIVIC_JUROR_ROLL_SIG_CTX,
        )
    }
}

/// Phase-2 history-informed two-axis sentence vote embedded inside [`TribunalBallotFacet`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TribunalSentenceVote {
    pub min_duration_hours: u64,
    pub max_duration_hours: u64,
    pub min_log_duration_q16: u32,
    pub max_log_duration_q16: u32,
    pub is_permanent: bool,
    pub reach_tier: u8,
}

impl TribunalSentenceVote {
    /// Verifies representation coherence between `(min/max_duration_hours, min/max_log_duration_q16, is_permanent, reach_tier)` (`SM-23`).
    #[must_use]
    pub fn is_coherent(&self) -> bool {
        if parse_reach_tier(self.reach_tier).is_err()
            || self.min_log_duration_q16 > self.max_log_duration_q16
        {
            return false;
        }
        if self.is_permanent {
            if self.max_log_duration_q16 != LOG_DURATION_ETERNITY_Q16 {
                return false;
            }
            if self.min_duration_hours == 0 {
                self.min_log_duration_q16 == LOG_DURATION_ETERNITY_Q16
                    || self.min_log_duration_q16 == 0
            } else {
                self.min_log_duration_q16
                    == hours_to_log_duration_q16(self.min_duration_hours, false)
            }
        } else {
            self.min_duration_hours <= self.max_duration_hours
                && self.max_log_duration_q16 <= MAX_FINITE_LOG_DURATION_Q16
                && self.min_log_duration_q16
                    == hours_to_log_duration_q16(self.min_duration_hours, false)
                && self.max_log_duration_q16
                    == hours_to_log_duration_q16(self.max_duration_hours, false)
        }
    }
}

/// Typed sum-type projection of a juror's two-phase [`TribunalBallotFacet`] (`SM-23`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BallotVote {
    Exonerate,
    Abstain,
    Indict {
        phase1_committed_ms: u64,
        sentence: Option<TribunalSentenceVote>,
    },
}

#[derive(Serialize)]
struct TribunalBallotSignPreimage<'a> {
    case_id: [u8; 32],
    juror_root: [u8; 32],
    cluster_id: [u8; 32],
    ca_standing_q16: u32,
    phase1_choice_code: u8,
    phase2_sentence: Option<TribunalSentenceVote>,
    draft_ticket: &'a JurorDraftTicket,
    discovery_view_digest: [u8; 32],
    committed_ms: u64,
}

/// `ATTR_TRIBUNAL_BALLOT`: Two-phase bifurcated Suite-`0x03`-signed juror ballot carrying ECVRF [`JurorDraftTicket`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TribunalBallotFacet {
    pub case_id: [u8; 32],
    pub juror_root: [u8; 32],
    pub cluster_id: [u8; 32],
    pub ca_standing_q16: u32,
    pub phase1_choice_code: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phase2_sentence: Option<TribunalSentenceVote>,
    pub draft_ticket: JurorDraftTicket,
    #[serde(default)]
    pub discovery_view_digest: [u8; 32],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub juror_roll: Option<CivicJurorRollFacet>,
    pub committed_ms: u64,
    #[serde(with = "serde_bytes")]
    pub juror_sig_vk: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub ballot_sig: Vec<u8>,
}

impl TribunalBallotFacet {
    pub fn canonical_sign_bytes(&self) -> Result<Vec<u8>, UiError> {
        let pre = TribunalBallotSignPreimage {
            case_id: self.case_id,
            juror_root: self.juror_root,
            cluster_id: self.cluster_id,
            ca_standing_q16: self.ca_standing_q16,
            phase1_choice_code: self.phase1_choice_code,
            phase2_sentence: self.phase2_sentence,
            draft_ticket: &self.draft_ticket,
            discovery_view_digest: self.discovery_view_digest,
            committed_ms: self.committed_ms,
        };
        let mut out = Vec::new();
        ciborium::into_writer(&pre, &mut out)
            .map_err(|e| UiError::InvalidIpcRequest(format!("ballot sign preimage: {e}")))?;
        Ok(out)
    }

    pub fn sign(mut self, juror_sig_vk: Vec<u8>, juror_sig_sk: &[u8]) -> Result<Self, UiError> {
        self.juror_sig_vk = juror_sig_vk;
        let msg = self.canonical_sign_bytes()?;
        self.ballot_sig =
            Suite03MlKem1024MlDsa87.sig_sign(juror_sig_sk, &msg, TRIBUNAL_BALLOT_SIG_CTX)?;
        Ok(self)
    }

    #[must_use]
    pub fn without_embedded_roll(&self) -> Self {
        let mut c = self.clone();
        c.juror_roll = None;
        c
    }

    #[must_use]
    pub fn to_ballot_vote(&self) -> Option<BallotVote> {
        match self.phase1_choice_code {
            BALLOT_CHOICE_EXONERATE => {
                self.phase2_sentence.is_none().then_some(BallotVote::Exonerate)
            }
            BALLOT_CHOICE_ABSTAIN => self.phase2_sentence.is_none().then_some(BallotVote::Abstain),
            BALLOT_CHOICE_INDICT => {
                if let Some(ref s) = self.phase2_sentence
                    && !s.is_coherent()
                {
                    return None;
                }
                Some(BallotVote::Indict {
                    phase1_committed_ms: self.committed_ms,
                    sentence: self.phase2_sentence,
                })
            }
            _ => None,
        }
    }

    #[must_use]
    pub fn verify_signature(&self) -> bool {
        if self.juror_root == [0u8; 32]
            || self.ca_standing_q16 > 65_536
            || self.to_ballot_vote().is_none()
            || self.draft_ticket.case_id != self.case_id
        {
            return false;
        }
        if let Some(ref roll) = self.juror_roll
            && (roll.juror_root != self.juror_root
                || !roll.opted_in
                || roll.vrf_pk != self.draft_ticket.juror_vrf_pk
                || !roll.verify_signature())
        {
            return false;
        }
        let Ok(msg) = self.canonical_sign_bytes() else {
            return false;
        };
        verify_suite03_root_sig(
            &self.juror_root,
            &self.juror_sig_vk,
            &msg,
            &self.ballot_sig,
            TRIBUNAL_BALLOT_SIG_CTX,
        )
    }
}

/// Self-verifying `(CivicJurorRollFacet, TribunalBallotFacet)` pair inside [`IndictmentCertFacet`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertifiedJurorBallot {
    pub roll: CivicJurorRollFacet,
    pub ballot: TribunalBallotFacet,
}

/// Offline `Suite 0x01` (`SLH-DSA-SHA2-256f + Ed25519`) Statutory Council signature share (`key_index in 0..3`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatutoryCouncilSigShare {
    pub key_index: u8,
    #[serde(with = "serde_bytes")]
    pub signature: Vec<u8>,
}

fn verify_suite01_council_sig_cached(vk: &[u8], msg: &[u8], sig: &[u8], ctx: &[u8]) -> bool {
    if vk.is_empty() || sig.is_empty() {
        return false;
    }
    const SHARDS: usize = 8;
    const CAP_PER_SHARD: usize = 64;
    type SigShard = (std::collections::HashSet<[u8; 32]>, std::collections::VecDeque<[u8; 32]>);
    static VERIFIED_SUITE01_CACHE: std::sync::OnceLock<[std::sync::Mutex<SigShard>; SHARDS]> =
        std::sync::OnceLock::new();

    let mut h = blake3::Hasher::new_derive_key("mycelium-suite01-council-sig-memo-v1");
    h.update(&(ctx.len() as u64).to_le_bytes());
    h.update(ctx);
    h.update(&(vk.len() as u64).to_le_bytes());
    h.update(vk);
    h.update(&(msg.len() as u64).to_le_bytes());
    h.update(msg);
    h.update(&(sig.len() as u64).to_le_bytes());
    h.update(sig);
    let cache_key = *h.finalize().as_bytes();
    let shard_idx = usize::from(cache_key[0]) & (SHARDS - 1);
    let shards = VERIFIED_SUITE01_CACHE.get_or_init(|| {
        std::array::from_fn(|_| {
            std::sync::Mutex::new((
                std::collections::HashSet::with_capacity(CAP_PER_SHARD),
                std::collections::VecDeque::with_capacity(CAP_PER_SHARD),
            ))
        })
    });
    if shards[shard_idx]
        .lock()
        .is_ok_and(|g| g.0.contains(&cache_key))
    {
        return true;
    }
    let valid = Suite01Frodo1344SlhSha2.sig_verify(vk, msg, sig, ctx);
    if valid
        && let Ok(mut g) = shards[shard_idx].lock()
        && g.0.insert(cache_key)
    {
        if g.1.len() >= CAP_PER_SHARD
            && let Some(evicted) = g.1.pop_front()
        {
            g.0.remove(&evicted);
        }
        g.1.push_back(cache_key);
    }
    valid
}

/// 2-of-3 `Suite 0x01` Statutory Council attestation authorizing Track-A (`1..=2`) contraband purges
/// without ever exposing contraband media or keys to civilian tribunals.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatutoryCouncilAttestation {
    pub case_id: [u8; 32],
    pub accused_root: [u8; 32],
    pub primary_entity_id: [u8; 32],
    pub category_code: u8,
    pub verdict_hlc_ms: u64,
    pub reach_tier: u8,
    pub log_duration_q16: u32,
    pub is_permanent: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub purge_entity_ids: Vec<[u8; 32]>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub withheld_nullifier_digests: Vec<[u8; 32]>,
    pub council_signatures: Vec<StatutoryCouncilSigShare>,
}

impl StatutoryCouncilAttestation {
    #[must_use]
    pub fn canonical_signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            160 + (self.purge_entity_ids.len() + self.withheld_nullifier_digests.len()) * 32,
        );
        out.extend_from_slice(b"MYCELIUM-STATUTORY-COUNCIL-TRACK-A-V1\0");
        out.extend_from_slice(&self.case_id);
        out.extend_from_slice(&self.accused_root);
        out.extend_from_slice(&self.primary_entity_id);
        out.extend_from_slice(&[
            self.category_code,
            self.reach_tier,
            u8::from(self.is_permanent),
        ]);
        out.extend_from_slice(&self.verdict_hlc_ms.to_le_bytes());
        out.extend_from_slice(&self.log_duration_q16.to_le_bytes());
        out.extend_from_slice(&(self.purge_entity_ids.len() as u32).to_le_bytes());
        for eid in &self.purge_entity_ids {
            out.extend_from_slice(eid);
        }
        out.extend_from_slice(&(self.withheld_nullifier_digests.len() as u32).to_le_bytes());
        for nd in &self.withheld_nullifier_digests {
            out.extend_from_slice(nd);
        }
        out
    }

    pub fn sign_with_council_key(&mut self, key_index: u8, suite01_sk: &[u8]) -> Result<(), UiError> {
        if key_index >= 3 {
            return Err(UiError::InvalidIpcRequest(format!(
                "statutory council key_index {key_index} out of bounds (expected 0..3)"
            )));
        }
        let msg = self.canonical_signing_bytes();
        let signature = Suite01Frodo1344SlhSha2.sig_sign(
            suite01_sk,
            &msg,
            STATUTORY_COUNCIL_TRACK_A_SIG_CTX,
        )?;
        self.council_signatures
            .retain(|existing| existing.key_index != key_index);
        self.council_signatures
            .push(StatutoryCouncilSigShare { key_index, signature });
        Ok(())
    }

    #[must_use]
    pub fn count_valid_council_signatures(&self, council_vks: &[Vec<u8>; 3]) -> u8 {
        if self.council_signatures.len() > 3 {
            return 0;
        }
        let msg = self.canonical_signing_bytes();
        let mut seen = [false; 3];
        let mut valid_count = 0u8;
        for share in &self.council_signatures {
            let idx = usize::from(share.key_index);
            if idx >= 3 || seen[idx] {
                continue;
            }
            let vk = &council_vks[idx];
            if verify_suite01_council_sig_cached(
                vk,
                &msg,
                &share.signature,
                STATUTORY_COUNCIL_TRACK_A_SIG_CTX,
            ) {
                seen[idx] = true;
                valid_count = valid_count.saturating_add(1);
            }
        }
        valid_count
    }
}

/// `ATTR_INDICTMENT_CERT`: Self-verifying quorum indictment certificate enforcing silent
/// network-wide entity/CAS purge and two-axis `Duration × Reach` restrictions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndictmentCertFacet {
    pub cert: IndictmentCert,
    pub primary_entity_id: [u8; 32],
    pub is_permanent: bool,
    pub duration_ms: u64,
    pub expires_at_ms: u64,
    pub panel_round: u8,
    pub panel_target_size: u8,
    pub prior_indictments_k: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub prior_certs: Vec<IndictmentCert>,
    pub trigger_reports: Vec<SignedReportTriggerProof>,
    pub drafted_jurors: Vec<[u8; 32]>,
    pub certified_ballots: Vec<CertifiedJurorBallot>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub purge_entity_ids: Vec<[u8; 32]>,
    #[serde(default)]
    pub accused_blind_vertex: [u8; 16],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discovery_view: Option<TribunalJurorDiscoveryView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub council_attestation: Option<StatutoryCouncilAttestation>,
}

impl IndictmentCertFacet {
    /// Builds a Track-A (`1..=2`) statutory contraband [`IndictmentCertFacet`] backed by a
    /// 2-of-3 `Suite 0x01` [`StatutoryCouncilAttestation`].
    pub fn from_statutory_council_attestation(
        att: StatutoryCouncilAttestation,
    ) -> Result<Self, UiError> {
        let rt = parse_reach_tier(att.reach_tier)?;
        let log_dur = if att.is_permanent {
            LOG_DURATION_ETERNITY_Q16
        } else {
            att.log_duration_q16
        };
        let dur_opt = log_duration_q16_to_duration_ms(log_dur, att.is_permanent);
        let duration_ms = dur_opt.unwrap_or(u64::MAX);
        let expires_at_ms = dur_opt.map_or(u64::MAX, |d| att.verdict_hlc_ms.saturating_add(d));
        let cert = IndictmentCert {
            case_id: att.case_id,
            accused_peer_id: PeerId(att.accused_root),
            category_code: u16::from(att.category_code),
            verdict_hlc_ms: att.verdict_hlc_ms,
            reach_tier: rt,
            log_duration_q16: log_dur,
            verified_excerpt_digests: Vec::new(),
            withheld_nullifier_digests: att.withheld_nullifier_digests.clone(),
            distinct_indicting_clusters: u32::from(att.council_signatures.len() as u8),
        };
        Ok(Self {
            cert,
            primary_entity_id: att.primary_entity_id,
            is_permanent: att.is_permanent,
            duration_ms,
            expires_at_ms,
            panel_round: 0,
            panel_target_size: 7,
            prior_indictments_k: 0,
            prior_certs: Vec::new(),
            trigger_reports: Vec::new(),
            drafted_jurors: Vec::new(),
            certified_ballots: Vec::new(),
            purge_entity_ids: att.purge_entity_ids.clone(),
            accused_blind_vertex: [0u8; 16],
            discovery_view: None,
            council_attestation: Some(att),
        })
    }
}

// ---------------------------------------------------------------------------
// Blind Social Graph (`G_blind`) Distance & Independence Helpers
// ---------------------------------------------------------------------------

pub fn insert_blind_edge(
    adj: &mut HashMap<[u8; 16], BTreeSet<[u8; 16]>>,
    a: [u8; 16],
    b: [u8; 16],
    excluded: Option<[u8; 16]>,
) {
    if a == [0u8; 16] || b == [0u8; 16] || a == b {
        return;
    }
    if excluded.is_some_and(|ex| a == ex || b == ex) {
        return;
    }
    adj.entry(a).or_default().insert(b);
    adj.entry(b).or_default().insert(a);
}

#[must_use]
pub fn bfs_blind_distance(
    adj: &HashMap<[u8; 16], BTreeSet<[u8; 16]>>,
    src: [u8; 16],
    dst: [u8; 16],
    max_hops: u8,
) -> u8 {
    if src == [0u8; 16] || dst == [0u8; 16] || src == dst {
        return 0;
    }
    let mut visited = HashSet::new();
    let mut q = VecDeque::new();
    visited.insert(src);
    q.push_back((src, 0u8));
    while let Some((cur, d)) = q.pop_front() {
        if d >= max_hops {
            continue;
        }
        if let Some(neighbors) = adj.get(&cur) {
            for &n in neighbors {
                if n == dst {
                    return d + 1;
                }
                if visited.insert(n) {
                    q.push_back((n, d + 1));
                }
            }
        }
    }
    u8::MAX
}

/// Builds `G_blind` from signed report trigger proofs and certified juror rolls,
/// optionally excluding `excluded_vertex` (`Some(V(accused))` for inter-reporter `g_excl`,
/// `None` for full juror-to-accused `g_full`).
#[must_use]
pub fn build_blind_graph_from_proofs_with_excluded(
    reports: &[SignedReportTriggerProof],
    ballots: &[CertifiedJurorBallot],
    excluded_vertex: Option<[u8; 16]>,
) -> HashMap<[u8; 16], BTreeSet<[u8; 16]>> {
    let mut adj: HashMap<[u8; 16], BTreeSet<[u8; 16]>> = HashMap::new();
    for rep in reports {
        for &nb in &rep.reporter_blind_neighbors {
            insert_blind_edge(&mut adj, rep.reporter_blind_vertex, nb, excluded_vertex);
        }
    }
    for cb in ballots {
        for &nb in &cb.roll.blind_neighbor_vertices {
            insert_blind_edge(&mut adj, cb.roll.blind_vertex, nb, excluded_vertex);
        }
    }
    adj
}

/// Builds the full `G_blind` graph (retaining `V(accused)` edges!) from signed proofs.
#[must_use]
pub fn build_blind_graph_from_proofs(
    reports: &[SignedReportTriggerProof],
    ballots: &[CertifiedJurorBallot],
) -> HashMap<[u8; 16], BTreeSet<[u8; 16]>> {
    build_blind_graph_from_proofs_with_excluded(reports, ballots, None)
}

/// Evaluates graph-independent report clusters (`d >= 3` in `G_blind`, distinct `reporter_root`,
/// distinct 256-bit `provenance_cluster_id: [u8; 32]`) using collision-free ordinal mapping.
#[must_use]
pub fn build_independent_report_signals_in_blind_graph(
    reports: &[SignedReportTriggerProof],
    g_blind: &HashMap<[u8; 16], BTreeSet<[u8; 16]>>,
) -> Vec<IndependentReportSignal> {
    let mut cluster_ordinals: BTreeMap<[u8; 32], u32> = BTreeMap::new();
    let mut next_ord: u32 = 1;
    let mut seen_reporters: BTreeSet<[u8; 32]> = BTreeSet::new();
    let mut admitted_clusters: BTreeSet<u32> = BTreeSet::new();
    let mut admitted_vertices: Vec<[u8; 16]> = Vec::new();
    let mut out = Vec::with_capacity(reports.len());

    for rep in reports {
        if !seen_reporters.insert(rep.reporter_root) {
            continue;
        }
        let ord = *cluster_ordinals
            .entry(rep.provenance_cluster_id)
            .or_insert_with(|| {
                let cur = next_ord;
                next_ord = next_ord.saturating_add(1);
                cur
            });
        let min_dist = if admitted_vertices.is_empty() {
            u8::MAX
        } else {
            admitted_vertices
                .iter()
                .map(|&av| bfs_blind_distance(g_blind, rep.reporter_blind_vertex, av, 4))
                .min()
                .unwrap_or(0)
        };
        if (admitted_vertices.is_empty() || min_dist >= MIN_INDEPENDENT_REPORT_DISTANCE)
            && admitted_clusters.insert(ord)
        {
            admitted_vertices.push(rep.reporter_blind_vertex);
        }
        out.push(IndependentReportSignal {
            reporter_peer_id: PeerId(rep.reporter_root),
            provenance_cluster_id: ord,
            min_social_distance_to_prior: min_dist,
        });
    }
    out
}

#[must_use]
pub fn count_blind_independent_report_clusters(
    reports: &[SignedReportTriggerProof],
    g_blind: &HashMap<[u8; 16], BTreeSet<[u8; 16]>>,
) -> u32 {
    count_independent_report_clusters(&build_independent_report_signals_in_blind_graph(
        reports, g_blind,
    ))
}

#[must_use]
pub fn qualifies_blind_independent_reports(
    reports: &[SignedReportTriggerProof],
    g_blind: &HashMap<[u8; 16], BTreeSet<[u8; 16]>>,
) -> bool {
    qualifies_tribunal_independent_reports(&build_independent_report_signals_in_blind_graph(
        reports, g_blind,
    ))
}

// ---------------------------------------------------------------------------
// Typed `RelWireFact` Builders
// ---------------------------------------------------------------------------

use super::rel_codec::{finalize_rel_fact, map_rel_err};

pub fn build_peer_blind_vertex_fact(facet: &PeerBlindVertexFacet) -> Result<RelWireFact, UiError> {
    let edges = vec![RelEdgeRef {
        kind: EDGE_AUTHOR,
        target: facet.owner_root,
    }];
    finalize_rel_fact(ATTR_PEER_BLIND_VERTEX, facet.owner_root, 0, edges, facet)
}

pub fn build_pair_no_contact_fact(facet: &PairNoContactFacet) -> Result<RelWireFact, UiError> {
    let edges = vec![
        RelEdgeRef {
            kind: EDGE_AUTHOR,
            target: facet.initiator_root,
        },
        RelEdgeRef {
            kind: EDGE_PEER,
            target: facet.target_root,
        },
    ];
    finalize_rel_fact(
        ATTR_PAIR_NO_CONTACT,
        facet.target_root,
        u64::from(facet.active),
        edges,
        facet,
    )
}

pub fn build_context_note_fact(note: &ContextNoteFacet) -> Result<RelWireFact, UiError> {
    let edges = vec![
        RelEdgeRef {
            kind: EDGE_PARENT,
            target: note.post_id,
        },
        RelEdgeRef {
            kind: EDGE_AUTHOR,
            target: note.author_root,
        },
    ];
    finalize_rel_fact(ATTR_CONTEXT_NOTE, note.post_id, note.created_ms, edges, note)
}

pub fn build_context_note_rating_fact(
    rating: &ContextNoteRatingFacet,
) -> Result<RelWireFact, UiError> {
    let edges = vec![
        RelEdgeRef {
            kind: EDGE_PARENT,
            target: rating.note_id,
        },
        RelEdgeRef {
            kind: EDGE_ROOT,
            target: rating.post_id,
        },
        RelEdgeRef {
            kind: EDGE_AUTHOR,
            target: rating.rater_root,
        },
    ];
    finalize_rel_fact(
        ATTR_CONTEXT_NOTE_RATING,
        rating.note_id,
        u64::from(rating.rating_code),
        edges,
        rating,
    )
}

pub fn build_media_label_fact(label: &MediaLabelFacet) -> Result<RelWireFact, UiError> {
    let edges = vec![
        RelEdgeRef {
            kind: EDGE_PARENT,
            target: label.target_entity_id,
        },
        RelEdgeRef {
            kind: EDGE_AUTHOR,
            target: label.reporter_root,
        },
    ];
    finalize_rel_fact(ATTR_MEDIA_LABEL, label.target_entity_id, 0, edges, label)
}

pub fn build_report_signal_fact(sig: &ReportSignalFacet) -> Result<RelWireFact, UiError> {
    let edges = vec![
        RelEdgeRef {
            kind: EDGE_AUTHOR,
            target: sig.reporter_root,
        },
        RelEdgeRef {
            kind: EDGE_PEER,
            target: sig.accused_root,
        },
        RelEdgeRef {
            kind: EDGE_PARENT,
            target: sig.target_entity_id,
        },
    ];
    finalize_rel_fact(
        ATTR_REPORT_SIGNAL,
        sig.accused_root,
        u64::from(sig.category_code),
        edges,
        sig,
    )
}

pub fn build_tribunal_dossier_fact(
    author_root: [u8; 32],
    dossier: &TribunalDossierFacet,
) -> Result<RelWireFact, UiError> {
    let mut edges = Vec::with_capacity(3 + dossier.drafted_jurors.len());
    edges.push(RelEdgeRef {
        kind: EDGE_AUTHOR,
        target: author_root,
    });
    edges.push(RelEdgeRef {
        kind: EDGE_PEER,
        target: dossier.accused_root,
    });
    edges.push(RelEdgeRef {
        kind: EDGE_PARENT,
        target: dossier.primary_entity_id,
    });
    for &juror in &dossier.drafted_jurors {
        edges.push(RelEdgeRef {
            kind: EDGE_PEER,
            target: juror,
        });
    }
    finalize_rel_fact(
        ATTR_TRIBUNAL_DOSSIER,
        dossier.case_id,
        u64::from(dossier.status_code),
        edges,
        dossier,
    )
}

pub fn build_tribunal_ballot_fact(ballot: &TribunalBallotFacet) -> Result<RelWireFact, UiError> {
    let edges = vec![
        RelEdgeRef {
            kind: EDGE_PARENT,
            target: ballot.case_id,
        },
        RelEdgeRef {
            kind: EDGE_AUTHOR,
            target: ballot.juror_root,
        },
    ];
    finalize_rel_fact(
        ATTR_TRIBUNAL_BALLOT,
        ballot.case_id,
        u64::from(ballot.phase1_choice_code),
        edges,
        ballot,
    )
}

pub fn build_indictment_cert_fact(
    issuer_root: [u8; 32],
    facet: &IndictmentCertFacet,
) -> Result<RelWireFact, UiError> {
    let accused_root = facet.cert.accused_peer_id.0;
    let edges = vec![
        RelEdgeRef {
            kind: EDGE_AUTHOR,
            target: issuer_root,
        },
        RelEdgeRef {
            kind: EDGE_PEER,
            target: accused_root,
        },
        RelEdgeRef {
            kind: EDGE_PARENT,
            target: facet.cert.case_id,
        },
    ];
    finalize_rel_fact(
        ATTR_INDICTMENT_CERT,
        accused_root,
        u64::from(facet.cert.reach_tier.code()),
        edges,
        facet,
    )
}

pub fn build_civic_juror_roll_fact(roll: &CivicJurorRollFacet) -> Result<RelWireFact, UiError> {
    let edges = vec![RelEdgeRef {
        kind: EDGE_AUTHOR,
        target: roll.juror_root,
    }];
    RelWireFact::new_cbor(
        ATTR_CIVIC_JUROR_ROLL,
        roll.juror_root,
        u64::from(roll.opted_in),
        edges,
        roll,
    )
    .map_err(map_rel_err)
}

/// Evaluates the highest active `(reach_tier, expires_at_ms)` restriction for `root_id`
/// across both an optional cached restriction `(tier, is_permanent, expires_at_ms)` and persisted `ATTR_INDICTMENT_CERT` facts.
#[must_use]
pub fn active_reach_restriction_in_rel(
    rel: &SpacetimeRelStore,
    root_id: &[u8; 32],
    now_ms: u64,
    cached: Option<(u8, bool, u64)>,
) -> (u8, u64) {
    let mut best_tier = 0u8;
    let mut best_exp = 0u64;
    if let Some((tier, is_perm, exp_ms)) = cached
        && (is_perm || exp_ms > now_ms)
    {
        best_tier = tier;
        best_exp = if is_perm { u64::MAX } else { exp_ms };
    }
    for f in rel.entity_attr_facts(root_id, ATTR_INDICTMENT_CERT) {
        if !f.is_tombstone
            && let Ok(ic) = f.decode_value::<IndictmentCertFacet>()
            && ic.cert.accused_peer_id.0 == *root_id
            && (ic.is_permanent || ic.expires_at_ms > now_ms)
        {
            let tier = ic.cert.reach_tier.code();
            let exp = if ic.is_permanent {
                u64::MAX
            } else {
                ic.expires_at_ms
            };
            if tier > best_tier || (tier == best_tier && exp > best_exp) {
                best_tier = tier;
                best_exp = exp;
            }
        }
    }
    (best_tier, if best_tier == 0 { 0 } else { best_exp })
}

/// Collects deduplicated prior [`IndictmentCert`] records for `accused_root`, sorted causally.
#[must_use]
pub fn collect_prior_indictment_certs(
    rel: &SpacetimeRelStore,
    accused_root: [u8; 32],
    exclude_case_id: Option<[u8; 32]>,
) -> Vec<IndictmentCert> {
    let mut certs = Vec::new();
    for f in rel.entity_attr_facts(&accused_root, ATTR_INDICTMENT_CERT) {
        if !f.is_tombstone
            && let Ok(ic) = f.decode_value::<IndictmentCertFacet>()
            && ic.cert.accused_peer_id.0 == accused_root
            && exclude_case_id.is_none_or(|ex| ic.cert.case_id != ex)
        {
            certs.push(ic.cert);
        }
    }
    certs.sort_by(|a, b| {
        a.verdict_hlc_ms
            .cmp(&b.verdict_hlc_ms)
            .then_with(|| a.case_id.cmp(&b.case_id))
    });
    let mut seen = HashSet::new();
    certs.retain(|c| seen.insert(c.case_id));
    certs
}

/// Computes the exact set of content entity IDs eligible for silent indictment purge from a
/// bound [`TribunalJurorDiscoveryView`]: strictly `primary_entity_id` (when content-level) plus
/// any [`TribunalEvidenceEntry::WithheldByStatutoryFirewall`] causal slots — NEVER `omitted_media`
/// on `±5` surrounding innocent context excerpts!
#[must_use]
pub fn allowed_discovery_purge_entity_ids(
    accused_root: &[u8; 32],
    primary_entity_id: &[u8; 32],
    dv: &TribunalJurorDiscoveryView,
) -> BTreeSet<[u8; 32]> {
    let mut allowed = BTreeSet::new();
    if !dv.is_account_level_target
        && *primary_entity_id != [0u8; 32]
        && primary_entity_id != accused_root
    {
        allowed.insert(*primary_entity_id);
    }
    for entry in &dv.entries {
        if let TribunalEvidenceEntry::WithheldByStatutoryFirewall(stub) = entry
            && stub.entity_id != [0u8; 32]
            && stub.entity_id != *accused_root
        {
            allowed.insert(stub.entity_id);
        }
    }
    allowed
}

/// Collects all content entity IDs (`0` `BaoRoot`s on wire!) targeted for silent indictment purge,
/// strictly constrained to `primary_entity_id` plus `WithheldByStatutoryFirewall` entries bound in
/// `dossier.discovery_view` (never `omitted_media` on `±5` context items and never unverified `ATTR_REPORT_SIGNAL` lists).
#[must_use]
pub fn collect_indictment_purge_entity_ids_from_rel(
    _rel: &SpacetimeRelStore,
    dossier: &TribunalDossierFacet,
) -> Vec<[u8; 32]> {
    allowed_discovery_purge_entity_ids(
        &dossier.accused_root,
        &dossier.primary_entity_id,
        &dossier.discovery_view,
    )
    .into_iter()
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use mycelium_trust::{LOG_DURATION_1_DAY_Q16, LOG_DURATION_7_DAYS_Q16};

    #[test]
    fn tribunal_schema_registration_and_duration_roundtrip() {
        let mut store = SpacetimeRelStore::new();
        register_tribunal_schema(&mut store);
        for tag_num in 15..=23 {
            assert_eq!(store.attr_law(AttrTag(tag_num)), REL_LATTICE_LWW_HLC);
        }
        assert_eq!(store.attr_law(ATTR_PEER_BLIND_VERTEX), REL_LATTICE_LWW_HLC);

        let d1 = hours_to_log_duration_q16(24, false);
        assert!(d1.abs_diff(LOG_DURATION_1_DAY_Q16) <= 2);
        let ms1 = log_duration_q16_to_duration_ms(d1, false).expect("finite 24h");
        assert!(ms1.abs_diff(86_400_000) <= 5_000);

        let d7 = hours_to_log_duration_q16(24 * 7, false);
        assert!(d7.abs_diff(LOG_DURATION_7_DAYS_Q16) <= 2);
        assert_eq!(
            hours_to_log_duration_q16(0, true),
            LOG_DURATION_ETERNITY_Q16
        );
        assert_eq!(
            log_duration_q16_to_duration_ms(LOG_DURATION_ETERNITY_Q16, true),
            None
        );

        let (self_harm, cat_none) = parse_report_category_slug("self_harm").unwrap();
        assert!(self_harm && cat_none.is_none());
        let (crisis2, cs) = parse_report_category_slug("child_safety").unwrap();
        assert!(!crisis2 && cs == Some(ReportCategoryCode::ChildSafety));
        assert!(parse_report_category_slug("misinformation").is_err());
    }

    #[test]
    fn sm23_trigger_proof_track_code_coherence_and_dossier_projection() {
        let (vk, sk) = Suite03MlKem1024MlDsa87.sig_keygen(&[0x5au8; 64]).unwrap();
        let reporter_root = *blake3::hash(&vk).as_bytes();
        let accused_root = [0x42u8; 32];
        let target_eid = [0x77u8; 32];
        let bv = derive_blind_vertex_from_sk(&sk);
        let valid_sig = ReportSignalFacet {
            report_id: derive_report_signal_record_id(
                &accused_root,
                &target_eid,
                ReportCategoryCode::AbuseHarassmentHate.code(),
                &reporter_root,
            ),
            category_code: ReportCategoryCode::AbuseHarassmentHate.code(),
            track_code: ReportCategoryCode::AbuseHarassmentHate.track().code(),
            target_kind: "post".into(),
            target_entity_id: target_eid,
            accused_root,
            reporter_root,
            provenance_cluster_id: [0x11u8; 32],
            reporter_blind_vertex: bv,
            reporter_blind_neighbors: Vec::new(),
            discovery_preview: None,
            purge_entity_ids: Vec::new(),
            created_ms: 50_000,
            reporter_sig_vk: Vec::new(),
            report_sig: Vec::new(),
        }
        .sign(vk.clone(), &sk)
        .unwrap();
        assert!(valid_sig.verify_signature());
        assert!(valid_sig.to_trigger_proof().verify());

        // Forged mismatched `track_code` (Track A code on a Track D category) must fail verification!
        let forged_sig = ReportSignalFacet {
            track_code: ReportTrack::TrackAStatutoryContraband.code(),
            ..valid_sig.clone()
        }
        .sign(vk, &sk)
        .unwrap();
        assert!(!forged_sig.verify_signature());
        assert!(!forged_sig.to_trigger_proof().verify());

        // `TribunalSentenceVote::is_coherent` checks
        let valid_finite = TribunalSentenceVote {
            min_duration_hours: 24,
            max_duration_hours: 72,
            min_log_duration_q16: hours_to_log_duration_q16(24, false),
            max_log_duration_q16: hours_to_log_duration_q16(72, false),
            is_permanent: false,
            reach_tier: 1,
        };
        assert!(valid_finite.is_coherent());
        assert!(
            !(TribunalSentenceVote {
                is_permanent: true,
                ..valid_finite
            })
            .is_coherent()
        );
        assert!(
            !(TribunalSentenceVote {
                max_log_duration_q16: LOG_DURATION_ETERNITY_Q16,
                ..valid_finite
            })
            .is_coherent()
        );

        // `project_dossier_status_in_rel` ignores stale `status_code` and projects purely from CRDT facts!
        let mut store = SpacetimeRelStore::new();
        register_tribunal_schema(&mut store);
        let case_id = [0x99u8; 32];
        let case_scope = blake3::derive_key(TRIBUNAL_CASE_SCOPE_CONTEXT, &case_id);
        let stale_dossier = TribunalDossierFacet {
            case_id,
            accused_root,
            primary_entity_id: target_eid,
            category_code: ReportCategoryCode::AbuseHarassmentHate.code(),
            track_code: ReportCategoryCode::AbuseHarassmentHate.track().code(),
            category_counts: vec![(ReportCategoryCode::AbuseHarassmentHate.code(), 3)],
            reporter_roots: Vec::new(),
            trigger_reports: Vec::new(),
            accused_blind_vertex: [0u8; 16],
            discovery_view: TribunalJurorDiscoveryView {
                case_id,
                primary_entity_id: target_eid,
                is_account_level_target: false,
                category_code: ReportCategoryCode::AbuseHarassmentHate.code(),
                track: ReportCategoryCode::AbuseHarassmentHate.track(),
                entries: Vec::new(),
                absence_commitments: Vec::new(),
                excerpt_auth_digests: Vec::new(),
            },
            purge_entity_ids: Vec::new(),
            drafted_jurors: Vec::new(),
            draft_tickets: Vec::new(),
            panel_round: 0,
            panel_target_size: 7,
            status_code: DOSSIER_STATUS_EXONERATED, // Stale field ignored!
            created_ms: 10_000,
        };
        let dwf = build_tribunal_dossier_fact(reporter_root, &stale_dossier).unwrap();
        let _ = store.apply_record_with_authority(
            case_scope,
            case_id,
            reporter_root,
            10_000,
            0,
            false,
            0,
            Some(dwf),
            false,
            &[],
        );
        assert_eq!(
            project_dossier_status_in_rel(&store, &case_id, None),
            ProjectedDossierStatus::Open
        );

        let ic = IndictmentCertFacet {
            cert: IndictmentCert {
                case_id,
                accused_peer_id: PeerId(accused_root),
                category_code: u16::from(ReportCategoryCode::AbuseHarassmentHate.code()),
                verdict_hlc_ms: 20_000,
                log_duration_q16: hours_to_log_duration_q16(24, false),
                reach_tier: ReachTier::Tier1CommonsQuarantine,
                verified_excerpt_digests: Vec::new(),
                withheld_nullifier_digests: Vec::new(),
                distinct_indicting_clusters: 3,
            },
            primary_entity_id: target_eid,
            is_permanent: false,
            duration_ms: 86_400_000,
            expires_at_ms: 106_400_000,
            panel_round: 0,
            panel_target_size: 7,
            prior_indictments_k: 0,
            prior_certs: Vec::new(),
            trigger_reports: Vec::new(),
            drafted_jurors: Vec::new(),
            certified_ballots: Vec::new(),
            purge_entity_ids: Vec::new(),
            accused_blind_vertex: [0u8; 16],
            discovery_view: None,
            council_attestation: None,
        };
        let iwf = build_indictment_cert_fact(reporter_root, &ic).unwrap();
        let _ = store.apply_record_with_authority(
            case_scope,
            derive_indictment_cert_record_id(&case_id),
            reporter_root,
            20_000,
            0,
            false,
            0,
            Some(iwf),
            false,
            &[],
        );
        assert_eq!(
            project_dossier_status_in_rel(&store, &case_id, None),
            ProjectedDossierStatus::Indicted
        );
    }
}
