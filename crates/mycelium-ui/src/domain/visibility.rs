// SPDX-License-Identifier: AGPL-3.0-or-later
//! Data-driven Visibility Ring policy table, scope ring byte codecs, and relay authorization.
//!
//! Pure leaf bounded context: depends only on `crate::error`, `crate::verified_kernels`,
//! `mycelium_caps::AudienceRing`, and `mycelium_data::ScopePolicy`.

use mycelium_caps::AudienceRing;
use mycelium_data::ScopePolicy;

use crate::error::UiError;
use crate::verified_kernels::authorize_transitive_post_relay;

pub const SCOPE_RING_SELF: u8 = 0x00;
pub const SCOPE_RING_FRIENDS: u8 = 0x01;
pub const SCOPE_RING_FOAF: u8 = 0x02;
pub const SCOPE_RING_PUBLIC: u8 = 0x03;

/// Canonical social visibility ring for posts, stories, and gatherings.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum VisibilityRing {
    SelfOnly,
    Friends,
    Foaf,
    Public,
}

/// Static policy descriptor row for a [`VisibilityRing`] variant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VisibilityPolicyDescriptor {
    pub ring_kind: VisibilityRing,
    pub canonical_tag: &'static str,
    pub ui_label: &'static str,
    pub scope_ring_byte: u8,
    pub is_one_hop_confidential: bool,
    pub allows_transitive_relay: bool,
    pub uses_waveguide: bool,
    pub gibbs_affinity_q16: u32,
}

const fn desc(
    ring_kind: VisibilityRing,
    canonical_tag: &'static str,
    ui_label: &'static str,
    scope_ring_byte: u8,
    is_one_hop_confidential: bool,
    allows_transitive_relay: bool,
    uses_waveguide: bool,
    gibbs_affinity_q16: u32,
) -> VisibilityPolicyDescriptor {
    VisibilityPolicyDescriptor {
        ring_kind,
        canonical_tag,
        ui_label,
        scope_ring_byte,
        is_one_hop_confidential,
        allows_transitive_relay,
        uses_waveguide,
        gibbs_affinity_q16,
    }
}

/// Authoritative static visibility policy table indexed by [`VisibilityRing`].
pub const VISIBILITY_POLICIES: [VisibilityPolicyDescriptor; 4] = [
    desc(VisibilityRing::SelfOnly, "RING_SELF", "Self", SCOPE_RING_SELF, false, false, false, 65_535),
    desc(VisibilityRing::Friends, "RING_FRIENDS", "Friends", SCOPE_RING_FRIENDS, true, false, false, 49_152),
    desc(VisibilityRing::Foaf, "RING_FOAF", "Friends of friends", SCOPE_RING_FOAF, false, true, false, 32_768),
    desc(VisibilityRing::Public, "RING_PUBLIC", "Public", SCOPE_RING_PUBLIC, false, true, true, 16_384),
];

impl VisibilityRing {
    pub fn parse(raw: &str) -> Result<Self, UiError> {
        match raw.trim() {
            "RING_SELF" => Ok(Self::SelfOnly),
            "RING_FRIENDS" => Ok(Self::Friends),
            "RING_FOAF" | "Friends of friends" => Ok(Self::Foaf),
            "RING_PUBLIC" => Ok(Self::Public),
            t => Err(UiError::InvalidIpcRequest(format!("unsupported visibility `{t}`"))),
        }
    }

    #[must_use]
    pub fn from_wire(raw_ring: &str, is_public: bool) -> Self {
        match raw_ring.trim() {
            "RING_SELF" => Self::SelfOnly,
            "RING_FRIENDS" => Self::Friends,
            "RING_PUBLIC" => Self::Public,
            _ if is_public => Self::Public,
            "RING_FOAF" => Self::Foaf,
            _ => Self::Friends,
        }
    }

    #[must_use]
    pub const fn from_scope_ring_byte(ring: u8) -> Self {
        match ring {
            SCOPE_RING_SELF => Self::SelfOnly,
            SCOPE_RING_FOAF => Self::Foaf,
            SCOPE_RING_PUBLIC => Self::Public,
            _ => Self::Friends,
        }
    }

    #[must_use]
    pub const fn from_audience_ring(ring: AudienceRing, is_public: bool) -> Self {
        match ring {
            AudienceRing::RingSelf => Self::SelfOnly,
            AudienceRing::RingFriends | AudienceRing::RingCircle(_) => Self::Friends,
            AudienceRing::RingFoaf => if is_public { Self::Public } else { Self::Foaf },
        }
    }

    #[must_use]
    pub const fn to_audience_ring(self) -> AudienceRing {
        match self {
            Self::SelfOnly => AudienceRing::RingSelf,
            Self::Friends => AudienceRing::RingFriends,
            Self::Foaf | Self::Public => AudienceRing::RingFoaf,
        }
    }

    #[must_use]
    pub const fn descriptor(self) -> &'static VisibilityPolicyDescriptor {
        match self {
            Self::SelfOnly => &VISIBILITY_POLICIES[0],
            Self::Friends => &VISIBILITY_POLICIES[1],
            Self::Foaf => &VISIBILITY_POLICIES[2],
            Self::Public => &VISIBILITY_POLICIES[3],
        }
    }

    #[must_use] pub const fn canonical_tag(self) -> &'static str { self.descriptor().canonical_tag }
    #[must_use] pub const fn ui_label(self) -> &'static str { self.descriptor().ui_label }
    #[must_use] pub const fn is_one_hop_confidential(self) -> bool { self.descriptor().is_one_hop_confidential }
    #[must_use] pub const fn uses_waveguide(self) -> bool { self.descriptor().uses_waveguide }
    #[must_use] pub const fn is_self_only(self) -> bool { matches!(self, Self::SelfOnly) }

    /// Verus-verified transitive relay authorization derived directly from [`VisibilityPolicyDescriptor`].
    #[must_use]
    pub fn allows_transitive_relay(self) -> bool {
        let d = self.descriptor();
        authorize_transitive_post_relay(
            d.uses_waveguide,
            matches!(self, Self::Foaf),
            matches!(self, Self::Friends),
            false,
        )
    }

    #[must_use]
    pub fn to_scope_policy(self) -> ScopePolicy {
        match self {
            Self::SelfOnly => ScopePolicy::SelfOnly,
            Self::Friends => ScopePolicy::AuthorContacts1Hop,
            Self::Foaf if self.allows_transitive_relay() => ScopePolicy::Contacts2HopFoaf,
            Self::Public if self.allows_transitive_relay() => ScopePolicy::ContactsOrSoftBridge,
            Self::Foaf | Self::Public => ScopePolicy::AuthorContacts1Hop,
        }
    }
}

#[must_use]
pub fn ring_to_scope_policy(ring: u8) -> ScopePolicy {
    VisibilityRing::from_scope_ring_byte(ring).to_scope_policy()
}

#[must_use]
pub fn ring_byte_to_ui_str(ring: u8) -> String {
    VisibilityRing::from_scope_ring_byte(ring).ui_label().to_string()
}

#[must_use]
pub fn parse_ring_to_byte(raw: &str) -> u8 {
    match raw.trim().to_ascii_uppercase().as_str() {
        "RING_SELF" | "SELF" => SCOPE_RING_SELF,
        "RING_FOAF" | "FOAF" | "FRIENDS OF FRIENDS" => SCOPE_RING_FOAF,
        "RING_PUBLIC" | "PUBLIC" => SCOPE_RING_PUBLIC,
        _ => SCOPE_RING_FRIENDS,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_table_enforces_orthogonality_and_verus_kernel_parity() {
        for desc in VISIBILITY_POLICIES {
            assert_eq!(desc.ring_kind.descriptor(), &desc);
            assert_eq!(desc.ring_kind.allows_transitive_relay(), desc.allows_transitive_relay);
            assert_eq!(VisibilityRing::from_scope_ring_byte(desc.scope_ring_byte), desc.ring_kind);
            assert_eq!(ring_byte_to_ui_str(desc.scope_ring_byte), desc.ui_label);
            assert_eq!(parse_ring_to_byte(desc.canonical_tag), desc.scope_ring_byte);
            assert_eq!(parse_ring_to_byte(desc.ui_label), desc.scope_ring_byte);
        }
        assert_eq!(ring_to_scope_policy(SCOPE_RING_SELF), ScopePolicy::SelfOnly);
        assert_eq!(ring_to_scope_policy(SCOPE_RING_FRIENDS), ScopePolicy::AuthorContacts1Hop);
        assert_eq!(ring_to_scope_policy(SCOPE_RING_FOAF), ScopePolicy::Contacts2HopFoaf);
        assert_eq!(ring_to_scope_policy(SCOPE_RING_PUBLIC), ScopePolicy::ContactsOrSoftBridge);
        assert_eq!(VisibilityRing::from_wire("RING_FRIENDS", true), VisibilityRing::Friends);
        assert_eq!(VisibilityRing::from_wire("RING_SELF", true), VisibilityRing::SelfOnly);
        assert_eq!(VisibilityRing::from_wire("RING_FOAF", true), VisibilityRing::Public);
        assert!(VisibilityRing::parse("RING_CIRCLE").is_err());
    }
}
