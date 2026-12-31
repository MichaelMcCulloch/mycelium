// SPDX-License-Identifier: AGPL-3.0-or-later
//! Capability-Gated Gatherings (`mycelium-data::gatherings`).

use serde::{Deserialize, Serialize};

use crate::verified_frontier_data::{
    RSVP_CODE_GOING, RSVP_CODE_MAYBE, RSVP_CODE_NOT_GOING, can_reveal_gathering_venue_kernel,
    gathering_expiry_unix_s_kernel, gathering_key_must_erase,
};
pub use crate::verified_frontier_data::GATHERING_TTL_SECONDS;

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RsvpStatus {
    Going,
    Maybe,
    NotGoing,
}

impl RsvpStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Going => "going",
            Self::Maybe => "maybe",
            Self::NotGoing => "not_going",
        }
    }

    #[must_use]
    pub const fn as_display_label(&self) -> &'static str {
        match self {
            Self::Going => "Going",
            Self::Maybe => "Maybe",
            Self::NotGoing => "Not going",
        }
    }

    #[must_use]
    pub const fn to_code(&self) -> u8 {
        match self {
            Self::Going => RSVP_CODE_GOING,
            Self::Maybe => RSVP_CODE_MAYBE,
            Self::NotGoing => RSVP_CODE_NOT_GOING,
        }
    }

    #[must_use]
    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            RSVP_CODE_GOING => Some(Self::Going),
            RSVP_CODE_MAYBE => Some(Self::Maybe),
            RSVP_CODE_NOT_GOING => Some(Self::NotGoing),
            _ => None,
        }
    }
}

#[must_use]
pub const fn can_reveal_gathering_venue(rsvp_status: Option<RsvpStatus>, cap_valid: bool) -> bool {
    let code = match rsvp_status {
        Some(s) => s.to_code(),
        None => 0,
    };
    can_reveal_gathering_venue_kernel(code, cap_valid)
}

#[must_use]
pub const fn gathering_expiry_unix_s(created_unix_s: u64) -> u64 {
    gathering_expiry_unix_s_kernel(created_unix_s)
}

#[must_use]
pub const fn gathering_should_erase_keys(
    honest: bool,
    expires_unix_s: u64,
    now_unix_s: u64,
) -> bool {
    gathering_key_must_erase(honest, expires_unix_s, now_unix_s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rsvp_status_codes_and_display_labels() {
        assert_eq!(RsvpStatus::Going.as_str(), "going");
        assert_eq!(RsvpStatus::Maybe.as_str(), "maybe");
        assert_eq!(RsvpStatus::NotGoing.as_str(), "not_going");

        assert_eq!(RsvpStatus::Going.as_display_label(), "Going");
        assert_eq!(RsvpStatus::Maybe.as_display_label(), "Maybe");
        assert_eq!(RsvpStatus::NotGoing.as_display_label(), "Not going");

        for status in [RsvpStatus::Going, RsvpStatus::Maybe, RsvpStatus::NotGoing] {
            let code = status.to_code();
            assert_eq!(RsvpStatus::from_code(code), Some(status));
            let json_val = serde_json::to_value(status).unwrap();
            assert_eq!(
                json_val,
                serde_json::Value::String(status.as_str().to_string())
            );
            let parsed: RsvpStatus = serde_json::from_value(json_val).unwrap();
            assert_eq!(parsed, status);
        }
        assert_eq!(RsvpStatus::Going.to_code(), 1);
        assert_eq!(RsvpStatus::Maybe.to_code(), 2);
        assert_eq!(RsvpStatus::NotGoing.to_code(), 3);
        assert_eq!(RsvpStatus::from_code(0), None);
        assert_eq!(RsvpStatus::from_code(4), None);
        assert_eq!(RsvpStatus::from_code(u8::MAX), None);
    }

    #[test]
    fn venue_reveal_and_expiry_kernels() {
        assert!(can_reveal_gathering_venue(Some(RsvpStatus::Going), true));
        assert!(!can_reveal_gathering_venue(Some(RsvpStatus::Going), false));
        assert!(!can_reveal_gathering_venue(Some(RsvpStatus::Maybe), true));
        assert!(!can_reveal_gathering_venue(Some(RsvpStatus::NotGoing), true));
        assert!(!can_reveal_gathering_venue(None, true));
        let exp = gathering_expiry_unix_s(1_700_000_000);
        assert_eq!(exp, 1_700_000_000 + GATHERING_TTL_SECONDS);
        assert!(!gathering_should_erase_keys(true, exp, exp - 1));
        assert!(gathering_should_erase_keys(true, exp, exp));
    }
}
