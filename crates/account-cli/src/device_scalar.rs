//! Scalar grammars for device-approval messages and signing transcripts.
//!
//! Every new generation, version, sequence and time field on the device-approval
//! routes is a JSON string holding a canonical decimal, so a JSON number is refused
//! there. The one exception this CLI decodes is `retry_after_s`, a small integer.
//! Both wire decoders and transcript builders use these helpers, so there is one copy
//! of each rule.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Deserializer};

/// Largest integer the section 14 grammar allows, in either wire type
/// (`9007199254740991`).
pub const MAX_INTEGER: u64 = 9_007_199_254_740_991;

/// Seconds one device waits between enrollment status polls (section 5).
pub const RETRY_SECONDS: u64 = 60;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Grammar {
    Ulid,
    LowerHex32,
    Decimal,
    PositiveDecimal,
    Nonce,
    Roster,
    Platform,
    Action,
    Purpose,
    RemovalKind,
    NoticeKind,
    SigninMethod,
    DisplayText,
    /// A computer actor carries the literal `-` here, never a phone key id.
    ComputerActorKeyId,
    Ed25519Key,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ScalarError {
    #[error("invalid {field}: expected {grammar:?}")]
    InvalidField {
        field: &'static str,
        grammar: Grammar,
    },
}

type Result<T> = std::result::Result<T, ScalarError>;

fn invalid<T>(field: &'static str, grammar: Grammar) -> Result<T> {
    Err(ScalarError::InvalidField { field, grammar })
}

/// Canonical uppercase ULID: `[0-7][0-9A-HJKMNP-TV-Z]{25}`.
pub fn validate_ulid(field: &'static str, s: &str) -> Result<()> {
    if s.len() == 26
        && matches!(s.as_bytes()[0], b'0'..=b'7')
        && s.bytes()
            .all(|b| b"0123456789ABCDEFGHJKMNPQRSTVWXYZ".contains(&b))
    {
        Ok(())
    } else {
        invalid(field, Grammar::Ulid)
    }
}

/// Exactly 64 lowercase hex characters.
pub fn validate_hex32(field: &'static str, s: &str) -> Result<()> {
    if s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        Ok(())
    } else {
        invalid(field, Grammar::LowerHex32)
    }
}

/// `0` or `[1-9][0-9]*`, at most `MAX_INTEGER`. `positive` also rules out `0`.
pub fn validate_decimal(field: &'static str, s: &str, positive: bool) -> Result<()> {
    let canonical =
        s == "0" || (!s.starts_with('0') && !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()));
    let bounded = s
        .parse::<u64>()
        .is_ok_and(|n| n <= MAX_INTEGER && (!positive || n > 0));
    if canonical && bounded {
        Ok(())
    } else {
        invalid(
            field,
            if positive {
                Grammar::PositiveDecimal
            } else {
                Grammar::Decimal
            },
        )
    }
}

/// 32 random bytes as canonical unpadded base64url, exactly 43 characters.
pub fn validate_nonce(field: &'static str, s: &str) -> Result<()> {
    let valid = s.len() == 43
        && URL_SAFE_NO_PAD
            .decode(s)
            .is_ok_and(|bytes| bytes.len() == 32 && URL_SAFE_NO_PAD.encode(bytes) == s);
    if valid {
        Ok(())
    } else {
        invalid(field, Grammar::Nonce)
    }
}

/// A roster a device row lives in: the only values for approvers, actors and removals.
pub fn validate_roster(field: &'static str, s: &str) -> Result<()> {
    if s == "rendezvous" || s == "machine" {
        Ok(())
    } else {
        invalid(field, Grammar::Roster)
    }
}

/// The roster of a pending join as views, notices and approve/cancel challenges show it.
/// `pair` is a new computer joining both rosters at once; it is never a row of its own.
pub fn validate_view_roster(field: &'static str, s: &str) -> Result<()> {
    if s == "pair" {
        Ok(())
    } else {
        validate_roster(field, s)
    }
}

/// The operating system an enrollment view names. New kinds of device bring new names,
/// so any short display text is accepted: refusing one would hide every other request in
/// the same reply. `platform_label` decides which names this CLI can show.
pub fn validate_platform(field: &'static str, s: &str) -> Result<()> {
    validate_display_text(field, s, 32).or_else(|_| invalid(field, Grammar::Platform))
}

/// Enrollment provenance reported by the server. `legacy_unknown` is only for
/// grandfathered history. This CLI only displays the method, so like the platform a
/// newer one must not hide the other requests.
pub fn validate_signin_method(field: &'static str, s: &str) -> Result<()> {
    validate_display_text(field, s, 32).or_else(|_| invalid(field, Grammar::SigninMethod))
}

pub fn validate_action(field: &'static str, s: &str) -> Result<()> {
    if matches!(s, "approve" | "cancel" | "authorize") {
        Ok(())
    } else {
        invalid(field, Grammar::Action)
    }
}

pub fn validate_purpose(field: &'static str, s: &str) -> Result<()> {
    if matches!(s, "collect" | "refresh" | "withdraw") {
        Ok(())
    } else {
        invalid(field, Grammar::Purpose)
    }
}

pub fn validate_notice_kind(field: &'static str, s: &str) -> Result<()> {
    if matches!(
        s,
        "device-approval-v1" | "device-removal-v1" | "device-merge-v1"
    ) {
        Ok(())
    } else {
        invalid(field, Grammar::NoticeKind)
    }
}

/// Device names, platforms and sign-in method labels are untrusted display text. A
/// delimiter, a control character and an unbounded length are all refused before the
/// text can reach a terminal or a transcript.
pub fn validate_display_text(field: &'static str, s: &str, max_bytes: usize) -> Result<()> {
    if s.is_empty() || s.len() > max_bytes || s.chars().any(|c| c.is_control() || c == '|') {
        invalid(field, Grammar::DisplayText)
    } else {
        Ok(())
    }
}

/// A full Ed25519 point that is not a weak key, as lowercase hex.
pub fn validate_ed25519(field: &'static str, s: &str) -> Result<()> {
    validate_hex32(field, s)?;
    let bytes: [u8; 32] = std::array::from_fn(|i| {
        u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("validated hex")
    });
    if VerifyingKey::from_bytes(&bytes).is_ok_and(|key| !key.is_weak()) {
        Ok(())
    } else {
        invalid(field, Grammar::Ed25519Key)
    }
}

/// A machine `device_id` or `key_id` is a canonical ULID. Connected Devices ids, and a
/// pair's (its Connected Devices X25519 key), are 64 lowercase hex.
pub fn validate_device_id(roster: &str, s: &str) -> Result<()> {
    match roster {
        "machine" => validate_ulid("device_id", s),
        "rendezvous" | "pair" => validate_hex32("device_id", s),
        _ => invalid("roster", Grammar::Roster),
    }
}

/// Decodes a required canonical decimal JSON string, refusing a JSON number, a null,
/// a missing member and a non-canonical decimal alike.
pub fn decimal_string<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<String, D::Error> {
    let text = String::deserialize(d)?;
    validate_decimal("decimal", &text, false).map_err(serde::de::Error::custom)?;
    Ok(text)
}

/// Decodes a required small-integer JSON number, the only numeric member these routes
/// allow (`retry_after_s`).
pub fn small_integer<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<u64, D::Error> {
    let value = u64::deserialize(d)?;
    if value <= MAX_INTEGER {
        Ok(value)
    } else {
        Err(serde::de::Error::custom("integer out of range"))
    }
}

/// Parses a canonical decimal string that a transcript builder or formatter already
/// holds as text.
pub fn decimal_value(field: &'static str, s: &str) -> Result<u64> {
    validate_decimal(field, s, false)?;
    s.parse().map_err(|_| ScalarError::InvalidField {
        field,
        grammar: Grammar::Decimal,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decimals_refuse_signs_leading_zeros_fractions_and_overflow() {
        for ok in ["0", "1", "9007199254740991"] {
            assert!(validate_decimal("x", ok, false).is_ok(), "{ok}");
        }
        assert!(validate_decimal("x", "0", true).is_err());
        for bad in [
            "",
            "00",
            "01",
            "+1",
            "-1",
            "1.5",
            "1e3",
            "9007199254740992",
            " 1",
            "1 ",
        ] {
            assert!(validate_decimal("x", bad, false).is_err(), "{bad}");
        }
    }

    #[test]
    fn json_numbers_are_refused_where_a_decimal_string_is_required() {
        #[derive(serde::Deserialize)]
        struct Wire {
            #[serde(deserialize_with = "decimal_string")]
            #[allow(dead_code)]
            version: String,
        }
        assert!(serde_json::from_str::<Wire>(r#"{"version":"2"}"#).is_ok());
        assert!(serde_json::from_str::<Wire>(r#"{"version":2}"#).is_err());
        assert!(serde_json::from_str::<Wire>(r#"{"version":null}"#).is_err());
        assert!(serde_json::from_str::<Wire>(r#"{"version":"02"}"#).is_err());
        assert!(serde_json::from_str::<Wire>(r#"{}"#).is_err());
    }

    #[test]
    fn display_text_refuses_delimiters_controls_and_oversize() {
        assert!(validate_display_text("name", "Office computer", 64).is_ok());
        assert!(validate_display_text("name", "a|b", 64).is_err());
        assert!(validate_display_text("name", "a\nb", 64).is_err());
        assert!(validate_display_text("name", "", 64).is_err());
        assert!(validate_display_text("name", &"a".repeat(65), 64).is_err());
    }

    #[test]
    fn new_platforms_and_signin_methods_are_accepted_but_not_unsafe_text() {
        for name in ["unknown", "ios", "android", "plan9", &"a".repeat(32)] {
            assert!(validate_platform("platform", name).is_ok(), "{name}");
            assert!(validate_signin_method("signin_method", name).is_ok());
        }
        for name in ["", "a\nb", "a\u{1b}[2J", &"a".repeat(33)] {
            assert!(
                validate_platform("platform", name).is_err(),
                "{}",
                name.escape_debug()
            );
            assert!(validate_signin_method("signin_method", name).is_err());
        }
    }
}
