//! Account causes that survive conversion of machine errors to a command's legacy error shape.

use cortexkit_causes::{Group, Started};
use reqwest::StatusCode;

use crate::{client::ClientError, machine::Error, pair_login};

#[derive(Clone, Copy, Debug)]
pub enum MachineCause {
    VaultKeyGone,
    AccountMismatch,
    EnrollmentCancelled,
    EnrollmentCancelledWait,
    EnrollmentCooldown,
    EnrollmentMissing,
    AccountKeyMismatch,
    KeyRetired,
    RateLimited,
    SignInContextRequired,
    InvalidMachineName,
    AddressHasAccount,
}

impl MachineCause {
    pub fn from_machine(error: &Error) -> Option<Self> {
        Some(match error {
            Error::VaultKeyGone => Self::VaultKeyGone,
            Error::AccountMismatch { .. } => Self::AccountMismatch,
            Error::EnrollmentCancelled
            | Error::EnrollmentDeclined
            | Error::EnrollmentEndedWithWait { .. } => Self::EnrollmentCancelledWait,
            Error::EnrollmentMissing => Self::EnrollmentMissing,
            // These refusals occur when Connected Devices is handed or polled for an accepted pair.
            Error::JoinRefused { code, .. } if code == "account_key_mismatch" => {
                Self::AccountKeyMismatch
            }
            Error::Client(error) => return Self::from_client(error),
            _ => return None,
        })
    }

    pub fn from_client(error: &ClientError) -> Option<Self> {
        // Match structured refusals, not the diagnostic or a caller's retry hint.
        if pair_login::key_retired(error) {
            return Some(Self::KeyRetired);
        }
        let (status, code) = match error {
            ClientError::EnrollmentCooldown(_) => return Some(Self::EnrollmentCooldown),
            ClientError::RateLimited(_) => return Some(Self::RateLimited),
            ClientError::Api { status, code, .. } => (*status, code.as_str()),
            _ => return None,
        };
        Some(match (status, code) {
            (StatusCode::TOO_MANY_REQUESTS, "rate_limited") => Self::RateLimited,
            (StatusCode::FORBIDDEN, "signin_context_required") => Self::SignInContextRequired,
            (StatusCode::BAD_REQUEST, "label_invalid") => Self::InvalidMachineName,
            (StatusCode::CONFLICT, "address_has_account") => Self::AddressHasAccount,
            (StatusCode::CONFLICT, "enrollment_cancelled") => Self::EnrollmentCancelled,
            _ => return None,
        })
    }

    pub fn fact(self) -> (&'static str, &'static str, Option<&'static str>) {
        use Group as G;
        use Started as S;

        match self {
            Self::VaultKeyGone => ("vault_key_gone", G::NOT_FOUND, None),
            Self::AccountMismatch => ("account_mismatch", G::SIGN_IN, None),
            Self::EnrollmentCancelled => ("enrollment_cancelled", G::SIGN_IN, Some(S::YES)),
            Self::EnrollmentCancelledWait => ("enrollment_cancelled_wait", G::WAIT, Some(S::YES)),
            Self::EnrollmentCooldown => ("enrollment_cooldown", G::WAIT, None),
            Self::EnrollmentMissing => ("enrollment_missing", G::NOT_FOUND, None),
            Self::AccountKeyMismatch => ("account_key_mismatch", G::SIGN_IN, Some(S::YES)),
            Self::KeyRetired => ("key_retired", G::SIGN_IN, None),
            Self::RateLimited => ("rate_limited", G::WAIT, None),
            Self::SignInContextRequired => ("signin_context_required", G::SIGN_IN, None),
            Self::InvalidMachineName => ("invalid_machine_name", G::INPUT, None),
            Self::AddressHasAccount => ("address_has_account", G::SIGN_IN, None),
        }
    }
}
