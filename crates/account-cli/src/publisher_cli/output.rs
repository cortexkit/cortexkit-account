//! `publisher-key --json` writes one flushed JSON object per line. `confirm` says that the
//! vault may ask you to verify it's you; one event can stand for up to three questions in a row.
//! `link` carries `step` (`sign_in` or `github`), `url` and `sensitive: true`. Browser sign-in
//! also carries `method`, `comparison_phrase` and, when available, `open`. `waiting` follows
//! with `for` set to the same step. A step may recur. A direct claim has no `github` step.
//! The last line is `done` (scope, key_id, fingerprint, already) or `refused` (code, message
//! and, if supplied by the service, retry_after_s). Stopping the run needs no last line.

use super::Error;
use crate::{exit_code, json_line, json_line::write as write_event, login_output, AppError};
use cortexkit_account_cli::{
    client::{refusal_text, ClientError, Pause},
    deletion::{TerminalRefusal, ACCOUNT_DELETED, DELETION_PENDING},
    flow::{open_browser, FlowError, LoginMethod},
    machine::{self, Error as VaultError},
    machine_signer::VAULT_MAY_ASK,
};
use reqwest::Url;
use serde_json::json;
use std::{fmt, io};

#[derive(Clone, Copy)]
pub(super) enum Output {
    Terminal { no_browser: bool },
    Json,
}

impl Output {
    pub(super) fn is_json(self) -> bool {
        matches!(self, Self::Json)
    }

    pub(super) fn human_line(self, line: fmt::Arguments<'_>) {
        if !self.is_json() {
            println!("{line}");
        }
    }

    pub(super) fn confirm(self) {
        if self.is_json() {
            if write_event(&json!({"event": "confirm"})).is_err() {
                // There is no reader to show the warning. Stop before asking the vault.
                std::process::exit(1);
            }
        } else {
            println!("{VAULT_MAY_ASK}");
        }
    }

    pub(super) fn github(self, url: &Url) -> Result<(), Error> {
        match self {
            Self::Terminal { no_browser } => {
                println!("Authorize the scope claim with GitHub in your browser.");
                open_browser(url, no_browser)?;
            }
            Self::Json => write_link("github", json_line::link(url))?,
        }
        Ok(())
    }

    pub(super) fn key(
        self,
        scope: &str,
        key_id: &str,
        fingerprint: &str,
        attestation: Option<&str>,
    ) -> Result<(), Error> {
        if fingerprint.len() != 64
            || !fingerprint.bytes().all(|byte| byte.is_ascii_hexdigit())
            || attestation.is_some_and(|secret| fingerprint.contains(secret))
        {
            return Err(Error::CatalogReply);
        }
        if self.is_json() {
            write_event(&json!({
                "event": "done", "scope": scope, "key_id": key_id,
                "fingerprint": fingerprint, "already": attestation.is_none(),
            }))?;
        } else {
            println!("Catalog scope: {scope}\nVault key: {key_id}\nFingerprint: {fingerprint}");
        }
        Ok(())
    }

    pub(super) fn refuse(error: Error) -> Result<i32, AppError> {
        let refusal = refusal(&error);
        let mut line = json!({
            "event": "refused", "code": refusal.code,
            "message": refusal.message.map_or_else(|| error.to_string(), str::to_owned),
        });
        if let Some(seconds) = refusal
            .retry_after_s
            .or_else(|| Pause::from_error(&error).map(|p| p.0))
        {
            line["retry_after_s"] = json!(seconds);
        }
        write_event(&line)?;
        Ok(exit_code(&error.into()))
    }
}

pub(super) fn sign_in_link(
    method: LoginMethod,
    url: &Url,
    open: Option<&Url>,
    comparison_phrase: &str,
) -> io::Result<()> {
    let mut line = json_line::link(url);
    line["method"] = json!(method.as_str());
    line["comparison_phrase"] = json!(comparison_phrase);
    if let Some(open) = open {
        line["open"] = json!(open.as_str());
    }
    write_link("sign_in", line)
}

fn write_link(step: &str, mut line: serde_json::Value) -> io::Result<()> {
    line["step"] = json!(step);
    write_event(&line)?;
    write_event(&json!({"event": "waiting", "for": step}))
}

struct Refusal<'a> {
    code: &'a str,
    /// None means the non-JSON sentence contains neither terminal instructions nor remote text.
    message: Option<&'static str>,
    retry_after_s: Option<u64>,
}

impl<'a> Refusal<'a> {
    fn new(code: &'a str, message: impl Into<Option<&'static str>>) -> Self {
        Self {
            code,
            message: message.into(),
            retry_after_s: None,
        }
    }

    fn with_pause(mut self, retry_after_s: Option<u64>) -> Self {
        self.retry_after_s = retry_after_s;
        self
    }
}

/// Every publisher error must be classified before it can reach stdout. Keep this match
/// exhaustive, including nested sign-in errors, so a new error cannot silently take a default.
fn refusal(error: &Error) -> Refusal<'_> {
    match error {
        Error::NotSignedIn => Refusal::new("not_signed_in", None),
        Error::BrowserSignIn(error) => browser_refusal(error),
        Error::PasteUnsupported => Refusal::new("paste_requires_input", None),
        Error::OtherKeyExists => Refusal::new("other_key_exists", None),
        Error::Output(_) => Refusal::new("io_error", "Could not write the publisher key result."),
        Error::Vault(error) => vault_refusal(error),
        Error::SignIn(error) => sign_in_refusal(error),
        Error::EntorhinalGrant { .. } => Refusal::new("vault_error", "Could not let Entorhinal publish with this key."),
        Error::CatalogRequest(error) => client_refusal(error, true),
        Error::CatalogReply => Refusal::new("malformed_response", "The catalog returned an invalid reply."),
        Error::ClaimUrl => Refusal::new("malformed_response", "The catalog returned an unsafe GitHub authorization URL."),
        Error::CatalogTerminal { terminal, retry_after_s } => {
            terminal_refusal(*terminal).with_pause(*retry_after_s)
        }
        Error::UnexpectedStatus { retry_after_s, .. } => Refusal::new("catalog_refused", "The catalog refused the request without a recognized reason.").with_pause(*retry_after_s),
        Error::FormerKey { replaced: true, .. } => Refusal::new("former_key", "Another computer has replaced this computer's publisher key, so you can't publish from here."),
        Error::FormerKey { replaced: false, .. } => Refusal::new("former_key", "This computer's publisher key is no longer valid, so you can't publish from here."),
        Error::Refused { code, window_step, retry_after_s, .. } => {
            Refusal::new(code, *window_step).with_pause(*retry_after_s)
        }
    }
}

fn sign_in_refusal(error: &FlowError) -> Refusal<'_> {
    use FlowError as E;
    match error {
        E::Client(error) => client_refusal(error, false),
        E::UnknownMethod(_) | E::NoConfirmationMethod | E::MethodCannotConfirm => Refusal::new(
            "method_cannot_confirm",
            "This account has no sign-in method that can confirm publisher key setup.",
        ),
        E::SignInNotChosen | E::NoCompletionCode => Refusal::new("sign_in_cancelled", None),
        E::Denied(code) if matches!(code.as_str(), "provider_denied" | "consent_denied") => {
            Refusal::new("sign_in_cancelled", "The sign-in was ended in the browser.")
        }
        E::Denied(code) => service_refusal(code),
        E::Expired => Refusal::new("sign_in_timeout", None),
        E::Io(_) => Refusal::new("io_error", "Could not write the sign-in link."),
        E::UnexpectedStatus
        | E::InvalidDeviceCode
        | E::MissingExpectedToken
        | E::InvalidDeletionCompletion
        | E::AmbiguousTokenResponse
        | E::BindingMismatch
        | E::UnsafeBrowserUrl
        | E::MalformedToken => Refusal::new("malformed_response", None),
        E::InputTooLong | E::InvalidInputEncoding | E::InvalidCode | E::WrongCode => {
            Refusal::new("invalid_sign_in_input", None)
        }
        E::TooManyCodes => Refusal::new("email_code_locked", "The code was wrong too many times."),
        E::CodeExpired => Refusal::new(
            "email_code_expired",
            "This code has expired or belongs to another sign-in.",
        ),
        E::Proof(_) => Refusal::new("login_failed", "The sign-in could not be confirmed."),
    }
}

fn browser_refusal(error: &machine::Error) -> Refusal<'_> {
    use machine::Error as E;
    match error {
        E::Client(error) => client_refusal(error, false),
        E::AccountMismatch { .. } => service_refusal("account_mismatch"),
        E::SignInCancelled => {
            Refusal::new("sign_in_cancelled", "The sign-in was ended in the browser.")
        }
        E::SignInStopped => Refusal::new("sign_in_stopped", None),
        E::Timeout => Refusal::new(
            "sign_in_timeout",
            "The browser sign-in did not finish in time.",
        ),
        E::Io(_) => Refusal::new(
            "io_error",
            "Could not receive the browser sign-in or write its link.",
        ),
        E::Invalid | E::InvalidIdentity => Refusal::new(
            "malformed_response",
            "The account service returned an invalid sign-in reply.",
        ),
        E::Flow(error) => sign_in_refusal(error),
        _ => vault_refusal(error),
    }
}

fn client_refusal(error: &ClientError, catalog: bool) -> Refusal<'_> {
    match error {
        ClientError::Terminal(terminal) => terminal_refusal(*terminal),
        ClientError::Api { code, pause, .. } => {
            service_refusal(code).with_pause(pause.map(|p| p.0))
        }
        ClientError::RateLimited(seconds) => service_refusal("rate_limited").with_pause(*seconds),
        ClientError::EnrollmentCooldown(seconds) => Refusal::new(
            "service_refused",
            "An earlier request to join this computer was cancelled or declined.",
        )
        .with_pause(*seconds),
        ClientError::Transport(_) if catalog => Refusal::new(
            "catalog_unreachable",
            "Could not reach the catalog. Check the connection.",
        ),
        ClientError::InvalidBaseUrl(_)
        | ClientError::InsecureBaseUrl
        | ClientError::BaseUrlHasUserinfo
        | ClientError::BaseUrlHasQueryOrFragment
            if catalog =>
        {
            Refusal::new(
                login_output::client_code(error),
                "Could not reach the catalog. The catalog address is invalid.",
            )
        }
        ClientError::ResponseTooLarge
        | ClientError::MalformedResponse(_)
        | ClientError::InvalidCredential
        | ClientError::MalformedSigninContext
            if catalog =>
        {
            Refusal::new(
                "malformed_response",
                "The catalog returned an invalid reply.",
            )
        }
        ClientError::InvalidBaseUrl(_) => Refusal::new(
            "invalid_base_url",
            "The account service address is invalid.",
        ),
        ClientError::InsecureBaseUrl
        | ClientError::BaseUrlHasUserinfo
        | ClientError::BaseUrlHasQueryOrFragment
        | ClientError::ResponseTooLarge
        | ClientError::MalformedResponse(_)
        | ClientError::InvalidCredential
        | ClientError::MalformedSigninContext
        | ClientError::Transport(_) => Refusal::new(login_output::client_code(error), None),
    }
}

fn terminal_refusal(terminal: TerminalRefusal) -> Refusal<'static> {
    match terminal {
        TerminalRefusal::Deleted => {
            Refusal::new(ACCOUNT_DELETED, "This CortexKit account no longer exists.")
        }
        TerminalRefusal::Pending => {
            Refusal::new(DELETION_PENDING, "This CortexKit account is being deleted.")
        }
    }
}

fn service_refusal(code: &str) -> Refusal<'_> {
    // The local sentence list is also the allowlist of remote codes safe to echo.
    let message = match code {
        "account_mismatch" => Some("You signed in to a different CortexKit account. Sign in to the account this computer is in."),
        "account_unavailable" => {
            Some("The account service is temporarily unavailable. Try again later.")
        }
        "address_has_account" => {
            Some("This address already has an account. Sign in the way you used before.")
        }
        "enrolled_elsewhere" => Some("This computer is still in another CortexKit account."),
        "enroll_limit" => {
            Some("The account has no place left for another device in Connected Devices.")
        }
        "pending_limit" => Some("Too many devices are waiting to join this account."),
        _ => refusal_text(code),
    };
    match message {
        Some(message) => Refusal::new(code, message),
        None => Refusal::new(
            "service_refused",
            "The account service refused the sign-in without a recognized reason.",
        ),
    }
}

fn vault_refusal(error: &machine::Error) -> Refusal<'static> {
    use VaultError as E;
    match error {
        E::Vault => Refusal::new(
            "vault_error",
            "The Credential Vault didn't sign for this computer. Check that the vault is running.",
        ),
        E::VaultRefused => Refusal::new(
            "vault_error",
            "The Credential Vault refused what this needs from it.",
        ),
        E::VaultDeclined => Refusal::new(
            "not_confirmed",
            "You didn't confirm that it's you, so nothing was changed in the Credential Vault.",
        ),
        E::VaultCannotAsk => Refusal::new("vault_error", None),
        E::VaultLocked => Refusal::new("vault_error", "The Credential Vault is locked."),
        E::Helper(_) => Refusal::new(
            "vault_error",
            "The Credential Vault helper could not be found or started.",
        ),
        E::VaultProcess(_) => Refusal::new("vault_error", None),
        // The publisher doesn't enroll computers. Don't report enrollment details as vault errors.
        E::NotEnrolled
        | E::EnrollmentCancelled
        | E::EnrollmentDeclined
        | E::EnrollmentMissing
        | E::Invalid
        | E::InvalidIdentity
        | E::EnrollmentIdentityMismatch
        | E::SignInStopped
        | E::SignInCancelled
        | E::JoinNotConfirmed
        | E::InOtherAccount { .. }
        | E::JoinDeclined
        | E::SharedPermissions(_)
        | E::NeedsAccount
        | E::AccountMismatch { .. }
        | E::ConnectedDevicesElsewhere
        | E::UnprovenAccount
        | E::EnrollmentBusy
        | E::ResumePair
        | E::ApprovalVerificationDeclined
        | E::ApprovalVerificationUnavailable
        | E::VaultKeyGone
        | E::Timeout
        | E::MissingGeneration
        | E::InstallationChanged
        | E::JoinRefused { .. }
        | E::JoinUnreadable
        | E::JoinEnded { .. }
        | E::AccountGone(_)
        | E::RequestAccountGone(_)
        | E::OtherHalfEnded
        | E::Client(_)
        | E::Io(_)
        | E::State(_)
        | E::Flow(_) => Refusal::new(
            "vault_error",
            "The Credential Vault could not prepare the publisher key.",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqwest::StatusCode;

    #[test]
    fn publisher_errors_have_stable_refusal_codes() {
        // The exhaustive table must handle new variants; these cases also pin the spellings
        // that callers use to distinguish actions in the app.
        for (error, code) in [
            (Error::NotSignedIn, "not_signed_in"),
            (Error::Vault(VaultError::VaultDeclined), "not_confirmed"),
            (Error::PasteUnsupported, "paste_requires_input"),
            (Error::OtherKeyExists, "other_key_exists"),
            (Error::Output(io::ErrorKind::BrokenPipe.into()), "io_error"),
            (Error::Vault(VaultError::Vault), "vault_error"),
            (Error::SignIn(FlowError::Expired), "sign_in_timeout"),
            (
                Error::SignIn(FlowError::Denied("provider_denied".into())),
                "sign_in_cancelled",
            ),
            (
                Error::EntorhinalGrant {
                    command: "ck auth grants".into(),
                },
                "vault_error",
            ),
            (
                Error::CatalogRequest(ClientError::ResponseTooLarge),
                "malformed_response",
            ),
            (
                Error::CatalogTerminal {
                    terminal: TerminalRefusal::Deleted,
                    retry_after_s: None,
                },
                ACCOUNT_DELETED,
            ),
            (Error::CatalogReply, "malformed_response"),
            (Error::ClaimUrl, "malformed_response"),
            (
                Error::UnexpectedStatus {
                    status: StatusCode::NOT_FOUND,
                    retry_after_s: None,
                },
                "catalog_refused",
            ),
            (
                Error::FormerKey {
                    replaced: true,
                    scope: "studio-9".into(),
                    org: None,
                    key_id: "signing:catalog-publisher:studio-9".into(),
                },
                "former_key",
            ),
            (
                Error::Refused {
                    code: "claim_refused",
                    next_step: String::new(),
                    window_step: None,
                    retry_after_s: None,
                },
                "claim_refused",
            ),
        ] {
            assert_eq!(refusal(&error).code, code, "{error}");
        }
    }
}
