//! `ck account login --pair --json` writes one flushed JSON object per line:
//! - `link`: `url`, `comparison_phrase`, `sensitive: true`. Compare the phrase with
//!   the one in the sign-in page before confirming.
//! - `code`: `code`, `sensitive: true`. Enter this code on an approving device.
//! - `waiting`: `for` is `sign_in` or `approval`.
//! - `resumed`: an earlier request was picked up. When an earlier request can never
//!   finish, there is no `resumed`: the same run starts a new sign-in with `link`.
//!   `link` and the `sign_in` wait can also come a second time in one run, if the
//!   service has retired this computer's key and the sign-in has to use a new one.
//! - `done`: `account` is the account identifier.
//! - `refused`: `code` is a stable CLI code; `message` is the human error message.
//!
//! The last line is either `done` or `refused`. Never log either sensitive event.
//! Refusal codes: `account_deleted`, `account_deletion_pending`, `paste_requires_input`,
//! `unsupported_method`, `missing_machine_name`, `invalid_machine_name`,
//! `missing_enrollment_token`, `not_enrolled`, `enrollment_cancelled`,
//! `invalid_machine_response`, `invalid_identity`, `join_declined`, `needs_account`,
//! `account_mismatch`, `vault_error`, `sign_in_timeout`, `join_refused`,
//! `join_unreadable`, `join_ended`, `state_error`, `io_error`, `pair_mismatch`,
//! `pair_reply_lost`, `pair_reply_unconfirmed`,
//! `unproven_account`, `enrollment_busy`, `resume_pair`, `connected_devices_refused`, `connected_devices_unavailable`,
//! `connected_devices_failed`, `connected_devices_invalid`, `invalid_base_url`,
//! `insecure_base_url`, `base_url_has_query_or_fragment`, `response_too_large`,
//! `malformed_response`, `malformed_signin_context`, `service_refused`,
//! `transport_error`, `login_failed`.

use std::{
    cell::Cell,
    fmt,
    io::{self, Write},
};

use cortexkit_account_cli::{
    client::{AccountClient, ClientError},
    connected_devices::StepError,
    deletion::{self, TerminalRefusal},
    devices::{DevicesError, LiveTerminal, Terminal},
    machine::{self, EnrollmentProgress, Handoff, Start},
    machine_identity::{Confirmer, LiveConfirmer},
    pair_login::PairError,
};
use serde_json::{json, Value};
use thiserror::Error;

use crate::{exit_code, AppError};

pub const HELP: &str = "Enroll this machine once with GitHub, passkey, Apple or Google for persistent account access. If the previous account was deleted, run `ck account forget` first, then `ck account login` to sign in again.

In a terminal, a new sign-in asks two questions:
  1. Where to open the sign-in page:
     Open browser here: sign in on this computer. If prompted, paste the completion code here.
     Show link to copy: open the link on another device, then paste its completion code here.
  2. Which method: GitHub, Google, Apple or passkey.
--paste or --no-browser skips question 1 and keeps its usual meaning; --method skips question 2.
With a copied link, approve only if the page shows the same code as \"Your code\" in this terminal,
and type this terminal's short user code into the page when it asks.
An empty answer cancels before any new enrollment starts.
Finishing an earlier request, or an already enrolled computer, asks nothing.
Without a terminal nothing is asked, and GitHub is the default.

Notes for --pair --json:
One flushed JSON object per stdout line. No terminal prompts or browser launch.
Open the link yourself and compare the phrase shown by the sign-in page before confirming.
Sign-in returns via the local redirect; --paste is refused. New sign-ins need a matching --account.

Events and their fields:
  link: url, comparison_phrase, sensitive: true
  code: code, sensitive: true (enter the code on an approving device)
  waiting: for (sign_in or approval)
  resumed: no additional fields. If an earlier request can't be finished, link follows instead.
link and waiting for sign_in can come twice in one run, if this computer needs a new key: open the new link.
  done: account (account identifier)
  refused: code, message (human error message)
Each object has an event field. The last event is either done or refused. Do not log sensitive events.

Refusal codes: account_deleted, account_deletion_pending, paste_requires_input, unsupported_method,
missing_machine_name, invalid_machine_name, missing_enrollment_token, not_enrolled,
enrollment_cancelled, invalid_machine_response, invalid_identity, join_declined, needs_account,
account_mismatch, vault_error, sign_in_timeout, join_refused, join_unreadable, join_ended,
 state_error, io_error, pair_mismatch, pair_reply_lost, pair_reply_unconfirmed,
 unproven_account, enrollment_busy, resume_pair, connected_devices_refused,
connected_devices_unavailable, connected_devices_failed, connected_devices_invalid,
invalid_base_url, insecure_base_url, base_url_has_query_or_fragment, response_too_large,
malformed_response, malformed_signin_context, service_refused, transport_error, login_failed.";

pub struct Output {
    json: bool,
    showed_code: Cell<bool>,
    showed_approval_wait: Cell<bool>,
}

impl Output {
    pub fn new(json: bool) -> Self {
        Self {
            json,
            showed_code: Cell::new(false),
            showed_approval_wait: Cell::new(false),
        }
    }

    pub fn is_json(&self) -> bool {
        self.json
    }

    pub fn human_line(&self, line: fmt::Arguments<'_>) {
        if !self.json {
            println!("{line}");
        }
    }

    pub async fn receive(
        &self,
        handoff: Handoff,
        client: &AccountClient,
        start: &Start,
        no_browser: bool,
        ask_before_opening: bool,
    ) -> Result<zeroize::Zeroizing<String>, machine::Error> {
        if !self.json {
            return handoff
                .receive_after(client, start, no_browser, ask_before_opening)
                .await;
        }
        handoff
            .receive_loopback(client, start, |url, comparison_phrase| {
                event(json!({"event": "link", "url": url.as_str(), "comparison_phrase": comparison_phrase, "sensitive": true}))?;
                event(json!({"event": "waiting", "for": "sign_in"}))
            })
            .await
    }

    pub fn resumed(&self) -> Result<(), machine::Error> {
        if self.json {
            event(json!({"event": "resumed"}))?;
        }
        Ok(())
    }

    pub fn finish(&self, result: Result<String, AppError>) -> Result<i32, AppError> {
        if !self.json {
            return result.map(|_| 0);
        }
        match result {
            Ok(account) if machine::ulid(&account).is_ok() => {
                event(json!({"event": "done", "account": account}))?;
                Ok(0)
            }
            Ok(_) => self.finish(Err(machine::Error::Invalid.into())),
            Err(error) => {
                let message = TerminalRefusal::from_error(&error)
                    .map_or_else(|| error.to_string(), |terminal| terminal.to_string());
                let message = cortexkit_account_cli::display::text(&message, 512);
                event(
                    json!({"event": "refused", "code": refusal_code(&error), "message": message}),
                )?;
                Ok(exit_code(&error))
            }
        }
    }
}

fn event(value: Value) -> Result<(), machine::Error> {
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "{value}")?;
    stdout.flush()?;
    Ok(())
}

impl Confirmer for Output {
    fn interactive(&self) -> bool {
        !self.json && LiveConfirmer.interactive()
    }

    fn show(&self, line: &str) -> Result<(), machine::Error> {
        if !self.json {
            LiveConfirmer.show(line)?;
        }
        Ok(())
    }

    fn prompt(&self, question: &str) -> Result<String, machine::Error> {
        if self.json {
            return Err(machine::Error::NeedsAccount);
        }
        LiveConfirmer.prompt(question)
    }
}

impl Terminal for Output {
    fn prompt(&self, label: &str) -> Result<String, DevicesError> {
        if self.json {
            return Err(DevicesError::NeedsTerminal);
        }
        LiveTerminal.prompt(label)
    }

    fn interactive(&self) -> bool {
        !self.json && LiveTerminal.interactive()
    }

    fn now_ms(&self) -> u64 {
        LiveTerminal.now_ms()
    }

    async fn wait(&self, seconds: u64) {
        LiveTerminal.wait(seconds).await;
    }

    fn enrollment_progress(&self, progress: EnrollmentProgress<'_>) -> Result<(), machine::Error> {
        if !self.json {
            return LiveTerminal.enrollment_progress(progress);
        }
        match progress {
            EnrollmentProgress::Pending(view) if !self.showed_code.get() => {
                if let Ok(target) = view.target() {
                    event(
                        json!({"event": "code", "code": target.code.to_string(), "sensitive": true}),
                    )?;
                    self.showed_code.set(true);
                }
            }
            EnrollmentProgress::Waiting if !self.showed_approval_wait.replace(true) => {
                event(json!({"event": "waiting", "for": "approval"}))?;
            }
            _ => {}
        }
        Ok(())
    }
}

#[derive(Debug, Error)]
pub enum Refusal {
    #[error("JSON pair login cannot read a pasted completion code; run without --paste.")]
    PasteRequiresInput,
    #[error("Machine enrollment supports only GitHub, passkey, Apple or Google sign-in.")]
    UnsupportedMethod,
    #[error("This computer reports no name. Set its name in the system settings, then run ck account login again.")]
    MissingMachineName,
    #[error("This computer's name can't be used for your account: it must be 1 to 64 bytes, without control characters or '|'. Rename the computer in the system settings, then run ck account login again.")]
    InvalidMachineName,
    #[error("This computer is waiting for approval, but its enrollment token is missing. Run `ck account devices list` from an approved device to check it.")]
    MissingEnrollmentToken,
}

fn refusal_code(error: &AppError) -> &'static str {
    if let Some(terminal) = TerminalRefusal::from_error(error) {
        return terminal_code(terminal);
    }
    match error {
        AppError::LoginRefusal(refusal) => match refusal {
            Refusal::PasteRequiresInput => "paste_requires_input",
            Refusal::UnsupportedMethod => "unsupported_method",
            Refusal::MissingMachineName => "missing_machine_name",
            Refusal::InvalidMachineName => "invalid_machine_name",
            Refusal::MissingEnrollmentToken => "missing_enrollment_token",
        },
        AppError::Pair(pair) => match pair {
            PairError::Mismatch => "pair_mismatch",
            PairError::UntrustedRendezvous => "untrusted_rendezvous",
            PairError::ReplyLost => "pair_reply_lost",
            PairError::ReplyUnconfirmed | PairError::UnknownConflict(_) => "pair_reply_unconfirmed",
            PairError::AlreadyOnAccount
            | PairError::EnrolledElsewhere
            | PairError::RefusedAgain => "service_refused",
            PairError::Machine(error) => machine_code(error),
            PairError::Step(step) => match step {
                StepError::Terminal(terminal) => terminal_code(*terminal),
                StepError::Refused { .. } => "connected_devices_refused",
                StepError::Unavailable { .. } => "connected_devices_unavailable",
                StepError::Failed { .. } => "connected_devices_failed",
                StepError::Invalid => "connected_devices_invalid",
            },
        },
        AppError::Machine(error) => machine_code(error),
        AppError::Client(error) => client_code(error),
        AppError::KeyTaken { .. } | AppError::KeyRetired(_) => "service_refused",
        _ => "login_failed",
    }
}

fn machine_code(error: &machine::Error) -> &'static str {
    use machine::Error;
    match error {
        Error::NotEnrolled => "not_enrolled",
        Error::EnrollmentCancelled => "enrollment_cancelled",
        Error::Invalid => "invalid_machine_response",
        Error::InvalidIdentity | Error::EnrollmentIdentityMismatch => "invalid_identity",
        Error::JoinDeclined => "join_declined",
        Error::NeedsAccount => "needs_account",
        Error::AccountMismatch { .. } => "account_mismatch",
        Error::UnprovenAccount => "unproven_account",
        Error::EnrollmentBusy => "enrollment_busy",
        Error::ResumePair => "resume_pair",
        Error::Vault | Error::Helper(_) | Error::VaultProcess(_) => "vault_error",
        Error::Timeout => "sign_in_timeout",
        Error::JoinRefused { .. } => "join_refused",
        Error::JoinUnreadable => "join_unreadable",
        Error::JoinEnded { .. } => "join_ended",
        Error::Client(error) => client_code(error),
        Error::State(_) => "state_error",
        Error::Io(_) => "io_error",
        Error::MissingGeneration | Error::InstallationChanged | Error::Flow(_) => "login_failed",
    }
}

fn client_code(error: &ClientError) -> &'static str {
    match error {
        ClientError::Terminal(terminal) => terminal_code(*terminal),
        ClientError::InvalidBaseUrl(_) => "invalid_base_url",
        ClientError::InsecureBaseUrl => "insecure_base_url",
        ClientError::BaseUrlHasUserinfo => "base_url_has_userinfo",
        ClientError::BaseUrlHasQueryOrFragment => "base_url_has_query_or_fragment",
        ClientError::ResponseTooLarge => "response_too_large",
        ClientError::MalformedResponse(_) => "malformed_response",
        ClientError::InvalidCredential => "malformed_response",
        ClientError::MalformedSigninContext => "malformed_signin_context",
        ClientError::Api { .. } | ClientError::EnrollmentCooldown(_) => "service_refused",
        ClientError::Transport(_) => "transport_error",
    }
}

fn terminal_code(terminal: TerminalRefusal) -> &'static str {
    match terminal {
        TerminalRefusal::Deleted => deletion::ACCOUNT_DELETED,
        TerminalRefusal::Pending => deletion::DELETION_PENDING,
    }
}
