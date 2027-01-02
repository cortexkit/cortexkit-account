//! `ck account login --pair --json` writes one flushed JSON object per line:
//! - `link`: `url`, `comparison_phrase`, `sensitive: true`. Compare the phrase with
//!   the one in the sign-in page before confirming.
//! - `code`: `code`, `sensitive: true`. Enter this code on an approving device.
//! - `waiting`: `for` is `sign_in` or `approval`. `approval` comes once and covers every wait
//!   after the sign-in: also the time after the approval in which both halves are installed, and
//!   the time in which the account service gives no answer. No event tells them apart; the run
//!   goes on by itself. If the person ends the sign-in in the browser, the run ends with
//!   `sign_in_cancelled`. If the page ends with an error, or if an older account service doesn't
//!   tell of the end, the run doesn't hear of it and waits until the
//!   sign-in expires. Until then a second run gets `enrollment_busy`, so an app that offers
//!   another try ends the first run before it starts the next one.
//! - `resumed`: an earlier request was picked up. When an earlier request can never
//!   finish, there is no `resumed`: the same run starts a new sign-in with `link`. Only if
//!   somebody cancelled it, the run ends with `enrollment_cancelled` instead.
//!   `link` and the `sign_in` wait can also come a second time in one run, if the
//!   service has retired this computer's key and the sign-in has to use a new one.
//!   They can follow `resumed` too, if this computer was approved and then removed from the
//!   account before its earlier request was finished, or if that account was deleted.
//!   A saved computer of a deleted account is cleared, and the same run signs in with a new
//!   key. No event tells of that. `account_deleted` still ends a run with `--resume`, a sign-in
//!   to a deleted account, and a request of which only Connected Devices says so yet.
//!   With `--signed-in` there is no `link` and no `sign_in` wait, unless the account has or
//!   had a computer already; then both follow as without the flag.
//! - `done`: `account` is the account identifier. This computer's key and its Connected
//!   Devices are both in that account. If Connected Devices gives no answer at the end, the run
//!   ends with `connected_devices_unavailable`. The account key stays saved, and a new run asks
//!   again.
//! - `refused`: `code` is a stable CLI code; `message` is the human error message.
//!   `retry_after_s` is there if the service said how many seconds to wait before the next try.
//!   `causes` is present when the refusal has a known cause from `--causes`.
//!
//! A new sign-in needs `--account`, `--signed-in` or `--sign-in`. Without them the run ends with
//! `needs_account` before any `link`. An earlier request goes on without them.
//!
//! With `--sign-in` nobody names the account before, and nobody is asked after the sign-in:
//! - `link` has `open`, too: an address at 127.0.0.1 that leads to the sign-in page for one
//!   browser. The app opens this one, never `url`, because other users of this computer can read
//!   the arguments of the browser's process and could sign this computer in to their account.
//!   `url` is for a person who wants to read or copy it.
//! - `signed_in` follows the sign-in: `account`, `account_name` (what a person knows it by, or
//!   null) and `method`. The app shows it.
//! - If a second browser asks for `open`, the run ends with `sign_in_stopped`. A result is
//!   therefore accepted 10 seconds after `link` at the earliest. If the sign-in came without
//!   `open`, the run ends with `join_not_confirmed`. If Connected Devices is in another account
//!   than the sign-in, it ends with `in_other_account`, which names that account in `account`;
//!   `account_name` is null, because this program doesn't know it. In each case nothing was
//!   registered.
//!
//! A new pair sign-in can take up to a minute longer if Connected Devices is still starting.
//! No event marks this wait, which happens before the link or use of the app's sign-in.
//!
//! If Connected Devices is in an account already and names it, the run adds only this
//! computer's key, with the same lines. It ends with `connected_devices_refused` if the
//! person signs in to another account, or if Connected Devices doesn't name its account.
//! If only this computer's key is in the account, `connected_devices_refused` says how to
//! sign in Connected Devices: a pair can't be added to a key that the account has.
//! The code is the same if another computer has taken this one's place.
//!
//! `join_ended`, `join_refused` and `join_unreadable` mean that Connected Devices can't go on
//! with the join, and that the account didn't say that the request is over. The request stays
//! saved, and a new run goes on with it, so an app must not call it a new start.
//!
//! `enrollment_busy` means that another command works on this computer's sign-in. That can be a
//! short run in the background, or a login that waits for a person or for the approval, which has
//! no time limit.
//!
//! With `--new` nobody signs in here, and the run writes the lines of `new_computer/lines.rs`:
//! - `add`: `digits` (12), `qr` (the text of the QR code), `expires_at_ms`, `sensitive: true`, and
//!   `connect_only: true` if this computer is in the account already, but connected with nobody.
//!   A later `add` replaces the one before.
//! - `confirm`: "Verify it's you" is asked in its own window before a code is shown.
//! - `taken`: a device has the right code, so it is used up.
//! - `waiting`: `for` is `device`, and `by` its name: it allowed this computer, but the account
//!   service doesn't know that yet.
//! - `resumed`: an earlier run goes on without a new code.
//! - `added` and `done`: `account`, `account_name`, `by`, `waits_until_ms`, `works_with` (a list of
//!   `name` and `connected`) and `accepted`. A newer Connected Devices also gives `by_fingerprint`,
//!   and `fingerprint` in the list, to tell equal names apart. `accepted` stays false until `ck account devices
//!   accept` was run here, and before that this computer connects with nobody.
//! - `refused`: as above. Its own codes are in `new_computer/refusal.rs`. `in_other_account` and
//!   `already_added` also have `account` and `account_name`.
//!
//! The last line is either `done` or `refused`. Never log either sensitive event.
//! Refusal codes: `account_deleted`, `account_deletion_pending`, `paste_requires_input`,
//! `unsupported_method`, `missing_machine_name`, `invalid_machine_name`,
//! `missing_enrollment_token`, `not_enrolled`, `enrollment_cancelled`,
//! `invalid_machine_response`, `invalid_identity`, `join_declined`, `needs_account`,
//! `account_mismatch`, `vault_error`, `sign_in_timeout`, `join_refused`,
//! `join_unreadable`, `join_ended`, `state_error`, `io_error`, `pair_mismatch`,
//! `pair_reply_lost`, `pair_reply_unconfirmed`, `account_full`,
//! `unproven_account`, `enrollment_busy`, `resume_pair`, `connected_devices_refused`, `connected_devices_unavailable`,
//! `connected_devices_failed`, `connected_devices_invalid`, `invalid_base_url`,
//! `insecure_base_url`, `base_url_has_query_or_fragment`, `response_too_large`,
//! `malformed_response`, `malformed_signin_context`, `service_refused`,
//! `transport_error`, `login_failed`, `sign_in_cancelled`. With `--sign-in` also
//! `sign_in_stopped`, `join_not_confirmed` and `in_other_account`. With `--resume` also `nothing_to_resume`. With
//! `--signed-in` also `invalid_sign_in_input` and
//! the service's own codes in `first_computer::KNOWN_REFUSALS`.

use std::{cell::Cell, fmt};

use cortexkit_account_cli::{
    client::{AccountClient, ClientError},
    connected_devices::StepError,
    deletion::{self, TerminalRefusal},
    devices::{DevicesError, LiveTerminal, Terminal},
    first_computer::{known_refusal, InputError},
    machine::{self, EnrollmentProgress, HandBack, Handoff, Start},
    machine_cause::MachineCause,
    machine_identity::{Confirmer, Identity, LiveConfirmer},
    machine_signer::VAULT_MAY_ASK,
    pair_login::PairError,
};
use cortexkit_causes::{Group, Started};
use serde_json::{json, Value};
use thiserror::Error;

use crate::{error_text, exit_code, line_causes, retry_after_s, AppError};

pub const HELP: &str = "Enroll this machine once for persistent account access. If the account that this computer was in was deleted, this clears it from this computer and signs in anew.

In a terminal, a new sign-in can ask:
  1. Where to open the sign-in page:
     Open browser here: sign in on this computer. If prompted, paste the completion code here.
     Show link to copy: open the link on another device, then paste its completion code here.
  2. Which method: GitHub, Google, Apple, Passkey or Email.
Email can add a computer only when the account asks one of its devices for approval.
The browser tells you if the account can't use email to add this computer.
--paste prints the link without opening a browser and uses a pasted completion code, not a local redirect.
--no-browser prints the link without changing how the code returns. Both flags skip question 1.
--method skips question 2.
On Linux without a graphical display, the terminal skips question 1, prints the link and waits for the completion code.
A link that uses the local redirect must open on this computer. Use --paste to open it on another device.
With a copied link, approve only if the page shows the same code as \"Your code\" in this terminal,
and type this terminal's short user code into the page when it asks.
Leave either menu answer blank to stop before sign-in starts.
At the completion code prompt, press Enter with no code to stop this sign-in.
If this command opened the browser itself, it says who signed in and goes on. If you opened the link
or pasted a code, or if this computer had to do with another account before, it asks first whether
this computer joins the account.
Finishing an earlier request, or an already enrolled computer, does not ask for a new sign-in.
Without a terminal nothing is asked, and GitHub is the default.

If this is a new sign-in and Connected Devices is available and not signed in, a terminal login
offers to connect this computer to your other devices with the same sign-in. Press Enter or answer
yes to do both. Answer no or use --no-pair to sign in without connecting, or use --pair to skip
the offer and connect. --pair and --no-pair cannot be used together. If the offered pairing can't
start, login explains why and continues without connecting.

--methods prints one JSON line with the computer and confirmation methods supported by this
version. It runs offline without a vault or a saved account. Its only other option is --new: then
it asks the account service for at most two seconds whether a new computer may show a code, and says
so in the line.
An older version gives a usage error for --methods.

If this computer is in your account, but its Connected Devices isn't signed in, --pair asks in a
terminal for one more sign-in to the same account and then signs in Connected Devices. It offers
the same browser choice; --paste and --no-browser print the link instead. The computer's account
key stays as it is. If Connected Devices needs approval, Credential Vault 0.9.0 or later can
ask you to verify it's you and allow the request right here, including a saved request.
If you don't allow it here, another device can approve it, or it can join by itself.
After Ctrl-C, the same command goes on with the request.

Notes for --pair --json:
One flushed JSON object per stdout line. Account does not prompt or open the browser.
Open the link yourself and compare the phrase shown by the sign-in page before confirming.
Sign-in returns via the local redirect; --paste is refused. A new sign-in needs a matching --account:
without it, refused has the code needs_account before any link. An earlier request goes on without it.

Before the link, the Credential Vault may ask the person to confirm: in its own window on this
computer's screen, or on another device. It can ask twice, for a new key and to let Connected Devices
read it. The run waits up to 5 minutes for each answer and then ends with vault_error. No event tells
of these questions.

A new pair sign-in can take up to a minute longer if Connected Devices is still starting. No event
marks the wait, which happens before the link or use of the app's sign-in.

After sign-in and before opening a join request, Connected Devices may ask whether to keep this
computer's data and permissions. Its output goes to stderr. If it can't get a yes, refused has the
code shared_permissions_declined and no join starts.

Events and their fields:
  link: url, comparison_phrase, sensitive: true
  code: code, sensitive: true (enter the code on an approving device)
  waiting: for (sign_in or approval). If the person ends the sign-in in the browser, refused follows with
    the code sign_in_cancelled. A sign-in that ended there with an error is still waited for, for up to
    15 minutes. End this run before you start another
    one, which is otherwise refused with enrollment_busy. approval comes once, for every wait after the sign-in,
    also while the approved computer is installed or the account service doesn't answer.
  resumed: no additional fields. If an earlier request can't be finished, link follows instead, or
    refused with enrollment_cancelled if somebody cancelled it.
link and waiting for sign_in can come twice in one run, if this computer needs a new key: open the new link.
They also follow resumed, if this computer was removed from the account before it was done, or if
that account was deleted. A deleted account is cleared from this computer and the sign-in goes on.
--resume, and a sign-in to a deleted account, still end with account_deleted.
  done: account (account identifier)
  refused: code, message (human error message), and retry_after_s if the service said how many
    seconds to wait before the next try. Known causes from --causes appear beside these fields.
Each object has an event field. The last event is either done or refused. Do not log sensitive events.

Refusal codes: account_deleted, account_deletion_pending, paste_requires_input, unsupported_method,
missing_machine_name, invalid_machine_name, missing_enrollment_token, not_enrolled,
enrollment_cancelled, invalid_machine_response, invalid_identity, join_declined, needs_account,
account_mismatch, vault_error, sign_in_timeout, join_refused, join_unreadable, join_ended,
 state_error, io_error, pair_mismatch, pair_reply_lost, pair_reply_unconfirmed, account_full,
 unproven_account, enrollment_busy, resume_pair, connected_devices_refused,
connected_devices_unavailable, connected_devices_failed, connected_devices_invalid, shared_permissions_declined,
invalid_base_url, insecure_base_url, base_url_has_query_or_fragment, response_too_large,
malformed_response, malformed_signin_context, service_refused, transport_error, login_failed,
sign_in_cancelled.

If Connected Devices is already signed in on this computer, only the account key is added. The events
are the same. connected_devices_refused then means that it is in another account than the sign-in, or
that this version of Connected Devices doesn't say which account it is in.
If Connected Devices gives no answer at the end, the code is connected_devices_unavailable. The account
key is saved then: run the command again to check Connected Devices.
If this computer is in the account already, but Connected Devices isn't signed in, the code is
connected_devices_refused as well, and message says how to sign it in.
If another computer took this one's place, connected_devices_refused means the account refused
the new request. CortexKit may still be running here. Follow the message instead of signing in again.

join_ended, join_refused and join_unreadable mean that Connected Devices can't go on with the join, and
that the account didn't say that the request is over. The request stays saved: run the command again to
go on with it.

enrollment_busy means that another command works on this computer's sign-in right now. A short run in the
background ends within 90 seconds. A login that waits for a person or for the approval has no time limit:
let it finish, or end it.

Notes for --new:
Shows a code that one of your devices scans or types, such as your phone or another computer. You allow
this computer there, and nobody signs in here. Works only with --pair --json. No browser is opened, and
no account is named. --name sets what your devices call this computer: at most 64 bytes, without |.
A new code comes by itself before the old one runs out, so the run can stay open. A signal, or closing
the pipe that is its input, ends it: a code is worthless from then on.
  add: digits, qr, expires_at_ms, sensitive: true, and connect_only: true if this computer is in the
    account already, but connected with nobody. Show only the newest one.
  confirm: no additional fields. \"Verify it's you\" can be asked before the code: in its own window, or in
    this terminal on a computer without a screen. It can come twice, and also if nobody is asked after all.
  taken: no additional fields. A device has the right code. Now it's allowed there.
  waiting: for (device), by (its name). It said yes, but hasn't told the account service yet.
  resumed: no additional fields. An earlier run goes on without a new code.
  added, done: account, account_name (or null), by (or null), waits_until_ms (or null), works_with (a list
    of name and connected), accepted. If known, by_fingerprint and a fingerprint in the list tell
    equal names apart. With waits_until_ms this computer finishes by itself then.
    accepted is false until `ck account devices accept` was run on this computer. Before that it
    connects with nobody.
  refused: code, message, and retry_after_s if there is a time. More codes: not_confirmed,
    too_many_codes, not_added, new_computer_unsupported, in_other_account and already_added, both with
    account and account_name, and account_mismatch if the answers name different accounts.

Notes for --sign-in:
For an app in which the person signs in with the browser. Works only with --pair --json, and needs no
--account. Nobody is asked anything here. The events are the same, with these differences:
  link: also open, an address at 127.0.0.1. Open this one in the browser, not url: other users of this
    computer can see what a browser is started with, and could use url to add this computer to their
    own account. open works for one browser. url is only for a person who wants to read or copy it.
  signed_in: account (account identifier), account_name (what the person knows it by, or null) and
    method. It comes after the browser part, at the earliest 10 seconds after link. Show it.
More refusal codes: sign_in_stopped (a second browser asked for open), join_not_confirmed (the sign-in
came without open), and in_other_account (Connected Devices here is in another account than the
sign-in; account names it, account_name is null). Nothing was changed after any of them.
A computer that is in an account already, or waits for approval there, behaves as without the flag.

Notes for --resume:
Goes on with a request that this computer already made, for example to show its code again after a
restart. The events are the same, but there is never a link: if no request waits, refused has the code
nothing_to_resume, and enrollment_cancelled if it was cancelled or the account doesn't have it any more
(message says which). A computer that is in the account
already prints done, if Connected Devices is in that account too.
It also finishes a computer that was added with --new and had to wait. Before that time it changes nothing
and ends with exit code 4. The credential vault does the same by itself.

Notes for --signed-in:
For an app that has just signed the person in. Works only with --pair --json, not with --account.
Write one line of JSON to stdin within 10 seconds, at most 16 KiB, then keep stdin open or close it:
  {\"account\", \"account_jwt\", \"signin_context\"}, all three non-empty strings and nothing else.
If the account never had a computer, this one joins with that sign-in: no link and no waiting for
sign_in, only what follows them. If it has or had one, the run goes on with the browser: link follows,
for the same account. --method then chooses the method; GitHub is the default.
A computer that is in the account already, or waits for approval there, behaves as without the flag.
More refusal codes: invalid_sign_in_input (the line is missing or not as above), account_mismatch
(the token is another account's), and these codes of the account service as they are:
account_check_unavailable, account_not_active, approval_unavailable, auth_failed,
exchange_disabled, invalid_platform, invalid_request, label_invalid, not_first_computer,
rate_limited, sequence_exhausted, signin_context_required. A code this version doesn't
know is service_refused, with the code in message.";

const NEW_COMPUTER_POLL_SECONDS: u64 = 5;

pub struct Output {
    json: bool,
    /// `--sign-in`: the app opens the one-time address, and nobody is asked for the account.
    sign_in: bool,
    showed_code: Cell<bool>,
    showed_approval_wait: Cell<bool>,
    announced_vault: Cell<bool>,
    offered_pairing: Cell<bool>,
    /// `--new` writes lines of its own, so nothing here tells of the join that follows.
    new_computer: bool,
}

impl Output {
    pub fn for_new_computer() -> Self {
        Self {
            new_computer: true,
            ..Self::new(true)
        }
    }

    pub fn new(json: bool) -> Self {
        Self {
            json,
            sign_in: false,
            showed_code: Cell::new(false),
            showed_approval_wait: Cell::new(false),
            announced_vault: Cell::new(false),
            offered_pairing: Cell::new(false),
            new_computer: false,
        }
    }

    pub fn is_json(&self) -> bool {
        self.json
    }

    pub fn for_sign_in(mut self, sign_in: bool) -> Self {
        self.sign_in = sign_in;
        self
    }

    pub fn is_for_sign_in(&self) -> bool {
        self.sign_in
    }

    pub fn offered_pairing(&self) {
        self.offered_pairing.set(true);
    }

    pub fn was_offered_pairing(&self) -> bool {
        self.offered_pairing.get()
    }

    pub fn human_line(&self, line: fmt::Arguments<'_>) {
        if !self.json {
            println!("{line}");
        }
    }

    /// Says once, before the first vault command that may ask the person, that a question can
    /// come.
    pub fn vault_may_ask(&self) {
        if !self.announced_vault.replace(true) {
            self.human_line(format_args!("{VAULT_MAY_ASK}"));
        }
    }

    pub async fn receive(
        &self,
        handoff: Handoff,
        client: &AccountClient,
        start: &Start,
        no_browser: bool,
        ask_before_opening: bool,
    ) -> Result<HandBack, machine::Error> {
        if !self.json {
            return handoff
                .receive_login(client, start, no_browser, ask_before_opening)
                .await;
        }
        handoff
            .receive_loopback(
                client,
                start,
                self.sign_in,
                |url, open, comparison_phrase| {
                    let mut link = crate::json_line::link(url);
                    link["comparison_phrase"] = json!(comparison_phrase);
                    if let Some(open) = open {
                        link["open"] = json!(open.as_str());
                    }
                    event(link)?;
                    event(json!({"event": "waiting", "for": "sign_in"}))
                },
            )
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
                let message = cortexkit_account_cli::display::text(&error_text(&error), 512);
                let mut refused =
                    json!({"event": "refused", "code": refusal_code(&error), "message": message});
                if let Some(seconds) = retry_after_s(&error) {
                    refused["retry_after_s"] = json!(seconds);
                }
                if let AppError::NewComputer(refusal) = &error {
                    refusal.add_members(&mut refused);
                }
                if let AppError::Machine(machine::Error::InOtherAccount { account }) = &error {
                    refused["account"] = json!(account);
                    // The saved state has no name for that account.
                    refused["account_name"] = Value::Null;
                }
                line_causes::add(&mut refused, refusal_cause(&error));
                event(refused)?;
                Ok(exit_code(&error))
            }
        }
    }
}

fn event(value: Value) -> Result<(), machine::Error> {
    Ok(crate::json_line::write(&value)?)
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

    fn joins(&self, identity: &Identity) -> Result<(), machine::Error> {
        if !self.json {
            return LiveConfirmer.joins(identity);
        }
        event(
            json!({"event": "signed_in", "account": identity.account, "account_name": identity.shown_name(), "method": identity.method().as_str()}),
        )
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
        // The join after a code is approved already, so only the last steps are waited for.
        let seconds = if self.new_computer {
            seconds.min(NEW_COMPUTER_POLL_SECONDS)
        } else {
            seconds
        };
        LiveTerminal.wait(seconds).await;
    }

    fn enrollment_progress(&self, progress: EnrollmentProgress<'_>) -> Result<(), machine::Error> {
        if self.new_computer {
            return Ok(());
        }
        if !self.json {
            if let EnrollmentProgress::Pending(view) = progress {
                cortexkit_account_cli::devices::print_pending_with_local_approval(
                    view,
                    self.now_ms(),
                );
                return Ok(());
            }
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
    #[error("This sign-in method can't add a computer.")]
    UnsupportedMethod,
    #[error("This computer reports no name. Set its name in the system settings, then run ck account login again.")]
    MissingMachineName,
    #[error("This computer's name can't be used for your account: it must be 1 to 64 bytes, without control characters or '|'. Rename the computer in the system settings, then run ck account login again.")]
    InvalidMachineName,
    #[error("This computer is waiting for approval, but its enrollment token is missing. Run `ck account devices list` from an approved device to check it.")]
    MissingEnrollmentToken,
    #[error("This computer has no request to go on with. Run `ck account login` to sign in.")]
    NothingToResume,
    #[error("This computer wasn't connected. Its chats, projects and saved keys stay as they are, and nothing was deleted. Run ck account login --pair to be asked again.")]
    SharedPermissionsDeclined,
    /// The request was cancelled before this computer ever waited for it, and this computer has
    /// a new key since. The account makes only the old key wait after a cancellation.
    #[error("This computer's request has ended without a yes. Run `ck account login` to start a new request.")]
    CancelledBeforeItWaited,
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
            Refusal::NothingToResume => "nothing_to_resume",
            Refusal::SharedPermissionsDeclined => "shared_permissions_declined",
            Refusal::CancelledBeforeItWaited => "enrollment_cancelled",
        },
        AppError::Pair(pair) => match pair {
            PairError::AlreadyJoined { .. }
            | PairError::WaitsForAnother
            | PairError::OtherHalfMissing(_)
            | PairError::AccountNotNamed
            | PairError::DeviceReplaced
            // An app never gets the ones below, because only a person is asked for the sign-in
            // that they are about.
            | PairError::OwnRequestWaits
            | PairError::RequestOver
            | PairError::SignInNotTaken(_)
            | PairError::AnswerNotProven => "connected_devices_refused",
            PairError::OtherAccountSignedIn { .. } => "account_mismatch",
            PairError::ServiceBusy => "connected_devices_unavailable",
            PairError::Mismatch => "pair_mismatch",
            PairError::UntrustedRendezvous => "untrusted_rendezvous",
            PairError::ReplyLost => "pair_reply_lost",
            PairError::ReplyUnconfirmed(_)
            | PairError::NotReady(_)
            | PairError::TooManyRequests(_)
            | PairError::UnknownConflict(_) => "pair_reply_unconfirmed",
            PairError::AccountGone(terminal) | PairError::HeldByDeletion(terminal) => {
                terminal_code(*terminal)
            }
            PairError::TooManyComputers | PairError::TooManyDevices => "account_full",
            PairError::AlreadyOnAccount
            | PairError::EnrolledElsewhere
            | PairError::TooManyWaiting(_)
            | PairError::RefusedAgain => "service_refused",
            PairError::Machine(error) => machine_code(error),
            PairError::Step(step) => step_code(step),
        },
        AppError::NewComputer(refusal) => refusal.code(),
        AppError::Machine(error) => machine_code(error),
        AppError::Client(error) => client_code(error),
        AppError::SignInInput(InputError::OtherAccount(error)) => machine_code(error),
        AppError::SignInInput(InputError::Missing | InputError::Invalid) => "invalid_sign_in_input",
        AppError::FirstComputer(error) => {
            known_refusal(error).unwrap_or_else(|| client_code(error))
        }
        AppError::KeyTaken { .. } => "service_refused",
        AppError::KeyRetired(_) => "service_refused",
        _ => "login_failed",
    }
}

fn step_code(step: &StepError) -> &'static str {
    match step {
        StepError::Terminal(terminal) => terminal_code(*terminal),
        StepError::Refused { .. } => "connected_devices_refused",
        StepError::Unavailable { .. } => "connected_devices_unavailable",
        StepError::Failed { .. } => "connected_devices_failed",
        StepError::Invalid => "connected_devices_invalid",
    }
}

fn machine_code(error: &machine::Error) -> &'static str {
    use cortexkit_account_cli::connected_devices::SharedPermissionsError;
    use machine::Error;
    match error {
        Error::NotEnrolled => "not_enrolled",
        // An app has to do the same for both. Only the message differs.
        Error::EnrollmentCancelled | Error::EnrollmentDeclined | Error::EnrollmentMissing => {
            "enrollment_cancelled"
        }
        Error::Invalid => "invalid_machine_response",
        Error::InvalidIdentity | Error::EnrollmentIdentityMismatch => "invalid_identity",
        Error::JoinDeclined => "join_declined",
        Error::SignInStopped => "sign_in_stopped",
        Error::SignInCancelled => "sign_in_cancelled",
        Error::JoinNotConfirmed => "join_not_confirmed",
        Error::InOtherAccount { .. } => "in_other_account",
        Error::SharedPermissions(SharedPermissionsError::Declined) => "shared_permissions_declined",
        Error::SharedPermissions(SharedPermissionsError::Step(step)) => step_code(step),
        Error::NeedsAccount => "needs_account",
        Error::AccountMismatch { .. } => "account_mismatch",
        Error::ConnectedDevicesElsewhere | Error::OtherHalfEnded => "connected_devices_refused",
        Error::UnprovenAccount => "unproven_account",
        Error::EnrollmentBusy => "enrollment_busy",
        Error::ResumePair => "resume_pair",
        Error::AccountGone(terminal) | Error::RequestAccountGone(terminal) => {
            terminal_code(*terminal)
        }
        Error::Vault
        | Error::VaultLocked
        | Error::VaultRefused
        | Error::VaultDeclined
        | Error::VaultCannotAsk
        | Error::ApprovalVerificationDeclined
        | Error::ApprovalVerificationUnavailable
        | Error::VaultKeyGone
        | Error::Helper(_)
        | Error::VaultProcess(_) => "vault_error",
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

pub(crate) fn client_code(error: &ClientError) -> &'static str {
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
        ClientError::Api { .. }
        | ClientError::EnrollmentCooldown(_)
        | ClientError::RateLimited(_) => "service_refused",
        ClientError::Transport(_) => "transport_error",
    }
}

fn terminal_code(terminal: TerminalRefusal) -> &'static str {
    match terminal {
        TerminalRefusal::Deleted => deletion::ACCOUNT_DELETED,
        TerminalRefusal::Pending => deletion::DELETION_PENDING,
    }
}

fn refusal_cause(error: &AppError) -> Option<line_causes::Fact> {
    use Group as G;
    use Started as S;

    if let Some(terminal) = TerminalRefusal::from_error(error) {
        // A pending deletion is normally an account state. A repeat after a lost
        // answer is different: the service checks deletion before looking for the join.
        let held = matches!(error, AppError::Pair(PairError::HeldByDeletion(_)));
        return Some(match terminal {
            TerminalRefusal::Deleted => (deletion::ACCOUNT_DELETED, G::SIGN_IN, None),
            TerminalRefusal::Pending => (
                deletion::DELETION_PENDING,
                G::WAIT,
                held.then_some(S::UNKNOWN),
            ),
        });
    }
    Some(match error {
        AppError::LoginRefusal(refusal) => match refusal {
            Refusal::UnsupportedMethod => ("unsupported_method", G::SIGN_IN, Some(S::NO)),
            Refusal::MissingMachineName => ("missing_machine_name", G::INPUT, Some(S::NO)),
            Refusal::InvalidMachineName => ("invalid_machine_name", G::INPUT, Some(S::NO)),
            Refusal::NothingToResume => ("nothing_to_resume", G::NOT_FOUND, None),
            Refusal::SharedPermissionsDeclined => {
                ("shared_permissions_declined", G::SIGN_IN, Some(S::NO))
            }
            Refusal::CancelledBeforeItWaited => ("enrollment_cancelled", G::SIGN_IN, Some(S::YES)),
            _ => return None,
        },
        AppError::Pair(pair) => match pair {
            PairError::ReplyUnconfirmed(_)
            | PairError::ReplyLost
            | PairError::UnknownConflict(_) => {
                ("pair_reply_unconfirmed", G::CONNECTION, Some(S::UNKNOWN))
            }
            PairError::NotReady(_) => ("pair_request_held", G::WAIT, Some(S::UNKNOWN)),
            PairError::TooManyRequests(_) => ("rate_limited", G::WAIT, Some(S::UNKNOWN)),
            PairError::TooManyWaiting(_) => ("too_many_waiting", G::LIMIT, None),
            PairError::TooManyComputers => ("key_limit", G::LIMIT, None),
            PairError::TooManyDevices => ("enroll_limit", G::LIMIT, None),
            PairError::WaitsForAnother => ("already_waiting", G::WAIT, None),
            PairError::OtherAccountSignedIn { .. } => ("account_mismatch", G::SIGN_IN, None),
            PairError::ServiceBusy | PairError::Step(StepError::Unavailable { .. }) => {
                ("connected_devices_unavailable", G::WAIT, None)
            }
            PairError::Step(StepError::Refused { code, .. }) if code == "account_key_mismatch" => {
                ("account_key_mismatch", G::SIGN_IN, None)
            }
            PairError::Machine(error) => {
                return MachineCause::from_machine(error).map(MachineCause::fact)
            }
            _ => return None,
        },
        AppError::Machine(error) => {
            return MachineCause::from_machine(error).map(MachineCause::fact)
        }
        AppError::SignInInput(InputError::OtherAccount(machine::Error::AccountMismatch {
            ..
        })) => ("account_mismatch", G::SIGN_IN, Some(S::NO)),
        AppError::Client(error) | AppError::FirstComputer(error) => {
            return MachineCause::from_client(error).map(MachineCause::fact);
        }
        AppError::KeyRetired(_) => MachineCause::KeyRetired.fact(),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use cortexkit_account_cli::first_computer::KNOWN_REFUSALS;

    #[test]
    fn the_help_page_lists_every_known_refusal_of_an_apps_sign_in() {
        let (_, notes) = super::HELP
            .split_once("these codes of the account service as they are:")
            .unwrap();
        let (list, _) = notes.split_once('.').unwrap();
        let listed: Vec<_> = list
            .split([',', ' ', '\n'])
            .filter(|w| !w.is_empty())
            .collect();
        assert_eq!(listed, KNOWN_REFUSALS);
    }
}
