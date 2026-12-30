//! Signs in Connected Devices alone, on a computer whose account key works.
//!
//! The account refuses a pair for a key that it already has, so `ck account login --pair` can't
//! repeat the usual sign-in there. It takes one more ordinary sign-in instead and hands it to
//! `ck callosum join enroll`. The account key is only compared with that sign-in, never changed.
//!
//! Connected Devices keeps the request, and only `ck callosum join status` finds out that it was
//! approved and installs the sign-in. Its answers don't repeat the code, so this program saves it
//! to match the request before local approval or to let the person compare it on another device.
//! Whether the request waits is still what `join status` says.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    client::{refusal_diagnostic, AccountClient},
    connected_devices::{ConnectedDevices, Enrollment, JoinSteps, StepError, SERVICE_BUSY},
    deletion::{TerminalRefusal, ACCOUNT_DELETED, DELETION_PENDING},
    devices::{
        approve_connected_devices, join_text, next_poll_seconds, DevicesError, Terminal,
        LOGIN_POLL_SECONDS,
    },
    first_computer::token_account,
    machine::{self, EnrollmentProgress, Error},
    pair_login::{joined_otherwise, same_account, PairError},
    secret_file::{
        default_jwt_path, read_state, state_json, with_state_file, write_secret_atomic,
        SecretFileError, MAX_STATE_BYTES,
    },
};

/// The credential vault looks for a file with this name beside `enrollment.json` and then starts
/// `ck-account login --finish`, so neither the name nor the place can change.
pub(crate) const FILE_NAME: &str = "connected-devices-request.json";

/// What a person needs to know about the waiting request after this program has ended. A newer
/// version can add members, so unknown ones are ignored.
#[derive(Clone, Deserialize, Serialize)]
pub struct Saved {
    pub account: String,
    pub enrollment_id: String,
    pub code: String,
    pub activate_after_ms: String,
}

pub fn path() -> Result<PathBuf, Error> {
    Ok(default_jwt_path()?.with_file_name(FILE_NAME))
}

/// The saved request. A file that is missing or can't be used counts as none, because it must
/// never stop a sign-in.
pub fn load(path: &Path) -> Option<Saved> {
    read(path).ok().flatten()
}

/// [`load`] for a caller that has to know whether there is no request or nobody could look.
pub(crate) fn read(path: &Path) -> Result<Option<Saved>, Error> {
    let saved = with_state_file(path, |file| -> Result<Saved, Error> {
        let bytes = read_state(&file, MAX_STATE_BYTES)?;
        // The JSON reader would also accept an array of the values.
        if bytes.trim_ascii_start().first() != Some(&b'{') {
            return Err(Error::Invalid);
        }
        serde_json::from_slice(&bytes).map_err(|_| Error::Invalid)
    });
    let saved = match saved {
        Ok(saved) => saved,
        Err(Error::Io(error) | Error::State(SecretFileError::Io(error)))
            if error.kind() == std::io::ErrorKind::NotFound =>
        {
            return Ok(None);
        }
        Err(error) => return Err(error),
    };
    let usable = machine::ulid(&saved.account).is_ok()
        && machine::ulid(&saved.enrollment_id).is_ok()
        && crate::connected_devices::is_comparison_code(&saved.code)
        && saved.by_itself_at_ms().is_some();
    if usable {
        Ok(Some(saved))
    } else {
        Err(Error::Invalid)
    }
}

impl Saved {
    fn save(&self, path: &Path) -> Result<(), Error> {
        write_secret_atomic(path, &state_json(self)?)?;
        Ok(())
    }

    pub fn by_itself_at_ms(&self) -> Option<u64> {
        crate::device_scalar::decimal_value("activate_after_ms", &self.activate_after_ms).ok()
    }
}

/// Removes the saved request. If that fails, the next look at `join status` tries again.
pub(crate) fn remove(path: &Path) {
    let _ = std::fs::remove_file(path);
}

/// Removes the saved request if it is for `account`, whose key this computer has lost.
pub fn forget(account: &str) {
    if let Ok(path) = path() {
        if load(&path).is_some_and(|saved| saved.account == account) {
            remove(&path);
        }
    }
}

/// What `ck callosum join status` says about the one request that can wait on a computer.
pub(crate) enum State {
    Joined {
        request: Option<String>,
        account: Option<String>,
    },
    Waits {
        request: Option<String>,
        date: Option<String>,
    },
    Nothing,
    Over {
        request: Option<String>,
        detail: Option<Value>,
    },
    /// Somebody ran `ck callosum enroll`. Neither `join status` nor `join cancel` covers that.
    PersonsOwn,
}

pub(crate) fn ask(join: &impl JoinSteps) -> Result<State, StepError> {
    status_result(join.status().map(|status| (status, None)))
}

pub(crate) fn ask_with_date(join: &impl JoinSteps) -> Result<State, StepError> {
    status_result(join.status_with_date())
}

fn status_result(
    reply: Result<(crate::connected_devices::JoinStatus, Option<String>), StepError>,
) -> Result<State, StepError> {
    match reply {
        Ok((status, date)) => {
            let request = status.enrollment_id;
            match status.state.as_str() {
                "active" => Ok(State::Joined {
                    request,
                    account: status.account,
                }),
                "pending" => Ok(State::Waits { request, date }),
                "none" => Ok(State::Nothing),
                "cancelled" | "ended" => Ok(State::Over {
                    request,
                    detail: None,
                }),
                _ => Err(StepError::Invalid),
            }
        }
        Err(refused) => {
            let request = refused.names().0.map(str::to_owned);
            match refused {
                StepError::Refused { code, detail, .. }
                    if matches!(code.as_str(), "ended" | "join_cancelled" | "device_removed") =>
                {
                    Ok(State::Over { request, detail })
                }
                StepError::Refused { code, .. } if code == "already_waiting" => {
                    Ok(State::PersonsOwn)
                }
                error => Err(error),
            }
        }
    }
}

/// A request that Connected Devices waits with.
pub struct Request {
    id: Option<String>,
    /// Missing if the file with it is lost, or if another program made the request.
    saved: Option<Saved>,
}

impl Request {
    /// The file counts only if it is about this very request.
    fn waiting(id: Option<String>, account: &str, path: &Path, date: Option<String>) -> Self {
        let mut saved = load(path)
            .filter(|saved| Some(&saved.enrollment_id) == id.as_ref() && saved.account == account);
        if let (Some(saved), Some(date)) = (&mut saved, date) {
            saved.activate_after_ms = date;
        }
        if saved.is_none() {
            remove(path);
        }
        Self { id, saved }
    }

    /// Ask just once, before polling. A request without its local comparison code cannot be
    /// approved here.
    pub async fn approve_here(
        &self,
        client: &AccountClient,
        terminal: &impl Terminal,
    ) -> Result<bool, DevicesError> {
        let Some(saved) = &self.saved else {
            return Ok(false);
        };
        approve_connected_devices(client, saved, terminal).await
    }
}

/// Where Connected Devices stands on a computer whose account key works.
pub enum Standing {
    /// It is in the same account.
    Joined,
    Waits(Request),
    /// `was_over` says that the request which this computer saved has ended since.
    Missing {
        was_over: bool,
    },
}

/// Nothing is left staged afterwards.
pub fn standing(
    join: &impl JoinSteps,
    machine_key_id: &str,
    account: &str,
    path: &Path,
) -> Result<Standing, PairError> {
    let mut was_over = false;
    match ask_with_date(join) {
        Ok(State::Joined {
            account: Some(named),
            ..
        }) => {
            remove(path);
            return same_account(&named, account).map(|()| Standing::Joined);
        }
        Ok(State::Waits { request, date }) => {
            return Ok(Standing::Waits(Request::waiting(
                request, account, path, date,
            )));
        }
        Ok(State::PersonsOwn) => {
            remove(path);
            return Err(PairError::OwnRequestWaits);
        }
        Ok(State::Over { request, .. }) => {
            was_over = load(path).is_some_and(|saved| Some(saved.enrollment_id) == request);
            remove(path);
        }
        Ok(State::Nothing | State::Joined { account: None, .. }) => remove(path),
        // These answers are only about a join. A computer that joined in another way says so when
        // it is asked for its keys.
        Err(StepError::Refused { .. }) => {}
        Err(error) => return Err(step(error)),
    }
    Ok(if joined_otherwise(join, machine_key_id, account)? {
        Standing::Joined
    } else {
        Standing::Missing { was_over }
    })
}

/// Whether Connected Devices has the command. It is asked before the person signs in.
pub fn is_supported(join: &ConnectedDevices) -> Result<bool, PairError> {
    join.knows_enroll().map_err(step)
}

/// Checks the ordinary sign-in against the computer's account before asking to connect it.
pub fn check_sign_in_account(account: &str, token: &str) -> Result<(), PairError> {
    let signed_in = token_account(token)?;
    if signed_in != account {
        return Err(PairError::OtherAccountSignedIn {
            signed_in,
            computer: account.into(),
        });
    }
    Ok(())
}

/// Hands the sign-in to Connected Devices, if it is for the account that this computer's key is
/// in. Connected Devices doesn't know that account, so nobody else checks this. Returns the
/// request if another device has to approve it, and nothing if Connected Devices has joined.
pub fn enroll(
    join: &ConnectedDevices,
    account: &str,
    token: &str,
    signin_context: &str,
    path: &Path,
) -> Result<Option<Request>, PairError> {
    check_sign_in_account(account, token)?;
    let refused = match join.enroll(token, signin_context) {
        Ok(Enrollment::Active { account: named }) => {
            return same_account(&named, account).map(|()| None);
        }
        Ok(Enrollment::Pending {
            enrollment_id,
            code,
            activate_after_ms,
        }) => {
            let saved = Saved {
                account: account.into(),
                enrollment_id: enrollment_id.clone(),
                code,
                activate_after_ms,
            };
            // The person reads the code now, also if it can't be saved for later.
            let _ = saved.save(path);
            return Ok(Some(Request {
                id: Some(enrollment_id),
                saved: Some(saved),
            }));
        }
        Err(refused) => refused,
    };
    let (request, named) = refused.names();
    let (waits, named) = (request.is_some(), named.map(str::to_owned));
    let StepError::Refused { code, detail, .. } = &refused else {
        return Err(step(refused));
    };
    match code.as_str() {
        "already_joined" => match named.filter(|named| machine::ulid(named).is_ok()) {
            Some(named) => same_account(&named, account).map(|()| None),
            None => Err(PairError::AccountNotNamed),
        },
        // Only `join status` tells a request that it can finish from a person's own one.
        "already_waiting" if waits => match ask_with_date(join) {
            Ok(State::Waits { request, date }) => {
                Ok(Some(Request::waiting(request, account, path, date)))
            }
            Ok(State::PersonsOwn) => Err(PairError::OwnRequestWaits),
            Ok(State::Joined {
                account: Some(named),
                ..
            }) => same_account(&named, account).map(|()| None),
            Ok(_) => Err(PairError::WaitsForAnother),
            Err(error) => Err(step(error)),
        },
        "already_waiting" => Err(PairError::WaitsForAnother),
        "ended" => Err(ended(detail.as_ref())),
        "account_key_unproven" => Err(PairError::AnswerNotProven),
        _ => Err(step(refused)),
    }
}

#[derive(Clone, Copy)]
pub enum WaitFor {
    /// Ask another device to approve, or wait for automatic approval.
    Approval,
    /// Local approval was sent. Check immediately, even if its reply was lost.
    Connection,
}

/// Asks Connected Devices until it has joined. When still waiting for a decision, tell the person
/// how another device can allow it. A stopped run loses nothing: a later one uses the same request.
pub async fn wait(
    join: &impl JoinSteps,
    account: &str,
    request: &Request,
    path: &Path,
    terminal: &impl Terminal,
    waiting_for: WaitFor,
) -> Result<(), PairError> {
    if matches!(waiting_for, WaitFor::Approval) {
        terminal.show(&format!(
            "\n{}\n\n",
            join_text(request.saved.as_ref(), terminal.now_ms())
        ));
    }
    let mut told_no_answer = false;
    let mut shown = request
        .saved
        .as_ref()
        .map(|saved| saved.activate_after_ms.clone());
    let mut poll_now = matches!(waiting_for, WaitFor::Connection);
    let result = loop {
        if !poll_now {
            let seconds = next_poll_seconds(LOGIN_POLL_SECONDS, 0, 0, terminal.now_ms());
            terminal.wait(seconds).await;
        }
        poll_now = false;
        match ask_with_date(join) {
            Ok(State::Waits { request: now, date }) => {
                if now.is_some() && request.id.is_some() && now != request.id {
                    break Err(PairError::WaitsForAnother);
                }
                if let Some(date) = date.filter(|date| {
                    now.is_some() && now == request.id && shown.as_ref() != Some(date)
                }) {
                    terminal.show(&format!(
                        "\n{}\n",
                        crate::devices::join_date(&date, terminal.now_ms())
                    ));
                    shown = Some(date);
                }
                told_no_answer = false;
            }
            Ok(State::Joined {
                account: Some(named),
                ..
            }) => break same_account(&named, account),
            Ok(State::Joined { account: None, .. }) => break Err(PairError::AccountNotNamed),
            Ok(State::Nothing) => break Err(PairError::RequestOver),
            Ok(State::Over { detail, .. }) => break Err(ended(detail.as_ref())),
            Ok(State::PersonsOwn) => break Err(PairError::OwnRequestWaits),
            Err(StepError::Unavailable { .. }) => {
                if !told_no_answer {
                    terminal.enrollment_progress(EnrollmentProgress::Notice("Connected Devices can't check the request right now. The request is safe, and this goes on by itself as soon as it can."))?;
                    told_no_answer = true;
                }
            }
            // The request can still wait, so what is saved about it stays.
            Err(error) => return Err(step(error)),
        }
    };
    remove(path);
    result
}

/// Why the account ended the request, or didn't even take it. `cloud_code` is the account
/// service's own code, which is missing if it gave none.
fn ended(detail: Option<&Value>) -> PairError {
    let member = |name: &str| detail.and_then(|detail| detail.get(name));
    match member("cloud_code").and_then(Value::as_str) {
        Some("enroll_limit") => PairError::TooManyDevices,
        Some("pending_limit") => PairError::TooManyWaiting(None),
        Some(ACCOUNT_DELETED) => PairError::Step(StepError::Terminal(TerminalRefusal::Deleted)),
        Some(DELETION_PENDING) => PairError::Step(StepError::Terminal(TerminalRefusal::Pending)),
        Some(code) => PairError::SignInNotTaken(refusal_diagnostic(code, None)),
        None if member("http_status").is_some_and(Value::is_number) => {
            PairError::SignInNotTaken("It gave no reason.".into())
        }
        None => PairError::RequestOver,
    }
}

/// A busy service isn't a stopped Connected Devices, and the person can only try again later.
fn step(error: StepError) -> PairError {
    match error {
        StepError::Unavailable { code, .. } if code == SERVICE_BUSY => PairError::ServiceBusy,
        error => PairError::Step(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn saved() -> Saved {
        Saved {
            account: "01ARZ3NDEKTSV4RRFFQ69G5FAV".into(),
            enrollment_id: "01ARZ3NDEKTSV4RRFFQ69G5FAW".into(),
            code: "4862-0469-1599".into(),
            activate_after_ms: "172801000".into(),
        }
    }

    /// The credential vault looks for exactly this file, and then starts `login --finish`.
    #[test]
    fn the_vault_finds_the_saved_request_beside_the_enrollment() {
        let path = path().unwrap();
        assert_eq!(path.file_name().unwrap(), "connected-devices-request.json");
        assert_eq!(
            path.parent(),
            crate::enrollment_state::path().unwrap().parent()
        );
    }

    #[test]
    fn a_saved_request_that_cannot_be_used_counts_as_none() {
        let dir =
            crate::test_support::private_tempdir_in(&std::env::temp_dir().canonicalize().unwrap());
        let path = dir.path().join(FILE_NAME);
        assert!(load(&path).is_none());
        assert!(matches!(read(&path), Ok(None)));
        saved().save(&path).unwrap();
        assert!(load(&path).is_some_and(|loaded| loaded.code == saved().code));

        let good = serde_json::to_value(saved()).unwrap();
        let mut newer = good.clone();
        newer["added_later"] = Value::Bool(true);
        write_secret_atomic(&path, newer.to_string().as_bytes()).unwrap();
        assert!(load(&path).is_some(), "a newer version can add members");

        let with = |member: &str, value: &str| {
            let mut changed = good.clone();
            changed[member] = Value::String(value.into());
            changed.to_string()
        };
        for bad in [
            "not JSON".to_owned(),
            r#"["a","b","c","d"]"#.into(),
            "{}".into(),
            with("account", "somebody"),
            with("enrollment_id", "\u{1b}[2J"),
            with("code", "4862-0469-159\u{202e}"),
            with("activate_after_ms", "soon"),
        ] {
            write_secret_atomic(&path, bad.as_bytes()).unwrap();
            assert!(load(&path).is_none(), "{bad}");
            assert!(read(&path).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_accounts_own_reason_decides_what_the_person_reads() {
        let because = |code: Value| {
            ended(Some(&serde_json::json!({
                "reason": "ended", "cloud_code": code, "http_status": 409})))
        };
        assert!(matches!(
            because("enroll_limit".into()),
            PairError::TooManyDevices
        ));
        assert!(matches!(
            because("pending_limit".into()),
            PairError::TooManyWaiting(None)
        ));
        assert_eq!(
            TerminalRefusal::from_error(&because("account_deleted".into())),
            Some(TerminalRefusal::Deleted)
        );
        for code in [Value::Null, "made_up_later".into()] {
            assert!(matches!(because(code), PairError::SignInNotTaken(_)));
        }
        for over in [None, Some(serde_json::json!({"reason": "ended"}))] {
            assert!(matches!(ended(over.as_ref()), PairError::RequestOver));
        }
    }
}
