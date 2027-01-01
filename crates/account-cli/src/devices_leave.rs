//! `ck account devices leave`: takes this computer out of its account, with its account key and
//! its Connected Devices.
//!
//! The account service is asked first, because only it knows whether another device could still
//! approve a new one, and because nothing should be half done if it can't be reached. Connected
//! Devices goes first after that: it asks the person. The account key follows without another
//! question.
//!
//! Once Connected Devices is out, nothing shows any more that the person has said yes: a computer
//! that never had it looks the same. A small file beside `machine.json` remembers that, so that a
//! second call can finish what the first one began.
//!
//! A computer that was added with a code can still wait for its time, and has no account key then.
//! Leaving withdraws its request instead (`new_computer/leaving.rs`).

use std::{io, path::PathBuf};

use cortexkit_causes::Group;
use cortexkit_cli_output::{errln, write_all};
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use crate::{
    approval::{ApprovalError, Principal, RemovalAction},
    callosum_step::{self, CtrlC, StepFailure, PERSON_TIME},
    client::{AccountClient, ClientError, Pause},
    connected_devices::{ConnectedDevices, StepError},
    deletion::{TerminalRefusal, ACCOUNT_DELETED, DELETION_PENDING},
    device_transcript::RemovalChallenge,
    devices::{describe, DevicesError, LiveTerminal, Session, Terminal, LAST_APPROVER_WARNING},
    display,
    enrollment_state::{self, TransitionLock},
    join_enroll::{self, State},
    line_causes::{self, Fact},
    login_finish::QuietTerminal,
    machine::{self, Error as MachineError, Machine, Paths},
    machine_cause::MachineCause,
    new_computer::{
        leaving::{self, ScannedCode},
        Refusal as CodeRefusal,
    },
    secret_file::{
        default_jwt_path, read_state, state_json, with_state_file, write_secret_atomic,
        MAX_STATE_BYTES,
    },
    terminal_echo,
};

const UNKNOWN_STEP: &[&str] = &["ck-callosum: unknown join step 'leave'"];
const ASKS_ONCE: &str = "Connected Devices now asks you to verify it's you, once: in its own window, or here in this terminal.\n";
const HOW_FAR_UNKNOWN: &str = "It isn't known how far this came. Run `ck account devices leave` again: it goes on from there.";
const NOTHING_CHANGED: &str = "Nothing was changed. This computer is still in your account.";

/// Why the command ended without `done`.
struct Refused {
    code: &'static str,
    message: String,
    exit: i32,
    retry_after_s: Option<u64>,
    cause: Option<Fact>,
}

impl Refused {
    fn new(code: &'static str, exit: i32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            exit,
            retry_after_s: None,
            cause: None,
        }
    }

    fn unavailable() -> Self {
        Self {
            cause: Some(("connected_devices_unavailable", Group::WAIT, None)),
            ..Self::new(
                "connected_devices_unavailable",
                4,
                "Connected Devices isn't available right now, so this computer isn't out of your account yet. Try again in a minute.",
            )
        }
    }

    /// The account service wants a pause, and Connected Devices passed that on. `key_gone`: the
    /// other half of this computer has left already.
    fn too_many_tries(refusal: &callosum_step::Refusal, key_gone: bool) -> Option<Self> {
        if !refusal.too_many_tries() {
            return None;
        }
        let refused = if key_gone {
            Self::new("leave_incomplete", 1, "This computer is out of your account, but its Connected Devices isn't yet, because there were too many tries.")
        } else {
            Self {
                cause: Self::unavailable().cause,
                ..Self::new(
                    "connected_devices_unavailable",
                    4,
                    "There were too many tries, so this computer isn't out of your account yet.",
                )
            }
        };
        let seconds = refusal.retry_after_s();
        let later = if seconds.is_none() {
            " Try again later."
        } else {
            ""
        };
        Some(Self {
            message: format!("{}{later}", refused.message),
            retry_after_s: seconds,
            ..refused
        })
    }

    fn waits() -> Self {
        Self {
            cause: Some(("already_waiting", Group::WAIT, None)),
            ..Self::new(
                "already_waiting",
                3,
                "This computer still waits to join your account. To withdraw that, run `ck account devices cancel`.",
            )
        }
    }

    fn not_in_account() -> Self {
        Self::new("not_in_account", 3, "This computer isn't in an account.")
    }

    fn not_confirmed(unchanged: &str) -> Self {
        Self::new(
            "not_confirmed",
            3,
            format!("It wasn't confirmed. {unchanged}"),
        )
    }

    fn busy() -> Self {
        Self {
            cause: Some(("enrollment_busy", Group::WAIT, None)),
            ..Self::new(
                "enrollment_busy",
                1,
                "This computer is being added or signed in right now. Nothing was changed. Finish that or close it, then try again.",
            )
        }
    }

    /// The person has said yes, but the request of the code isn't withdrawn yet.
    fn code_is_left() -> Self {
        Self::new("leave_incomplete", 1, CodeRefusal::StillLeaving.to_string())
    }
}

enum Stop {
    Output(io::Error),
    Refused(Refused),
}

impl From<Refused> for Stop {
    fn from(refused: Refused) -> Self {
        Self::Refused(refused)
    }
}

impl From<MachineError> for Stop {
    fn from(error: MachineError) -> Self {
        DevicesError::Machine(error).into()
    }
}

/// For what goes wrong with a saved code before the person was asked.
impl From<CodeRefusal> for Stop {
    fn from(error: CodeRefusal) -> Self {
        match error {
            CodeRefusal::Machine(error) => DevicesError::Machine(error).into(),
            CodeRefusal::Service(error) => DevicesError::Client(error).into(),
            CodeRefusal::Unfinished => Refused::busy().into(),
            error => Refused::new(error.code(), error.exit_code(), error.to_string()).into(),
        }
    }
}

impl From<DevicesError> for Stop {
    fn from(error: DevicesError) -> Self {
        let error = match error {
            DevicesError::Output(error) => return Self::Output(error),
            error => error,
        };
        if let Some(terminal) = TerminalRefusal::from_error(&error) {
            let (code, group) = match terminal {
                TerminalRefusal::Deleted => (ACCOUNT_DELETED, Group::SIGN_IN),
                TerminalRefusal::Pending => (DELETION_PENDING, Group::WAIT),
            };
            return Self::Refused(Refused {
                cause: Some((code, group, None)),
                ..Refused::new(code, terminal.exit_code(), terminal.to_string())
            });
        }
        let machine = match &error {
            DevicesError::Machine(error)
            | DevicesError::Approval(ApprovalError::Machine(error)) => Some(error),
            _ => None,
        };
        let client = client_error(&error);
        let code = match (client, machine) {
            (Some(ClientError::Transport(_)), _) => "transport_error",
            (
                Some(
                    ClientError::Api { .. }
                    | ClientError::RateLimited(_)
                    | ClientError::EnrollmentCooldown(_),
                ),
                _,
            ) => "service_refused",
            (Some(ClientError::MalformedResponse(_)), _) => "malformed_response",
            (Some(ClientError::ResponseTooLarge), _) => "response_too_large",
            (
                _,
                Some(
                    MachineError::Vault
                    | MachineError::VaultLocked
                    | MachineError::VaultKeyGone
                    | MachineError::Helper(_)
                    | MachineError::VaultProcess(_),
                ),
            ) => "vault_error",
            (_, Some(MachineError::State(_) | MachineError::Io(_))) => "state_error",
            _ if matches!(error, DevicesError::State(_)) => "state_error",
            _ if matches!(
                error,
                DevicesError::Approval(ApprovalError::Invalid | ApprovalError::Transcript(_))
            ) =>
            {
                "invalid_machine_response"
            }
            _ => "leave_failed",
        };
        let cause = match (client, machine) {
            (Some(error), _) => MachineCause::from_client(error),
            (_, Some(error)) => MachineCause::from_machine(error),
            _ => None,
        };
        let retry_after_s = match client {
            Some(ClientError::RateLimited(seconds) | ClientError::EnrollmentCooldown(seconds)) => {
                *seconds
            }
            _ => Pause::from_error(&error).map(|pause| pause.0),
        };
        let message = describe(&error).unwrap_or_else(|| error.to_string());
        Self::Refused(Refused {
            retry_after_s,
            cause: cause.map(MachineCause::fact),
            ..Refused::new(code, 1, message)
        })
    }
}

fn client_error(error: &DevicesError) -> Option<&ClientError> {
    match error {
        DevicesError::Client(error)
        | DevicesError::Machine(MachineError::Client(error))
        | DevicesError::Approval(
            ApprovalError::Client(error) | ApprovalError::Machine(MachineError::Client(error)),
        ) => Some(error),
        _ => None,
    }
}

pub async fn run(base_url: &str, json: bool) -> Result<i32, DevicesError> {
    if !json && !LiveTerminal.interactive() {
        return Err(DevicesError::NeedsTerminal);
    }
    let result = async {
        let client = AccountClient::new(base_url).map_err(DevicesError::from)?;
        leave(&client, json).await
    }
    .await;
    let refused = match result {
        Ok(account) => {
            if json {
                line(&json!({ "event": "done", "left": account }))?;
            } else {
                show("This computer is out of your account.\nSign-ins and keys that were copied to your other computers stay there.\n")?;
            }
            return Ok(0);
        }
        Err(Stop::Output(error)) => return Err(DevicesError::Output(error)),
        Err(Stop::Refused(refused)) => refused,
    };
    if json {
        let mut event = json!({
            "event": "refused",
            "code": refused.code,
            "message": display::text(&refused.message, 512),
        });
        if let Some(seconds) = refused.retry_after_s {
            event["retry_after_s"] = seconds.into();
        }
        line_causes::add(&mut event, refused.cause);
        line(&event)?;
    } else {
        errln!("ck account: {}", refused.message);
        if let Some(seconds) = refused.retry_after_s {
            errln!("ck account: {}", Pause(seconds));
        }
    }
    Ok(refused.exit)
}

fn show(text: &str) -> Result<(), DevicesError> {
    write_all(text.as_bytes()).map_err(DevicesError::Output)
}

fn line(event: &Value) -> Result<(), DevicesError> {
    show(&format!("{event}\n"))
}

/// The person has confirmed that this computer leaves, or is being asked.
#[derive(Deserialize, Serialize)]
struct Leaving {
    account: String,
    key_id: Option<String>,
}

impl Leaving {
    fn path() -> Result<PathBuf, DevicesError> {
        Ok(default_jwt_path()?.with_file_name("leaving.json"))
    }

    /// Counts only for the account key that it was written for. A file that can't be read
    /// counts as none: then the person is asked again.
    fn load(key_id: Option<&str>) -> Option<Self> {
        let read = |file: std::fs::File| -> Result<Self, MachineError> {
            let bytes = read_state(&file, MAX_STATE_BYTES)?;
            serde_json::from_slice(&bytes).map_err(|_| MachineError::Invalid)
        };
        with_state_file(&Self::path().ok()?, read)
            .ok()
            .filter(|saved| {
                saved.key_id.as_deref() == key_id && machine::ulid(&saved.account).is_ok()
            })
    }

    fn save(&self) -> Result<(), DevicesError> {
        let bytes = state_json(self).map_err(MachineError::Io)?;
        Ok(write_secret_atomic(&Self::path()?, &bytes)?)
    }

    fn forget() {
        if let Ok(path) = Self::path() {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// This computer's account key.
enum Key {
    None,
    /// The account service doesn't take it any more.
    Gone(Machine),
    /// It still has to be approved.
    Waits,
    Works(Box<WorkingKey>),
}

struct WorkingKey {
    session: Session,
    principal: Principal,
    challenge: RemovalChallenge,
    last_approver: bool,
}

impl Key {
    async fn read(client: &AccountClient) -> Result<Self, DevicesError> {
        let machine = match Machine::load(&machine::state_path()?) {
            Ok(machine) => machine,
            Err(MachineError::NotEnrolled) => return Ok(Self::None),
            Err(error) => return Err(error.into()),
        };
        if machine.key_id.is_none() {
            let waits = enrollment_state::load(&enrollment_state::path()?)?
                .is_some_and(|pending| enrollment_state::belongs_to(&pending, &machine));
            return Ok(if waits { Self::Waits } else { Self::None });
        }
        let session = Session::load()?;
        let jwt = match session
            .machine
            .exchange(client, &session.signer, machine::ACCOUNT_AUD)
            .await
        {
            Ok(jwt) => jwt,
            Err(error) if machine::key_was_removed(&error) => return Ok(Self::Gone(machine)),
            Err(error) if machine::key_waits(&error) => return Ok(Self::Waits),
            Err(error) => return Err(error.into()),
        };
        let principal = Principal {
            machine: session.machine.clone(),
            jwt,
        };
        match principal.self_removal_challenge(client).await {
            Ok((challenge, last_approver)) => Ok(Self::Works(Box::new(WorkingKey {
                session,
                principal,
                challenge,
                last_approver,
            }))),
            Err(error) => {
                let error = DevicesError::from(error);
                if is_gone(&error) {
                    Ok(Self::Gone(machine))
                } else {
                    Err(error)
                }
            }
        }
    }

    fn machine(&self) -> Option<&Machine> {
        match self {
            Self::Works(key) => Some(&key.session.machine),
            Self::Gone(machine) => Some(machine),
            Self::None | Self::Waits => None,
        }
    }
}

/// Whether the account service refused because the key is out of the account already.
fn is_gone(error: &DevicesError) -> bool {
    match client_error(error) {
        Some(ClientError::Api { status, code, .. }) => machine::refusal_ends_key(*status, code),
        Some(ClientError::Terminal(terminal)) => *terminal == TerminalRefusal::Deleted,
        _ => false,
    }
}

impl WorkingKey {
    async fn sign_removal(&self, client: &AccountClient) -> Result<(), DevicesError> {
        let signed = self
            .principal
            .sign_removal(
                client,
                &self.session.signer,
                RemovalAction::Authorize,
                &self.challenge,
                true,
            )
            .await
            .map_err(DevicesError::from);
        match signed {
            Ok(removal) if matches!(removal.state.as_str(), "retiring" | "removed") => Ok(()),
            Ok(_) => Err(DevicesError::OperationUnconfirmed),
            Err(error) if is_gone(&error) => Ok(()),
            Err(error) => Err(error),
        }
    }

    /// Takes the key out, without a question. The challenge can have run out while the person
    /// was asked, and an answer can get lost, so this looks once more and tries again then. A
    /// service that asks to wait isn't asked again.
    async fn remove(&self, client: &AccountClient) -> Result<(), DevicesError> {
        let Err(error) = self.sign_removal(client).await else {
            return Ok(());
        };
        let has_to_wait = match client_error(&error) {
            Some(ClientError::Api { status, .. }) => {
                *status == StatusCode::TOO_MANY_REQUESTS || status.is_server_error()
            }
            Some(ClientError::RateLimited(_) | ClientError::Terminal(_)) => true,
            _ => false,
        };
        if has_to_wait {
            return Err(error);
        }
        match Key::read(client).await? {
            Key::Works(again) => again.sign_removal(client).await,
            Key::Gone(_) => Ok(()),
            Key::None | Key::Waits => Err(error),
        }
    }
}

/// Where Connected Devices stands.
#[derive(Clone, PartialEq)]
enum Connected {
    In(Option<String>),
    /// It waits to join. It may count as in the account already, which only `join leave` knows.
    Waits,
    Out,
}

impl Connected {
    fn read() -> Result<Self, Stop> {
        match join_enroll::ask(&ConnectedDevices::default()) {
            Ok(State::Joined { account, .. }) => Ok(Self::In(account)),
            Ok(State::Waits { .. } | State::PersonsOwn) => Ok(Self::Waits),
            Ok(State::Nothing | State::Over { .. }) => Ok(Self::Out),
            Err(StepError::Terminal(terminal)) => {
                Err(DevicesError::Client(ClientError::Terminal(terminal)).into())
            }
            Err(StepError::Unavailable { .. }) => Err(Refused::unavailable().into()),
            Err(error) => Err(Refused::new(
                "connected_devices_refused",
                3,
                format!("{error}. {NOTHING_CHANGED}"),
            )
            .into()),
        }
    }
}

/// Returns the account that this computer has left, if anything names it.
async fn leave(client: &AccountClient, json: bool) -> Result<Option<String>, Stop> {
    let paths = Paths {
        machine: machine::state_path()?,
        enrollment: enrollment_state::path()?,
    };
    // Held from before the question. Otherwise the vault's `login --finish` could join this
    // computer between the person's yes and the withdrawal, or hand the join to Connected Devices
    // again after it has left. Only that run has to wait for the answer, and it's about the very
    // computer that the person is asked about: after a no, the vault starts it again by itself.
    let _transition = match TransitionLock::acquire(&paths.enrollment) {
        Err(MachineError::EnrollmentBusy) => return Err(Refused::busy().into()),
        lock => lock?,
    };
    let mut code = ScannedCode::load(client, &paths)?;
    if let Some(joining) = &code {
        if joining.is_joining()? {
            let finished = leaving::finish_join(client, &paths, &QuietTerminal).await;
            code = ScannedCode::load(client, &paths)?;
            // Without a saved run the join can't go on any more, and the rest of this function
            // takes out what is there. Otherwise the next try can still finish it.
            if code.is_some() {
                finished?;
            }
        }
    }
    if let Some(code) = code.as_mut().filter(|code| !code.is_in_account()) {
        return withdraw_code(code, json).await;
    }
    let key = Key::read(client).await?;
    if matches!(key, Key::Waits) {
        return Err(Refused::waits().into());
    }
    let connected = Connected::read()?;
    let key_id = key.machine().and_then(|machine| machine.key_id.clone());
    let begun = Leaving::load(key_id.as_deref());
    let own_account = key.machine().map(|machine| machine.account.clone());
    let last_approver = matches!(&key, Key::Works(key) if key.last_approver);

    if connected == Connected::Out && !matches!(key, Key::Works(_)) {
        return match begun {
            // Only the answer to the first call got lost.
            Some(begun) => {
                end_code(code.as_ref()).await?;
                Leaving::forget();
                Ok(Some(begun.account))
            }
            None => Err(Refused::not_in_account().into()),
        };
    }

    if !json {
        let mut before = what_happens(own_account.as_deref(), &key, &connected, begun.is_some());
        if last_approver {
            before.push_str(LAST_APPROVER_WARNING);
        }
        if connected != Connected::Out {
            before.push_str(ASKS_ONCE);
        }
        show(&before)?;
    }

    let remember = |account: Option<String>| -> Result<(), Stop> {
        // An account that Connected Devices doesn't name yet is known once it has left.
        let Some(account) = account else {
            return Ok(());
        };
        Ok(Leaving {
            account,
            key_id: key_id.clone(),
        }
        .save()?)
    };
    let mut left = None;
    let mut half_is_out = begun.is_some();
    if connected == Connected::Out {
        if begun.is_none() {
            confirm_key_only(json, last_approver, NOTHING_CHANGED)?;
            remember(own_account.clone())?;
        }
    } else {
        if json {
            let mut confirm = json!({ "event": "confirm" });
            if last_approver {
                confirm["last_approver"] = true.into();
            }
            line(&confirm)?;
        }
        let of_connected = match &connected {
            Connected::In(account) => account.clone(),
            _ => None,
        };
        remember(own_account.clone().or(of_connected.clone()))?;
        left = take_out_connected_devices(&connected, &key, json)
            .await?
            .or(of_connected);
        half_is_out = true;
    }
    // The next `--new` starts with a code, also if the account key can't go yet.
    leaving::forget_page()?;
    if let Some(code) = &mut code {
        code.leave()?;
    }

    if let Key::Works(key) = &key {
        if let Err(error) = key.remove(client).await {
            let refused = match Stop::from(error) {
                Stop::Refused(refused) => refused,
                output => return Err(output),
            };
            if !half_is_out {
                return Err(refused.into());
            }
            return Err(Refused {
                retry_after_s: refused.retry_after_s,
                ..Refused::new(
                    "leave_incomplete",
                    1,
                    "Connected Devices on this computer is out of your account, but its account key isn't yet. Try again to finish it.",
                )
            }
            .into());
        }
    }
    end_code(code.as_ref()).await?;
    Leaving::forget();
    Ok(left.or(own_account))
}

/// Ends what is saved of a code that was only for the connections of this computer.
async fn end_code(code: Option<&ScannedCode<'_>>) -> Result<(), Stop> {
    leaving::forget_page()?;
    match code {
        Some(code) => code.end().await.map_err(|_| Refused::code_is_left().into()),
        None => Ok(()),
    }
}

/// Leaves with a computer that was allowed with a code, or still can be, and hasn't joined yet.
async fn withdraw_code(code: &mut ScannedCode<'_>, json: bool) -> Result<Option<String>, Stop> {
    let account = code.account().to_owned();
    if !code.has_a_yes() {
        if json {
            line(&json!({ "event": "confirm" }))?;
        } else {
            show(&format!(
                "{} account {}. This takes that back.\n{ASKS_ONCE}",
                if code.is_approved() {
                    "This computer waits until it can be used in"
                } else {
                    "Another device can still let this computer into"
                },
                display::text(&account, 64),
            ))?;
        }
        ask_about_code(code, json).await?;
        code.leave()?;
    }
    if code.end().await.is_err() {
        // `login --finish` can withdraw it before the next call, which then finds only this.
        let machine = Machine::load(&machine::state_path()?).ok();
        Leaving {
            account,
            key_id: machine.and_then(|machine| machine.key_id),
        }
        .save()?;
        return Err(Refused::code_is_left().into());
    }
    Leaving::forget();
    Ok(Some(account))
}

/// Returns only after a yes. Connected Devices asks and drops its approval. If it has none, nobody
/// was asked: then a terminal is asked here, and an app goes on, because taking back its own request
/// takes nothing away from a computer.
async fn ask_about_code(code: &ScannedCode<'_>, json: bool) -> Result<(), Stop> {
    let unchanged = if code.is_approved() {
        NOTHING_CHANGED
    } else {
        "Nothing was changed."
    };
    let failure = match leave_step(json).await? {
        Ok(_) => return Ok(()),
        Err(failure) => failure,
    };
    match failure {
        StepFailure::Refused(refusal) if refusal.reason() == "not_in_account" => {
            confirm_key_only(json, false, unchanged)
        }
        StepFailure::TooOld | StepFailure::Refused(_) => {
            Err(step_refused(&failure, unchanged).into())
        }
        StepFailure::Unavailable(Some(refusal)) => {
            let refused = Refused::too_many_tries(&refusal, false);
            Err(refused.unwrap_or_else(Refused::unavailable).into())
        }
        // Nobody knows how far it came, so look.
        StepFailure::Interrupted | StepFailure::Unavailable(None) | StepFailure::Unreadable => {
            let gone = code.approval_is_gone().await;
            if matches!(failure, StepFailure::Interrupted) && !json {
                errln!("\n{}", if gone { HOW_FAR_UNKNOWN } else { unchanged });
                terminal_echo::end_by_interrupt();
            }
            if gone {
                Ok(())
            } else {
                Err(Refused::unavailable().into())
            }
        }
    }
}

/// One sentence about what leaves, and which account.
fn what_happens(
    own_account: Option<&str>,
    key: &Key,
    connected: &Connected,
    begun: bool,
) -> String {
    let account = |id: Option<&str>| match id {
        Some(id) => format!("account {}", display::text(id, 64)),
        None => "your account".to_owned(),
    };
    let of_connected = match connected {
        Connected::In(account) => account.as_deref(),
        _ => None,
    };
    let text = match (matches!(key, Key::Works(_)), connected) {
        (true, Connected::Out) if begun => format!(
            "Connected Devices is out of {} already. This takes out this computer's account key, too.",
            account(own_account)
        ),
        (true, Connected::Out) => format!(
            "This takes this computer's account key out of {}. Connected Devices isn't in an account here.",
            account(own_account)
        ),
        (true, _) if of_connected.is_some() && of_connected != own_account => format!(
            "This computer's account key is in {}, and its Connected Devices in {}. This takes out both, with every connection to your other computers.",
            account(own_account),
            account(of_connected)
        ),
        (true, _) => format!(
            "This takes this computer out of {}: its account key and Connected Devices, with every connection to your other computers.",
            account(own_account)
        ),
        (false, _) => format!(
            "This takes Connected Devices on this computer out of {}, with every connection to your other computers.{}",
            account(of_connected),
            if matches!(key, Key::Gone(_)) {
                " Its account key is out already."
            } else {
                ""
            }
        ),
    };
    format!("{text}\n")
}

/// Only Connected Devices can check that it's the person. Without it, a terminal is asked here,
/// and an app goes on as a script does with `devices remove this-computer`.
fn confirm_key_only(json: bool, last_approver: bool, unchanged: &str) -> Result<(), Stop> {
    if json {
        return if last_approver {
            Err(Refused::new(
                "needs_terminal",
                1,
                "None of your other devices could approve a new one after this. To confirm that, run `ck account devices leave` in a terminal. Nothing was changed.",
            )
            .into())
        } else {
            Ok(())
        };
    }
    let answer = LiveTerminal.prompt("Take this computer out of your account? [y/N] ")?;
    if matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
        Ok(())
    } else {
        Err(Refused::not_confirmed(unchanged).into())
    }
}

/// Connected Devices asks the person, and leaves after a yes.
async fn leave_step(json: bool) -> Result<Result<Map<String, Value>, StepFailure>, DevicesError> {
    // Afterwards Ctrl-C ends the program as usual: the next call goes on from there.
    let mut ctrl_c = if json {
        None
    } else {
        Some(CtrlC::take_over().map_err(DevicesError::Output)?)
    };
    Ok(callosum_step::run(
        ["join", "leave"],
        &json!({}),
        PERSON_TIME,
        UNKNOWN_STEP,
        ctrl_c.as_mut(),
    )
    .await)
}

/// The sentence for a step that did nothing.
fn step_refused(failure: &StepFailure, unchanged: &str) -> Refused {
    let refusal = match failure {
        StepFailure::Refused(refusal) => refusal,
        _ => {
            return Refused::new(
                "connected_devices_unsupported",
                3,
                format!("Connected Devices on this computer can't do this yet. Run `ck upgrade`. {unchanged}"),
            )
        }
    };
    match refusal.reason() {
        "not_confirmed" | "fed_operator_confirmation_refused" => Refused::not_confirmed(unchanged),
        _ => Refused::new(
            "connected_devices_refused",
            3,
            format!(
                "Connected Devices didn't take this computer out. {}{unchanged}",
                refusal
                    .message()
                    .map(|text| format!("{text} "))
                    .unwrap_or_default()
            ),
        ),
    }
}

/// Connected Devices asks the person and leaves. Returns the account that it was in.
async fn take_out_connected_devices(
    connected: &Connected,
    key: &Key,
    json: bool,
) -> Result<Option<String>, Stop> {
    let failure = match leave_step(json).await? {
        Ok(reply) => {
            return Ok(reply
                .get("left")
                .and_then(Value::as_str)
                .filter(|account| machine::ulid(account).is_ok())
                .map(str::to_owned))
        }
        Err(failure) => failure,
    };
    let refused = match &failure {
        StepFailure::Refused(refusal) if refusal.reason() == "not_in_account" => {
            // Otherwise it left in another way since the look at it.
            if *connected != Connected::Waits {
                return Ok(None);
            }
            Refused::waits()
        }
        StepFailure::TooOld | StepFailure::Refused(_) => step_refused(&failure, NOTHING_CHANGED),
        StepFailure::Unavailable(Some(refusal)) => return Err(unfinished(key, Some(refusal))),
        // Nobody knows how far it came, so look.
        StepFailure::Interrupted | StepFailure::Unavailable(None) | StepFailure::Unreadable => {
            let now = Connected::read();
            if matches!(failure, StepFailure::Interrupted) && !json {
                let text = if matches!(&now, Ok(Connected::In(_))) {
                    Leaving::forget();
                    NOTHING_CHANGED
                } else {
                    HOW_FAR_UNKNOWN
                };
                errln!("\n{text}");
                terminal_echo::end_by_interrupt();
            }
            return match now {
                Ok(Connected::Out) => Ok(None),
                _ => Err(unfinished(key, None)),
            };
        }
    };
    Leaving::forget();
    Err(refused.into())
}

/// Connected Devices didn't get to an end. It may have the person's yes already, so what the
/// file remembers stays.
fn unfinished(key: &Key, refusal: Option<&callosum_step::Refusal>) -> Stop {
    let gone = matches!(key, Key::Gone(_));
    if let Some(refused) = refusal.and_then(|refusal| Refused::too_many_tries(refusal, gone)) {
        return refused.into();
    }
    if gone {
        Refused::new(
            "leave_incomplete",
            1,
            "This computer is out of your account, but its Connected Devices isn't yet. Try again to finish it.",
        )
    } else {
        Refused::unavailable()
    }
    .into()
}
