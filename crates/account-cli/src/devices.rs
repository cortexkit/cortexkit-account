//! `ck account devices` and `ck account link cancel`: what a person reads and confirms
//! before this computer signs an approve, cancel, removal or merge veto.
//!
//! This layer holds the human-facing rules. An approval needs the exact enrollment id
//! and a matching 12-digit code. `devices approve` asks the person to retype it; `login --pair`
//! takes it from this computer's saved Connected Devices request. Both refuse a fresh challenge
//! if an immutable field changed.
//! Removing another device uses the account's advertised removal flow. Neither
//! flow can fall back to the other once sign-in starts.

use std::{
    cell::Cell,
    io::{self, Write},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

use cortexkit_causes::Group;
use cortexkit_cli_output::{write_all, Report as OutputReport};
use serde_json::json;

use crate::{
    approval::{
        refusal_next_step, Action, ApprovalError, DeleteReply, Enrollment, EnrollmentStatus,
        OperationContext, OtherRemovalConfirmation, OtherRemovalError, OtherRemovalRefusal,
        Principal, RemovalAction, RemovalImpact, VerifiedOtherRemoval,
        ENROLLMENT_TOKEN_LIFETIME_MS,
    },
    client::{
        AccountClient, ClientError, Pause, RemovalEntry, RemovalScope, ReplyHeader, UNKNOWN_REASON,
    },
    connected_devices::{ConnectedDevices, DeviceNames, JoinSteps, StepError},
    deletion::TerminalRefusal,
    device_list::{self, Report, Words},
    device_scalar::{validate_ulid, RETRY_SECONDS},
    device_transcript::{
        ActionChallenge, ApprovalComparisonCode, MergeChallenge, RemovalChallenge,
    },
    display, enrollment_state,
    flow::{self, LoginMethod},
    join_enroll, line_causes, login_choice,
    machine::{self, Error as MachineError, Machine},
    machine_cause::MachineCause,
    machine_signer::{MachineSigner, StepUpSigner, VaultSigner},
    notice::{
        by_itself_lines, local_time, platform_label, signin_label, EnrollmentView, InboxNotice,
        MergeView, NoticeView, RemovalView,
    },
    pair_login, relay,
    removal_checklist::{self, Check, Checklist},
    status::{self, AccountRead, ComputerNames, MachineKey, COMPUTER_NAME_CHARS},
    terminal_echo,
};

macro_rules! removal_reportln {
    ($($arg:tt)*) => {{
        let mut report = OutputReport::new(io::stdout().lock());
        let _ = writeln!(report, $($arg)*).and_then(|()| report.flush());
    }};
}

/// The terminal side of one command: prompts, the clock and the waits between polls.
/// Tests drive a deterministic implementation, a person gets the real one.
pub trait Terminal {
    fn prompt(&self, label: &str) -> Result<String, DevicesError>;
    /// The current time in Unix milliseconds.
    fn now_ms(&self) -> u64;
    /// Shows finished text that ends with a line break.
    fn show(&self, text: &str) {
        print!("{text}");
    }
    /// Delivers list text. Receipts and pages that acknowledge notices must arrive in full.
    fn show_list(&self, text: &str, required: bool) -> io::Result<()> {
        if required {
            return write_all(text.as_bytes());
        }
        let mut report = OutputReport::new(io::stdout().lock());
        report.write_all(text.as_bytes())?;
        report.flush()
    }
    /// Delivers instructions when this terminal cannot ask a required question.
    fn show_required_error(&self, text: &str) -> io::Result<()> {
        let mut output = io::stderr().lock();
        output.write_all(text.as_bytes())?;
        output.flush()
    }
    /// Waits without holding a lock on the terminal.
    fn wait(&self, seconds: u64) -> impl std::future::Future<Output = ()>;
    /// Whether a person can read a question here and answer it. A question that goes to a file
    /// would be answered by whatever the person types next.
    fn interactive(&self) -> bool {
        login_choice::interactive(false)
    }
    fn sleep_before_poll(&self, seconds: u64) -> u64 {
        seconds
    }
    fn sleep_after_error(&self, seconds: u64) -> u64 {
        seconds
    }
    fn enrollment_progress(
        &self,
        progress: machine::EnrollmentProgress<'_>,
    ) -> Result<(), machine::Error> {
        use machine::EnrollmentProgress;
        match progress {
            EnrollmentProgress::Pending(view) => print_pending(view, self.now_ms()),
            EnrollmentProgress::Waiting => {}
            EnrollmentProgress::Notice(line) => println!("{line}"),
            EnrollmentProgress::NoAnswer(cause) => println!("{}", no_answer_text(cause)),
            EnrollmentProgress::Approved { pair } => {
                println!();
                if pair {
                    println!("This computer was approved and is on your account now.");
                } else {
                    println!("This computer was approved and is now enrolled.");
                }
            }
        }
        Ok(())
    }
}

/// The request stays as it is while nothing is known about it, so a person who waits for the
/// approval has nothing to do.
fn no_answer_text(cause: &ClientError) -> String {
    match cause {
        ClientError::Transport(error) => {
            let reason = crate::client::certificate_fault_text(error)
                .or_else(|| crate::client::proxy_fault_text(error).map(str::to_owned))
                .map(|text| format!(" {text}"))
                .unwrap_or_default();
            format!("There is no connection to CortexKit right now.{reason} Your request is safe, and this goes on by itself as soon as there is a connection.")
        }
        _ => "Your account can't be used right now. Your request is safe, and this goes on by itself as soon as the account works again.".into(),
    }
}

pub struct LiveTerminal;

impl Terminal for LiveTerminal {
    fn prompt(&self, label: &str) -> Result<String, DevicesError> {
        flow::prompt(label).map_err(DevicesError::Flow)
    }

    fn now_ms(&self) -> u64 {
        machine::now_ms()
    }

    async fn wait(&self, seconds: u64) {
        // A terminal replay can check the requested delay instead of sleeping through it.
        #[cfg(feature = "test-seam")]
        if record_test_wait(seconds) {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_secs(seconds)).await;
    }
}

#[cfg(feature = "test-seam")]
pub(crate) fn record_test_wait(seconds: u64) -> bool {
    use std::io::Write;
    let Some(path) = std::env::var_os("CK_ACCOUNT_TEST_WAIT_LOG") else {
        return false;
    };
    let mut log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .expect("the wait log opens");
    writeln!(log, "{seconds}").expect("the wait log is written");
    true
}

#[derive(Debug, thiserror::Error)]
pub enum DevicesError {
    #[error("The output could not be written: {0}")]
    Output(#[source] io::Error),
    #[error(transparent)]
    Approval(#[from] ApprovalError),
    #[error(transparent)]
    Client(#[from] ClientError),
    #[error(transparent)]
    Machine(#[from] MachineError),
    #[error(transparent)]
    Flow(#[from] flow::FlowError),
    #[error(transparent)]
    State(#[from] crate::secret_file::SecretFileError),
    #[error("{0}")]
    Usage(String),
    #[error("{OPERATION_UNCONFIRMED}")]
    OperationUnconfirmed,
    #[error("{0}")]
    Pending(String),
    #[error("{0} Nothing was removed.")]
    RemovalStopped(#[source] Box<DevicesError>),
    #[error("{0}")]
    SignedRemoval(#[source] OtherRemovalError),
    #[error("{message}")]
    RemovalRefused {
        message: String,
        #[source]
        refusal: ClientError,
    },
    #[error("{message}")]
    RemovalUncertain {
        message: String,
        #[source]
        terminal: Option<TerminalRefusal>,
    },
    /// A name that wasn't looked up says nothing about whether the computer exists.
    #[error("The computer was not looked up, because the list of your computers can't be read now ({0}). Nothing was removed. Try again.")]
    NotLookedUp(#[source] ClientError),
    #[error("This command asks a question. Run it in a terminal, and don't send its output to a file or to another program.")]
    NeedsTerminal,
    #[error("{computer} is this very computer{}. Nothing was removed. To remove this computer from your account, run `ck account devices remove this-computer`.", if *.last { ", and the last one in your account" } else { "" })]
    NameIsThisComputer { computer: String, last: bool },
    #[error("refusing to approve: the retyped code does not match the code this computer computed for that request")]
    CodeMismatch,
    #[error("this computer is waiting for approval and has not been collected yet")]
    NotCollected,
}

/// The refusal mapped to a plain next step, so an operator never has to read a code.
/// The sentence a `device_pending` refusal gets. Any other refusal returns `None`.
pub fn pending_notice(error: &DevicesError) -> Option<String> {
    if let DevicesError::Pending(message) = error {
        return Some(message.clone());
    }
    let DevicesError::Approval(ApprovalError::Client(ClientError::Api { status, code, .. })) =
        error
    else {
        return None;
    };
    if *status != reqwest::StatusCode::FORBIDDEN || code != "device_pending" {
        return None;
    }
    let machine = machine::state_path()
        .ok()
        .and_then(|path| Machine::load(&path).ok());
    Some(pending_message(None, machine.as_ref()))
}

pub fn describe(error: &DevicesError) -> Option<String> {
    let refusal = match error {
        DevicesError::Approval(ApprovalError::Client(refusal)) => refusal,
        DevicesError::RemovalStopped(error) => {
            // The top-level line for a terminal refusal must keep the service's own guidance.
            return if TerminalRefusal::from_error(error.as_ref()).is_some() {
                Some("Nothing was removed.".into())
            } else {
                describe(error)
            };
        }
        DevicesError::SignedRemoval(OtherRemovalError::Refused { error, .. }) => error,
        DevicesError::RemovalUncertain {
            message,
            terminal: Some(_),
        } => {
            return Some(message.clone());
        }
        _ => return None,
    };
    let ClientError::Api { code, status, .. } = refusal else {
        return None;
    };
    let step = refusal_next_step(code)?;
    Some(format!("{step} ({code}, HTTP {})", status.as_u16()))
}

/// The account service's refusal behind `error`, if it gave one.
fn refusal_behind(error: &ApprovalError) -> Option<&ClientError> {
    match error {
        ApprovalError::Client(refusal) | ApprovalError::Machine(MachineError::Client(refusal)) => {
            Some(refusal)
        }
        _ => None,
    }
}

fn refuse(error: ClientError) -> DevicesError {
    DevicesError::Approval(ApprovalError::Client(error))
}

/// The machine this command signs with, and the loaded enrollment token if any. A
/// stored enrollment that is still pending is not a usable machine yet.
pub struct Session {
    pub machine: Machine,
    pub signer: VaultSigner,
    pub state_path: PathBuf,
    pub enrollment_path: PathBuf,
    pub pending: Option<enrollment_state::Pending>,
}

pub(crate) fn bind_vault_signer(
    machine: &Machine,
    signer: VaultSigner,
) -> Result<VaultSigner, MachineError> {
    let signer = signer.for_machine(machine.vault_key_id.as_deref())?;
    // The vault key this command signs with must be the key this computer enrolled.
    if !signer.is_key(&machine.public_key_hex)? {
        return Err(MachineError::VaultKeyGone);
    }
    Ok(signer)
}

impl Session {
    pub fn load() -> Result<Self, DevicesError> {
        Self::load_using(VaultSigner::from_env)
    }

    pub fn load_with_signer(signer: VaultSigner) -> Result<Self, DevicesError> {
        Self::load_using(|| Ok(signer))
    }

    fn load_using(
        signer: impl FnOnce() -> Result<VaultSigner, MachineError>,
    ) -> Result<Self, DevicesError> {
        let state_path = machine::state_path()?;
        let enrollment_path = enrollment_state::path()?;
        let machine = Machine::load(&state_path)?;
        let signer = bind_vault_signer(&machine, signer()?)?;
        let pending = enrollment_state::load(&enrollment_path)?;
        Ok(Self {
            machine,
            signer,
            state_path,
            enrollment_path,
            pending,
        })
    }

    fn is_pending(&self) -> bool {
        self.pending
            .as_ref()
            .is_some_and(|pending| waits_with(pending, &self.machine))
    }

    /// Like [`Self::not_enrolled`], with what the account service says about a waiting
    /// request now. A person who lost every other device comes back a day later, and then
    /// the time at which the computer joins by itself is what they need.
    pub(crate) async fn waiting(&self, client: &AccountClient) -> DevicesError {
        let Some(pending) = self.pending.as_ref().filter(|_| self.is_pending()) else {
            return self.not_enrolled();
        };
        let report = joining(
            client,
            &self.machine,
            &self.enrollment_path,
            pending.clone(),
            JoiningRead::Status {
                show_local_approval: false,
                check_pair: false,
            },
        )
        .await;
        let report = match report {
            Ok(report) => report,
            Err(error) => return error.into(),
        };
        DevicesError::Pending(report.message)
    }

    /// Why this computer can't use the account yet: it was never added, or its request
    /// still waits.
    pub fn not_enrolled(&self) -> DevicesError {
        match self.pending.as_ref().filter(|_| self.is_pending()) {
            Some(pending) if pending.pair.is_some() => MachineError::ResumePair.into(),
            Some(pending) => {
                DevicesError::Pending(pending_message(Some(pending), Some(&self.machine)))
            }
            None => MachineError::NotEnrolled.into(),
        }
    }

    /// Checks the stored enrollment once before this command's own work: collect it
    /// when it is active, clear it when it was cancelled, refresh a token that is near
    /// expiry, and otherwise say where the request stands.
    pub async fn reconcile(
        &mut self,
        client: &AccountClient,
        terminal: &impl Terminal,
    ) -> Result<Collected, DevicesError> {
        let _transition = enrollment_state::TransitionLock::acquire(&self.enrollment_path)?;
        // Login may have published a new record since Session::load. Check under
        // the ownership lock before any machine-only collect, refresh or cleanup.
        self.pending = enrollment_state::load(&self.enrollment_path)?;
        if self
            .pending
            .as_ref()
            .is_some_and(|pending| pending.pair.is_some())
        {
            return Err(self.waiting(client).await);
        }
        // A computer that already holds its machine key has nothing left to collect. The saved
        // request goes only if the key works: until then, it is what the computer waits with.
        if self.machine.key_id.is_some() {
            if let Some(pending) = self.pending.take() {
                if enrollment_state::belongs_to(&pending, &self.machine) {
                    let works = self
                        .machine
                        .exchange(client, &self.signer, machine::ACCOUNT_AUD)
                        .await;
                    if works.is_ok() {
                        enrollment_state::clear(&self.enrollment_path, &pending)?;
                    } else {
                        self.pending = Some(pending);
                    }
                }
            }
            return Ok(Collected::Nothing);
        }
        let Some(pending) = self.pending.clone() else {
            return Ok(Collected::Nothing);
        };
        if !enrollment_state::belongs_to(&pending, &self.machine) {
            // A token for a different key can never be collected with this one.
            self.pending = None;
            return Ok(Collected::Nothing);
        }
        let mut enrollment = Enrollment::from_stored(pending, self.enrollment_path.clone())
            .for_machine(&self.machine);
        let read = async {
            if enrollment
                .state
                .token_nears_expiry(ENROLLMENT_TOKEN_LIFETIME_MS, terminal.now_ms())
            {
                enrollment.refresh(client, &self.signer).await?;
            }
            enrollment.status(client).await
        }
        .await;
        // The state names a cancellation, but the renewal of the token refuses it.
        let ended = match &read {
            Ok(status) => (status.enrollment.state == "cancelled")
                .then_some(MachineError::EnrollmentCancelled),
            Err(error) => refusal_behind(error)
                .filter(|refusal| machine::refusal_ends_request(refusal, false))
                .map(machine::what_ended_request),
        };
        if let Some(ended) = ended {
            self.machine
                .drop_request(&self.enrollment_path, &enrollment)?;
            self.pending = None;
            write_all(format!("{ended}\n").as_bytes()).map_err(DevicesError::Output)?;
            return Ok(Collected::Nothing);
        }
        let status = read.map_err(DevicesError::Approval)?;
        match status.enrollment.state.as_str() {
            "active" => {
                enrollment.remember_target(&status.enrollment);
                let key_id = enrollment
                    .collect(client, &self.signer)
                    .await
                    .map_err(DevicesError::Approval)?;
                self.machine.key_id = Some(key_id.clone());
                self.machine.enrollment_jti = None;
                self.machine.save(&self.state_path)?;
                enrollment_state::clear(&self.enrollment_path, &enrollment.state)?;
                self.pending = None;
                Ok(Collected::Now)
            }
            _ => {
                self.pending = Some(enrollment.state.clone());
                Ok(Collected::StillPending {
                    enrollment: Box::new(status.enrollment),
                })
            }
        }
    }

    /// The active machine principal, or a `device_pending` refusal that carries the
    /// code the person compared during login.
    async fn principal_calling(&self, client: &AccountClient) -> Result<Principal, DevicePending> {
        if self.is_pending() {
            return Err(DevicePending {
                message: String::new(),
                error: Some(self.waiting(client).await),
            });
        }
        let machine = self.machine.clone();
        match Principal::new(client, machine, &self.signer).await {
            Ok(principal) => Ok(principal),
            Err(
                ApprovalError::Client(ClientError::Api { status, code, .. })
                | ApprovalError::Machine(MachineError::Client(ClientError::Api {
                    status, code, ..
                })),
            ) if status == reqwest::StatusCode::FORBIDDEN && code == "device_pending" => {
                Err(DevicePending {
                    message: pending_message(self.pending.as_ref(), Some(&self.machine)),
                    error: None,
                })
            }
            Err(error) => Err(DevicePending {
                message: String::new(),
                error: Some(error.into()),
            }),
        }
    }

    /// The active machine principal for a command that ends if there is none.
    async fn principal(&self, client: &AccountClient) -> Result<Principal, DevicesError> {
        self.principal_calling(client)
            .await
            .map_err(|refusal| match refusal.error {
                Some(error) => error,
                None => DevicesError::Pending(refusal.message),
            })
    }
}

/// A `device_pending` refusal carries the code the person compared during login, not a
/// generic authentication failure.
pub struct DevicePending {
    pub message: String,
    pub error: Option<DevicesError>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum JoiningState {
    Waiting,
    Approved,
    Cancelled,
    Unknown,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct Joining {
    pub state: JoiningState,
    pub account_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub by_itself_at_ms: Option<u64>,
    #[serde(skip)]
    pub(crate) message: String,
    #[serde(flatten)]
    pub(crate) refusal: Option<JoiningRefusal>,
}

impl Joining {
    pub(crate) fn message(&self) -> &str {
        self.refusal
            .as_ref()
            .map_or(&self.message, |refusal| &refusal.message)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub(crate) struct JoiningRefusal {
    causes: serde_json::Value,
    message: String,
}

pub(crate) enum JoiningRead {
    Status {
        show_local_approval: bool,
        check_pair: bool,
    },
    ReadOnly,
}

/// A view of a local request without collecting or clearing the account key. Status may
/// let Connected Devices finish its half. An expired token or a failed read cannot tell
/// us how far the service has progressed.
/// A deleted account is an error, because the request can never go on.
pub(crate) async fn joining(
    client: &AccountClient,
    machine: &Machine,
    path: &std::path::Path,
    pending: enrollment_state::Pending,
    read: JoiningRead,
) -> Result<Joining, ClientError> {
    let pair = pending.pair.is_some();
    // Each half of a pair can leave the account by itself. Once the account may have given out
    // the account key, this read alone doesn't tell which half still works.
    let key_given_out = pending
        .pair
        .as_ref()
        .is_some_and(enrollment_state::PairPending::key_given_out);
    let mut report = Joining {
        state: JoiningState::Unknown,
        account_id: machine.account.clone(),
        by_itself_at_ms: None,
        refusal: None,
        message: if key_given_out {
            "The request of this computer couldn't be checked now. A part of it may work already. Run `ck account login --pair` to see which parts work, and to finish the rest.".into()
        } else if pair {
            MachineError::ResumePair.to_string()
        } else {
            pending_message(Some(&pending), Some(machine))
        },
    };
    let over = |because: MachineError| {
        let message = if key_given_out {
            "This computer's request is over, but a part of it may still work. Run `ck account login --pair` to see what is left.".into()
        } else {
            because.to_string()
        };
        (JoiningState::Cancelled, message)
    };
    let enrollment = Enrollment::from_stored(pending, path.to_path_buf()).for_machine(machine);
    let result = match read {
        JoiningRead::Status { .. } => enrollment.status(client).await,
        JoiningRead::ReadOnly => enrollment.status_read_only(client).await,
    };
    let status = match result {
        Ok(status) => status,
        Err(ApprovalError::Client(
            deleted @ ClientError::Terminal(crate::deletion::TerminalRefusal::Deleted),
        )) => return Err(deleted),
        Err(ApprovalError::Client(refusal)) if machine::refusal_ends_request(&refusal, pair) => {
            (report.state, report.message) = over(machine::what_ended_request(&refusal));
            return Ok(report);
        }
        Err(_) => return Ok(report),
    };
    let view = status.enrollment;
    let finish = resume_command(pair);
    (report.state, report.message) = match view.state.as_str() {
        "active" => (
            JoiningState::Approved,
            match view.projection_failure.as_deref() {
                None if key_given_out => format!("This computer was approved, but hasn't finished joining yet. Run `{finish}` to finish it, or to see what is missing."),
                None => format!("This computer was added to your account. It finishes by itself in a few minutes, or at once with `{finish}`."),
                Some(failure) => format!(
                    "This computer was approved, but could not be added, because {}. {} `{finish}`.",
                    device_list::failure_reason(failure),
                    if failure == "enroll_limit" {
                        "On another computer of yours, run `ck callosum devices list`, then `ck callosum devices remove <device>` for one that you no longer use. Then run here"
                    } else {
                        "To try again, run"
                    }
                ),
            },
        ),
        "cancelled" => over(MachineError::EnrollmentCancelled),
        _ => {
            let now_ms = machine::now_ms();
            report.by_itself_at_ms = crate::notice::by_itself_at_ms(&view, now_ms);
            let mut lines =
                vec!["This computer waits for approval on another device of yours.".to_owned()];
            lines.extend(timer_lines(&view, now_ms));
            lines.push(format!("Run `{finish}` to see its code."));
            lines.push("To withdraw the request, run `ck account devices cancel`.".to_owned());
            let show_local_approval = matches!(read, JoiningRead::Status { show_local_approval: true, .. });
            let hint = (show_local_approval && !pair)
                .then(|| local_approval_line(&view))
                .flatten();
            let message = match hint {
                Some(hint) => format!("{}\n{hint}\n{}", lines[0], lines[1..].join(" ")),
                None => lines.join(" "),
            };
            (JoiningState::Waiting, message)
        }
    };
    if pair
        && matches!(
            read,
            JoiningRead::Status {
                check_pair: true,
                ..
            }
        )
        && matches!(report.state, JoiningState::Approved | JoiningState::Waiting)
    {
        report.refusal = pair_status_refusal(&view);
    }
    Ok(report)
}

// The pair probe replaces, rather than adds to, the optional machine-only approval check.
const JOIN_STATUS_HINT_TIME: Duration = Duration::from_secs(3);

fn pair_status_refusal(view: &EnrollmentView) -> Option<JoiningRefusal> {
    let refused = ConnectedDevices::until(Instant::now() + JOIN_STATUS_HINT_TIME)
        .status()
        .err()?;
    let (request, account) = refused.names();
    if request.is_some_and(|id| id != view.enrollment_id)
        || account.is_some_and(|id| id != view.account)
    {
        return None;
    }
    let StepError::Refused { code, message, .. } = refused else {
        return None;
    };
    // The helper decoder supplies local wording. Only these stable cause codes go to apps.
    let fact = match code.as_str() {
        "account_key_mismatch" => MachineCause::AccountKeyMismatch.fact(),
        "account_key_unproven" => ("account_key_unproven", Group::CONNECTION, None),
        _ => ("connected_devices_refused", Group::CONNECTION, None),
    };
    let message = match code.as_str() {
        "account_key_mismatch" | "account_key_unproven" => message,
        "ended" | "join_cancelled" | "device_removed" => "Connected Devices on this computer says that this join is over. Your account hasn't confirmed that, so the request stays saved here, and you don't need to start over. Run `ck account login --pair` again in a few minutes.".into(),
        _ if message == UNKNOWN_REASON => "Connected Devices refused to add this computer. Run `ck account login --pair` to see why.".into(),
        _ => format!("{}. Run `ck account login --pair` to see why.", message.trim_end_matches('.')),
    };
    Some(JoiningRefusal {
        causes: line_causes::checked(fact)?,
        message,
    })
}

fn pending_message(
    pending: Option<&enrollment_state::Pending>,
    machine: Option<&Machine>,
) -> String {
    let mut text = String::from("This computer is waiting for approval.");
    let code = pending
        .map(|pending| {
            crate::device_transcript::ApprovalComparisonCode::from_fingerprint(
                &pending.approval_fingerprint,
            )
        })
        .or_else(|| {
            crate::device_transcript::MachineApprovalFingerprint::from_ed25519_hex(
                &machine?.public_key_hex,
            )
            .ok()
            .map(|fingerprint| fingerprint.comparison_code())
        });
    if let Some(code) = code {
        text.push_str(&format!(
            " Its code is {code}. Another device must approve it, or the 48-hour wait must pass."
        ));
    } else {
        text.push_str(" Run `ck account login` to see its code.");
    }
    text
}

pub enum Collected {
    Nothing,
    StillPending { enrollment: Box<EnrollmentView> },
    Now,
}

pub const LOGIN_POLL_SECONDS: u64 = RETRY_SECONDS;
/// The wait after repeated transport errors, and the floor for a server hint.
pub const ERROR_POLL_SECONDS: u64 = 300;
/// A server hint can slow polling without suspending a foreground command indefinitely.
pub const MAX_POLL_SECONDS: u64 = 900;

/// The shortest wait a server hint can ask for between two status polls.
pub const MIN_POLL_SECONDS: u64 = 5;

/// The seconds until the next status poll: `base`, or the server's shorter hint, with up
/// to twenty percent jitter. A longer hint and the five-minute wait after a transport
/// error win over both. A hint of 0 means that the server gave none.
pub fn next_poll_seconds(base: u64, retry_after_s: u64, transport_errors: u32, jitter: u64) -> u64 {
    let base = if transport_errors > 0 {
        ERROR_POLL_SECONDS
    } else if retry_after_s == 0 {
        base
    } else {
        base.min(retry_after_s.max(MIN_POLL_SECONDS))
    };
    let spread = base / 5;
    // The five-minute error backoff is the wait itself; only a healthy poll jitters.
    let jittered = if transport_errors > 0 {
        base
    } else {
        base.saturating_sub(spread)
            .saturating_add(jitter % (2 * spread + 1))
    };
    jittered.max(retry_after_s).clamp(1, MAX_POLL_SECONDS)
}

/// The facts a person needs while a request waits: the locally computed code, and whether
/// and when the computer joins without an approval.
pub fn pending_text(enrollment: &EnrollmentView, now_ms: u64) -> String {
    pending_text_with_hint(enrollment, now_ms, None)
}

fn pending_text_with_hint(
    enrollment: &EnrollmentView,
    now_ms: u64,
    local_approval: Option<String>,
) -> String {
    let mut lines = vec!["Approve this computer on another device of yours.".to_owned()];
    if let Ok(target) = enrollment.target() {
        lines.push(format!("  Code: {}", target.code));
    }
    lines.extend(local_approval);
    let mut timer = timer_lines(enrollment, now_ms).into_iter();
    lines.extend(
        timer
            .next()
            .map(|line| format!("  No other device? {line}")),
    );
    lines.extend(timer.map(|line| format!("  {line}")));
    if let Some(pred) = &enrollment.predecessor {
        lines.push(format!(
            "  Approving it also retires the device it replaces ({}, generation {}).",
            pred.device_id, pred.approval_generation
        ));
    }
    lines.push("Press Ctrl-C to stop waiting. The request stays open and nothing is lost.".into());
    lines.push("To withdraw it, press Ctrl-C and run `ck account devices cancel`.".into());
    lines.join("\n")
}

/// A hint is optional; a slow or unavailable helper must not hold up the wait for long.
fn local_approval_line(enrollment: &EnrollmentView) -> Option<String> {
    if enrollment.state != "pending" || enrollment.roster != "machine" {
        return None;
    }
    validate_ulid("enrollment_id", &enrollment.enrollment_id).ok()?;
    let status = ConnectedDevices::until(Instant::now() + JOIN_STATUS_HINT_TIME)
        .status()
        .ok()?;
    (status.state == "active" && status.account.as_deref() == Some(enrollment.account.as_str()))
        .then(|| format!("Connected Devices on this computer is in your account already, so you can allow it here: `ck callosum devices approve join {}`", enrollment.enrollment_id))
}

/// The same facts about a request to sign in only Connected Devices. `saved` is missing if this
/// program doesn't have the code, and nobody can compare the request on another device then.
pub(crate) fn join_text(saved: Option<&join_enroll::Saved>, now_ms: u64) -> String {
    let Some(saved) = saved else {
        return "Connected Devices on this computer still waits to join your account.\nIts code isn't saved here, so nobody can compare it on another device. Leave this open to let the computer join by itself, or press Ctrl-C to stop waiting. The request stays open then.\nTo get a new code, press Ctrl-C, run `ck callosum join cancel`, then run `ck account login --pair` again.".into();
    };
    let mut lines = vec![
        "Approve this computer on another device of yours. Compare the code there with this one."
            .to_owned(),
        format!("  Code: {}", saved.code),
    ];
    lines.push(join_date(&saved.activate_after_ms, now_ms));
    lines.push("Press Ctrl-C to stop waiting. The request stays open and nothing is lost: `ck account login --pair` goes on with it.".into());
    lines.push("To withdraw it, press Ctrl-C and run `ck account devices cancel`.".into());
    lines.join("\n")
}

pub(crate) fn join_date(date: &str, now_ms: u64) -> String {
    by_itself_lines(
        |when| format!("  No other device? It joins by itself {when} unless cancelled."),
        date,
        None,
        true,
        now_ms,
    )
    .join("\n")
}

pub fn print_pending(enrollment: &EnrollmentView, now_ms: u64) {
    println!("\n{}\n", pending_text(enrollment, now_ms));
}

pub fn print_pending_with_local_approval(enrollment: &EnrollmentView, now_ms: u64) {
    let hint = local_approval_line(enrollment);
    println!("\n{}\n", pending_text_with_hint(enrollment, now_ms, hint));
}

/// The command that finishes a request of this computer, also hours after it was approved:
/// nothing on the computer collects its access before that.
fn resume_command(pair: bool) -> &'static str {
    if pair {
        "ck account login --pair"
    } else {
        "ck account login"
    }
}

fn timer_lines(enrollment: &EnrollmentView, now_ms: u64) -> Vec<String> {
    by_itself_lines(
        |when| format!("It turns on by itself {when} unless cancelled."),
        &enrollment.activate_after_ms,
        enrollment.automatic_hold.as_deref(),
        true,
        now_ms,
    )
}

/// Print one approval card. An approver never prints a join's code:
/// the person must read it on the joining device's own screen,
/// which is what ties the approval to the device in front of them.
pub fn print_enrollment(view: &EnrollmentView, heading: &str) {
    println!("{heading}");
    if view.roster == "pair" {
        println!("  A computer wants to join your account.");
        println!("  Approving lets it use your account and connect to your other devices.");
    }
    println!("  Request: {}", view.enrollment_id);
    println!("  Roster: {}", view.roster);
    println!(
        "  Platform: {}",
        platform_label(&view.platform).unwrap_or("not reported")
    );
    println!("  Sign-in method: {}", signin_label(&view.signin_method));
    println!(
        "  Created: {}",
        crate::device_scalar::decimal_value("created_at_ms", &view.created_at_ms)
            .map(local_time)
            .unwrap_or_else(|_| view.created_at_ms.clone())
    );
    println!(
        "  Name this device reports: {}",
        bounded_name(&view.device_name)
    );
    if view.state == "pending" {
        for line in timer_lines(view, machine::now_ms()) {
            println!("  {line}");
        }
    } else {
        println!("  It was approved, and it may be in already.");
    }
    if let Some(failure) = &view.projection_failure {
        println!("  The server could not install this device ({failure}).");
    }
    match &view.predecessor {
        Some(pred) => println!(
            "  Approving also retires the device it replaces: {} (generation {}, code {}).",
            pred.device_id,
            pred.approval_generation,
            crate::device_transcript::ApprovalComparisonCode::from_fingerprint(
                &pred.approval_fingerprint
            )
        ),
        None => println!("  It does not replace another device."),
    }
}

/// Bound untrusted display text and escape controls even when its wire validation
/// failed, so a rejected notice cannot inject terminal commands or new lines.
fn bounded_name(name: &str) -> String {
    crate::display::text(name, 64)
}

/// Said after every removal of another computer, also while it waits: the two lists live apart.
const ONLY_THE_ACCOUNT: &str = "Connected Devices keeps its own list. Remove the computer there too, with `ck callosum devices remove`. Until then it still gets shared logins and keys.";

/// Shown before and after this computer removes itself, because each half of its sign-in
/// leaves the account with its own key.
const ONLY_THE_ACCOUNT_KEY: &str = "This removes this computer's account key. Connected Devices stays signed in here; to remove that, too, run `ck callosum devices remove this-computer`.";

/// The word that names the computer that runs the command, as in
/// `ck callosum devices remove this-computer`.
const THIS_COMPUTER: &str = "this-computer";

pub struct Devices<'a> {
    pub client: &'a AccountClient,
    pub base_url: &'a str,
    /// The service that hands out GitHub events, which can end with a removed computer.
    pub relay_base_url: &'a str,
    pub no_browser: bool,
    pub paste: bool,
}

impl Devices<'_> {
    /// Shows the computers of the account, what is waiting and what ended recently. `all`
    /// also shows what ended long ago.
    pub async fn list(&self, terminal: &impl Terminal, all: bool) -> Result<(), DevicesError> {
        let mut session = Session::load()?;
        match session.reconcile(self.client, terminal).await? {
            Collected::Now => {
                terminal
                    .show_list("This computer was approved and is now enrolled.\n", true)
                    .map_err(DevicesError::Output)?;
            }
            Collected::StillPending { enrollment, .. } => {
                terminal
                    .show_list(
                        &format!(
                            "\n{}\n\nRun this command again once it is approved to see your devices.\n",
                            pending_text(&enrollment, terminal.now_ms())
                        ),
                        false,
                    )
                    .map_err(DevicesError::Output)?;
                return Ok(());
            }
            Collected::Nothing => {}
        }
        let principal = session.principal(self.client).await?;
        let enrollments = principal.enrollments(self.client).await?;
        let removals = principal.removals(self.client).await?;
        let notices = principal.inbox(self.client).await?;
        let merges = principal.merges(self.client).await?;
        let own_key = session.machine.key_id.as_deref();
        let keys = match status::read_linked_keys(self.client, &principal.jwt).await {
            Ok(list) => Some(list.keys),
            Err(error @ ClientError::Terminal(_)) => return Err(error.into()),
            Err(_) => None,
        };
        let names = DeviceNames::read(keys.iter().flatten().any(MachineKey::has_link));
        let computers = match &keys {
            Some(keys) => computer_lines(keys, own_key, &principal.jwt, &names),
            None => vec!["Could not read the computer list.".into()],
        };
        let page = device_list::page(
            &Report {
                enrollments: &enrollments,
                removals: &removals,
                merges: &merges,
                notices: &notices,
                keys: keys.as_deref(),
                names: &names,
                machine: &session.machine,
                jwt: &principal.jwt,
                now_ms: terminal.now_ms(),
                all,
            },
            &computers,
        );
        terminal
            .show_list(&page.text, !page.shown.is_empty())
            .map_err(DevicesError::Output)?;
        // A notice that the page left out stays unacknowledged, because the person has not
        // seen it. The service can hold back a waiting operation while its notices haven't
        // reached every device, but whatever isn't over is always on the page.
        for notice in page.shown {
            principal
                .ack(self.client, notice)
                .await
                .map_err(DevicesError::Approval)?;
        }
        Ok(())
    }

    pub async fn approve(
        &self,
        enrollment_id: &str,
        terminal: &impl Terminal,
    ) -> Result<(), DevicesError> {
        require_explicit_id(enrollment_id)?;
        if !terminal.interactive() {
            return Err(DevicesError::NeedsTerminal);
        }
        let mut session = Session::load()?;
        if let Collected::StillPending { .. } = session.reconcile(self.client, terminal).await? {
            return Err(DevicesError::NotCollected);
        }
        let principal = session.principal(self.client).await?;
        let enrollments = principal.enrollments(self.client).await?;
        let view = enrollments
            .iter()
            .find(|v| v.enrollment_id == enrollment_id)
            .ok_or_else(|| approval_refusal("enrollment_not_found"))?;
        if view.state != "pending" {
            return Err(approval_refusal("enrollment_already_active"));
        }
        let target = view
            .target()
            .map_err(|_| DevicesError::Approval(ApprovalError::Invalid))?;
        print_enrollment(view, "Approve this device?");
        confirm_code(target.code.digits().to_owned(), terminal)?;

        let approved = approve_view(
            self.client,
            &principal,
            session.signer,
            view,
            &target.approval_fingerprint,
            terminal,
            ApprovalPrompt::Device,
        )
        .await?;
        println!(
            "Approved {} ({}). It is now active for this account.",
            approved.enrollment_id, approved.device_name
        );
        Ok(())
    }

    /// `ck account devices cancel`. A computer that waits to join an account can't use the
    /// account yet, but it can withdraw its own request: without an id, or with that request's.
    pub async fn cancel_or_withdraw(
        &self,
        enrollment_id: Option<&str>,
        terminal: &impl Terminal,
    ) -> Result<(), DevicesError> {
        if let Some(id) = enrollment_id {
            require_explicit_id(id)?;
        }
        let own = own_waiting_request()?
            .map(|own| own.device_id)
            .filter(|own| enrollment_id.is_none_or(|id| id == own));
        let of_connected_devices = join_enroll::load(&join_enroll::path()?)
            .filter(|saved| enrollment_id.is_none_or(|id| id == saved.enrollment_id));
        match (own, enrollment_id) {
            (Some(own), _) => self.withdraw(&own, terminal).await,
            _ if of_connected_devices.is_some() => {
                withdraw_connected_devices(enrollment_id, terminal)
            }
            (None, Some(id)) => self.cancel(id).await,
            (None, None) => Err(nothing_to_withdraw()),
        }
    }

    /// Asks once, then withdraws the request `request_id` that this computer waits with. The
    /// saved request stays until the service has confirmed that it is over.
    async fn withdraw(
        &self,
        request_id: &str,
        terminal: &impl Terminal,
    ) -> Result<(), DevicesError> {
        if !terminal.interactive() {
            return Err(DevicesError::NeedsTerminal);
        }
        let path = enrollment_state::path()?;
        let _transition = lock_own_request(&path)?;
        // Another program may have finished or replaced the request before this one got the lock.
        let session = Session::load()?;
        let Some(pending) = session
            .pending
            .clone()
            .filter(|pending| enrollment_state::belongs_to(pending, &session.machine))
        else {
            return Err(nothing_to_withdraw());
        };
        if pending.device_id != request_id {
            return Err(DevicesError::Usage(
                "This computer has another request now, so nothing was withdrawn. To withdraw that one, run `ck account devices cancel`.".into(),
            ));
        }
        let pair = pending.pair.is_some();
        let finish = resume_command(pair);
        let already_in = || {
            let other_half = if pair {
                " and `ck callosum devices remove this-computer`"
            } else {
                ""
            };
            DevicesError::Usage(format!(
                "This computer was let in already, so its request can't be withdrawn any more. To leave the account again, run `{finish}` first, then `ck account devices remove this-computer`{other_half}."
            ))
        };
        if pending
            .pair
            .as_ref()
            .is_some_and(|pair| pair.vault_collected || pair.collected_key_id.is_some())
        {
            return Err(already_in());
        }
        // The key ID of a request for the account key alone can be saved while the request still
        // waits. Only the account service knows whether the key works by now.
        if !pair && session.machine.key_id.is_some() {
            let works = session
                .machine
                .exchange(self.client, &session.signer, machine::ACCOUNT_AUD)
                .await;
            match works {
                Ok(_) => return Err(already_in()),
                Err(error) if machine::key_waits(&error) => {}
                Err(error) => return Err(error.into()),
            }
        }
        println!(
            "This computer waits to join account {}. If you withdraw the request, it won't join.",
            pending.account
        );
        confirm_withdrawal(terminal)?;
        let mut enrollment =
            Enrollment::from_stored(pending, path.clone()).for_machine(&session.machine);
        let withdrawn = match machine::refresh_join_token(
            &mut enrollment,
            self.client,
            &session.signer,
            terminal.now_ms(),
        )
        .await
        {
            Ok(()) => enrollment.cancel(self.client, &session.signer).await,
            Err(error) => Err(ApprovalError::Machine(error)),
        };
        let ended = match withdrawn {
            Ok(_) => None,
            Err(error) => {
                let refusal = refusal_behind(&error);
                if let Some(refusal) =
                    refusal.filter(|refusal| machine::refusal_ends_request(refusal, pair))
                {
                    let ended = machine::what_ended_request(refusal);
                    if matches!(refusal, ClientError::Terminal(_)) {
                        println!("{ended}");
                    }
                    Some(ended)
                } else if matches!(refusal, Some(ClientError::Api { code, .. })
                    if code == "enrollment_already_active")
                {
                    return Err(already_in());
                } else {
                    return Err(operation_reply_error(error));
                }
            }
        };
        let join_left = pair_login::stop_join(&ConnectedDevices::default(), &enrollment.state);
        // A copy of the request that is still saved from before its answer came would be sent
        // again by the next login, and refused as cancelled.
        let _ = pair_login::retire_registration(self.client, &enrollment);
        let mut machine = session.machine.clone();
        if ended.is_some() {
            let key = machine
                .key_of_lost_collect(self.client, &session.signer, &enrollment)
                .await?;
            if let Some(key_id) = key {
                machine.keep_key(key_id, &path, &enrollment)?;
                return Err(MachineError::OtherHalfEnded.into());
            }
        }
        machine.drop_request(&path, &enrollment)?;
        match ended {
            Some(ended @ MachineError::EnrollmentCancelled) => println!("{ended}"),
            Some(_) => {
                println!("This computer's request was over already. Nothing waits any more.")
            }
            None => {
                println!("This computer's request was cancelled. It can ask again in 24 hours.")
            }
        }
        if let Some(line) = join_left {
            println!("{line}");
        }
        println!("To ask again, run `{finish}`.");
        Ok(())
    }

    /// The newest state of an approved request, from this computer's notices. The service lists
    /// only requests that still wait for an approval, but an approved one can be cancelled until
    /// its computer is in.
    async fn approved_request(
        &self,
        principal: &Principal,
        enrollment_id: &str,
    ) -> Result<Option<EnrollmentView>, DevicesError> {
        let notices = principal.inbox(self.client).await?;
        Ok(notices
            .iter()
            .filter_map(|notice| match notice {
                InboxNotice::Machine(notice) => notice.check().ok(),
                _ => None,
            })
            .filter_map(|view| match view {
                NoticeView::Enrollment(view)
                    if view.enrollment_id == enrollment_id
                        && view.account == principal.machine.account =>
                {
                    Some(*view)
                }
                _ => None,
            })
            .max_by_key(|view| {
                crate::device_scalar::decimal_value("state_version", &view.state_version)
                    .unwrap_or(0)
            })
            .filter(|view| view.state == "active"))
    }

    pub async fn cancel(&self, enrollment_id: &str) -> Result<(), DevicesError> {
        require_explicit_id(enrollment_id)?;
        let session = Session::load()?;
        let principal = session.principal(self.client).await?;
        let waiting = principal
            .enrollments(self.client)
            .await?
            .into_iter()
            .find(|v| v.enrollment_id == enrollment_id);
        let view = match waiting {
            Some(view) => view,
            None => self
                .approved_request(&principal, enrollment_id)
                .await?
                .ok_or_else(|| approval_refusal("enrollment_not_found"))?,
        };
        let view = &view;
        if view.installation_acknowledged {
            return Err(approval_refusal("enrollment_already_active"));
        }
        print_enrollment(view, "Cancelling this device request.");
        let challenge = principal
            .challenge_enrollment(self.client, Action::Cancel, view)
            .await
            .map_err(DevicesError::Approval)?;
        let target = view
            .target()
            .map_err(|_| DevicesError::Approval(ApprovalError::Invalid))?;
        check_action_challenge(
            &challenge,
            view,
            Action::Cancel,
            &target.approval_fingerprint,
        )?;
        let cancelled = principal
            .sign_action(self.client, &session.signer, Action::Cancel, &challenge)
            .await
            .map_err(operation_reply_error)?;
        println!(
            "Cancelled the request for {} ({}). Cancellation is final.",
            cancelled.enrollment_id, cancelled.device_name
        );
        if cancelled.vault_key_hex() == Some(session.machine.public_key_hex.as_str()) {
            crate::cooldown::cancelled(&session.enrollment_path, &cancelled.account);
        }
        // A cancelled request for this same computer also clears its stored token.
        if cancelled.roster == "machine" && cancelled.device_id == session.machine.public_key_hex {
            if let Some(pending) = &session.pending {
                if pending.pair.is_none()
                    && pending.device_id == cancelled.enrollment_id
                    && enrollment_state::belongs_to(pending, &session.machine)
                {
                    enrollment_state::clear(&session.enrollment_path, pending)?;
                }
            }
        }
        Ok(())
    }

    /// Removes one device exactly. Self removal only takes this computer's account key.
    /// Removing another computer needs a fresh sign-in and uses the flow the account advertises.
    ///
    /// A name can turn out to be this very computer, for example when the other computer with
    /// that name is gone already. This computer is then removed only if the person agrees.
    pub async fn remove(
        &self,
        target: &str,
        requested_method: Option<LoginMethod>,
        terminal: &impl Terminal,
    ) -> Result<(), DevicesError> {
        let session = Session::load()?;
        let is_self = target == session.machine.public_key_hex
            || session.machine.key_id.as_deref() == Some(target);
        if is_self {
            return self.self_revoke(&session, None, None, terminal).await;
        }
        if target == THIS_COMPUTER && session.is_pending() {
            return Err(session.waiting(self.client).await);
        }
        let exchanged = session
            .machine
            .exchange(self.client, &session.signer, machine::ACCOUNT_AUD)
            .await;
        let (jwt, listed) = match exchanged {
            Ok(jwt) => {
                let listed = status::read_keys_for_removal(self.client, &jwt).await;
                (jwt, listed)
            }
            // A computer that can't use the account any more, or not yet, gets the service's own
            // answer. Any other failure says nothing about it.
            Err(error)
                if target == THIS_COMPUTER
                    && (machine::key_was_removed(&error) || machine::key_waits(&error)) =>
            {
                return Err(if machine::key_waits(&error) {
                    DevicesError::Pending(pending_message(None, Some(&session.machine)))
                } else {
                    error.into()
                });
            }
            Err(error) if target == THIS_COMPUTER => return Err(lookup_failed(error.into())),
            Err(error) => return Err(removal_stopped(lookup_failed(error.into()))),
        };
        let (listed, list_error) = match listed {
            Ok(list) => (Some(list), None),
            // An exact key ID needs the list only for the computer's name, and an older
            // service has no list.
            Err(error) if is_key_id(target) && TerminalRefusal::from_error(&error).is_none() => {
                (None, Some(error))
            }
            // Also for `this-computer`: without the list nobody knows whether another computer has
            // that name, so nothing is removed.
            Err(error) if target == THIS_COMPUTER => return Err(lookup_failed(error.into())),
            Err(error) => return Err(removal_stopped(lookup_failed(error.into()))),
        };
        let keys = listed.as_ref().map_or(&[][..], |list| list.keys.as_slice());
        let worker_jwt = jwt.as_str();
        let local = DeviceNames::read(keys.iter().any(MachineKey::has_link));
        if target == THIS_COMPUTER {
            let own = session.machine.key_id.as_deref();
            // The shortcut counts as a match for this computer, even if its listed name differs.
            let candidates: Vec<_> = live_keys(keys, worker_jwt)
                .filter(|key| {
                    own != Some(&key.key_id)
                        && listed_name_matches(key.names(&local), THIS_COMPUTER, worker_jwt)
                })
                .collect();
            if !candidates.is_empty() {
                let own_row = live_keys(keys, worker_jwt).find(|key| own == Some(&key.key_id));
                return Err(ambiguous_computers(
                    "More than one computer matches this-computer.",
                    own_row.into_iter().chain(candidates),
                    own.filter(|_| own_row.is_none()),
                    &local,
                    worker_jwt,
                ));
            }
            let last = is_last_computer(keys, worker_jwt);
            return self
                .self_revoke(&session, Some(jwt), Some(last), terminal)
                .await;
        }
        let key = resolve_computer(target, keys, worker_jwt, &local)?;
        let key_id = key.map_or(target, |key| key.key_id.as_str());
        if session.machine.key_id.as_deref() == Some(key_id) {
            let last = is_last_computer(keys, worker_jwt);
            let name = key.map_or_else(
                || target.to_owned(),
                |key| key.names(&local).shown(&[worker_jwt]),
            );
            confirm_this_computer(&name, last, terminal)?;
            // The question named it already.
            return self
                .self_revoke(&session, Some(jwt), Some(false), terminal)
                .await;
        }
        let mut selected = keys.iter().filter(|key| key.key_id == key_id);
        let row = selected.next();
        if selected.next().is_some() {
            return Err(duplicate_removal_key());
        }
        let names = row.map_or_else(ComputerNames::default, |key| key.names(&local));
        let name = OtherComputer::new(names, &[worker_jwt]);
        if row.is_some_and(|key| key.revoked_at_ms.is_some()) {
            name.already_removed();
            return Ok(());
        }

        let (account, one_step) = match status::read_account_with_metadata(self.client, worker_jwt)
            .await
            .map_err(|error| removal_stopped(refuse(error)))?
        {
            AccountRead::NotSupported { .. } => (None, false),
            AccountRead::Available { account, response } => {
                let one_step = match response.metadata.features {
                    ReplyHeader::Absent => false,
                    ReplyHeader::Present(features) => features.removals_other,
                    ReplyHeader::Malformed => return Err(invalid_removal_account()),
                };
                if account.account_id != session.machine.account {
                    return Err(invalid_removal_account());
                }
                (Some(account), one_step)
            }
        };
        let signed_target = if one_step {
            let list = listed
                .as_ref()
                .ok_or_else(|| lookup_failed(list_error.expect("the key list failed").into()))?;
            let key = row.ok_or_else(unknown_computer)?;
            if !list.validates_target(key_id) {
                return Err(DevicesError::Usage(format!(
                    "The account service returned an invalid entry for {}. Nothing was removed.",
                    name.inside()
                )));
            }
            Some(key)
        } else {
            None
        };
        required_removal_text(
            terminal,
            &format!("Removing {} ({key_id}).\n", name.inside()),
        )?;
        let method = login_choice::for_removal(requested_method, account.as_ref(), one_step)
            .map_err(removal_flow_error)?;
        let principal = Principal {
            machine: session.machine,
            jwt,
        };
        if let Some(key) = signed_target {
            self.remove_with_signature(&principal, &session.signer, key, &local, method, terminal)
                .await
        } else {
            self.remove_with_delete(&principal, key_id, names, method)
                .await
        }
    }

    async fn remove_with_delete(
        &self,
        principal: &Principal,
        key_id: &str,
        names: ComputerNames<'_>,
        method: LoginMethod,
    ) -> Result<(), DevicesError> {
        let worker_jwt = principal.jwt.as_str();
        let human = flow::authenticate(
            self.client,
            method,
            None,
            false,
            flow::Binding::Ordinary,
            self.no_browser,
        )
        .await
        .map_err(removal_flow_error)?
        .token;
        let signer = StepUpSigner::generate();
        let public = signer
            .public_key()
            .map_err(|error| removal_stopped(error.into()))?;
        let handoff =
            machine::Handoff::new(self.paste).map_err(|error| removal_stopped(error.into()))?;
        let mut body = json!({
            "method": method.as_str(),
            "ed25519_pubkey_hex": public,
            "operation": "machine_revoke_other",
            "target": {"account": principal.machine.account, "key_id": key_id},
            "mutation_body": {},
        });
        handoff.fields(&mut body);
        let start: Result<machine::Start, _> = self
            .client
            .machine_request(
                reqwest::Method::POST,
                "/v1/machine/step-up/start",
                Some(&body),
                Some(human.as_str()),
                None,
            )
            .await;
        let start = match start {
            Err(error) if self.already_removed(&error, worker_jwt, key_id).await => {
                OtherComputer::new(names, &[worker_jwt, &human]).already_removed();
                return Ok(());
            }
            start => start.map_err(|error| removal_stopped(refuse(error)))?,
        };
        let code = handoff
            .receive(self.client, &start, self.no_browser)
            .await
            .map_err(|error| match error {
                MachineError::Flow(error) => removal_flow_error(error),
                other => removal_stopped(other.into()),
            })?;
        let completed = machine::complete(
            self.client,
            &signer,
            &public,
            &start.flow_id,
            &code,
            &principal.machine.account,
        )
        .await
        .map_err(|error| removal_stopped(error.into()))?;
        let name = OtherComputer::new(
            names,
            &[
                worker_jwt,
                &human,
                &completed.authorization,
                &completed.attestation,
                &code,
                &start.open_token,
                &start.approval_url,
                &start.comparison_phrase,
                start.paste_user_code.as_deref().map_or("", String::as_str),
                body["handoff_secret"].as_str().unwrap_or(""),
            ],
        );
        // The human bearer and the step-up attestation are the only credentials this
        // DELETE accepts from here: the machine credential is never tried instead, so a
        // failed ceremony or DELETE ends the command rather than falling back.
        let response = self
            .client
            .machine_raw_with_metadata(
                reqwest::Method::DELETE,
                &format!("/v1/machine/keys/{key_id}"),
                None,
                Some(human.as_str()),
                Some(&completed.attestation),
            )
            .await
            .map_err(refuse)?;
        if let Some((status, code, retry_after)) = response.reply.refusal() {
            let error = ClientError::Api {
                status,
                code,
                pause: retry_after.map(Pause),
            };
            if self.already_removed(&error, worker_jwt, key_id).await {
                name.already_removed();
                return Ok(());
            }
            return Err(refuse(error));
        }
        let account_scope =
            response.metadata.removal_scope == ReplyHeader::Present(RemovalScope::Account);
        let reply = DeleteReply::decode(&response.reply.body).map_err(|_| name.uncertain(None))?;
        let validate_target = |removal: &RemovalView| {
            if removal.account != principal.machine.account
                || removal.target_roster != "machine"
                || removal.target_device_id != key_id
                || removal.kind != "revoke"
                || removal.state == "rotated"
            {
                return Err(name.uncertain(None));
            }
            Ok(())
        };
        let subject = name.subject();
        match reply {
            DeleteReply::Pending(removal) => {
                validate_target(&removal)?;
                // A decision reply must not introduce a new label to the terminal.
                show_lines(
                    &Words::for_machine(&principal.machine)
                        .with_removal_name(name.inside())
                        .removal(&removal),
                );
                removal_reportln!("The removal is pending. It has not happened yet.");
                if account_scope {
                    removal_reportln!(
                        "If it is carried out, {} is removed from your account.",
                        name.inside()
                    );
                } else {
                    removal_reportln!("{ONLY_THE_ACCOUNT}");
                }
                return Ok(());
            }
            DeleteReply::Retiring(removal) => {
                validate_target(&removal)?;
                removal_reportln!("{subject} is removed from your account.");
                if removal.state == "retiring" {
                    removal_reportln!("{FINAL_REMOVAL}");
                }
            }
            DeleteReply::Revoked => {
                removal_reportln!("{subject} is removed from your account. Its connection for GitHub events ends in a moment.");
            }
        }
        if !account_scope {
            removal_reportln!("{ONLY_THE_ACCOUNT}");
        }
        self.finish_other_removal(key_id, None).await;
        Ok(())
    }

    async fn remove_with_signature(
        &self,
        principal: &Principal,
        signer: &VaultSigner,
        target: &MachineKey,
        local: &DeviceNames,
        method: LoginMethod,
        terminal: &impl Terminal,
    ) -> Result<(), DevicesError> {
        let ephemeral = StepUpSigner::generate();
        let handoff =
            machine::Handoff::new(self.paste).map_err(|error| removal_stopped(error.into()))?;
        let key_id = &target.key_id;
        let worker_jwt = principal.jwt.as_str();
        let names = target.names(local);
        let started = principal
            .start_other_removal(
                self.client,
                key_id,
                &target.public_key,
                &ephemeral,
                handoff,
                method,
            )
            .await;
        let started = match started {
            Ok(started) => started,
            Err(error) => {
                let name = OtherComputer::new(names, &[worker_jwt]);
                if matches!(
                    error,
                    OtherRemovalError::Refused {
                        row: OtherRemovalRefusal::StartMachineNotFound
                            | OtherRemovalRefusal::StartMachineRevoked,
                        ..
                    }
                ) {
                    match status::read_keys(self.client, worker_jwt).await {
                        Ok(list)
                            if !live_keys(&list.keys, worker_jwt)
                                .any(|key| &key.key_id == key_id) =>
                        {
                            name.already_removed();
                            return Ok(());
                        }
                        Err(error @ ClientError::Terminal(_)) => return Err(refuse(error)),
                        _ => {}
                    }
                }
                return name.other_error(error);
            }
        };
        let start = started.start_reply();
        let name = OtherComputer::new(
            names,
            &[
                worker_jwt,
                &start.open_token,
                &start.approval_url,
                &start.comparison_phrase,
                start.paste_user_code.as_deref().map_or("", String::as_str),
            ],
        );
        show_removal_impact(terminal, &name, started.impact())?;
        let fingerprint = removal_checklist::fingerprint(&started.impact().entries);
        let check = fingerprint.clone().map(|fingerprint| {
            let deadline = Instant::now() + removal_checklist::TIMEOUT;
            tokio::task::spawn_blocking(move || Check::start(&fingerprint, deadline))
        });
        let challenged = match started.challenge(signer, self.no_browser).await {
            Ok(challenged) => challenged,
            Err(error) => return name.other_error(error),
        };
        let confirmation = if let Some((before, after)) = challenged.changed_impact() {
            confirm_changed_removal(terminal, &name, before, after)?;
            OtherRemovalConfirmation::ConfirmedChangedImpact
        } else {
            OtherRemovalConfirmation::NotGiven
        };
        let check = match check {
            Some(check) => check.await.ok().flatten(),
            None => None,
        };
        let decision = match challenged.decide(signer, confirmation).await {
            Ok(decision) => decision,
            Err(error) => return name.other_error(error),
        };
        name.show_signed_decision(&decision);
        // A confirmed change can replace the paired entry. A check for the original
        // pairing can't describe the copies on the computer that was removed.
        let checklist = check
            .filter(|_| removal_checklist::fingerprint(&decision.entries) == fingerprint)
            .and_then(Check::read);
        self.finish_other_removal(key_id, checklist).await;
        Ok(())
    }

    async fn finish_other_removal(&self, key_id: &str, checklist: Option<Checklist>) {
        let report = checklist.and_then(Checklist::report);
        removal_reportln!(
            "\n{}",
            report.as_deref().unwrap_or(removal_checklist::UNKNOWN)
        );
        removal_reportln!("\nIf you use cloud backup, your other computers normally shut the removed computer out of it within minutes. To be sure, look at the Backup page in Alfonso on one of them: if the computer is still listed there, remove it there, too. If no other computer uses the backup, the removed one keeps its access until you recover the backup with your recovery key on another computer.");
        self.tell_ended_events(key_id).await;
    }

    fn relay(&self) -> Option<relay::Relay> {
        let mut config = relay::Config::from_env().ok()?;
        config.base_url = self.relay_base_url.into();
        config.account_base_url = self.base_url.into();
        relay::Relay::new(config).ok()
    }

    /// All computers of a person can get GitHub events through a connection that one of them
    /// made, and it ends with that computer. The removal is done by now, so a check that fails
    /// says nothing.
    async fn tell_ended_events(&self, removed_key_id: &str) {
        let Some(relay) = self.relay() else {
            return;
        };
        for (source, came_through_it) in relay.sources_ended_with(removed_key_id).await {
            let label = source.label();
            let ended = if came_through_it {
                format!("{label} events came through that computer's connection.")
            } else {
                format!("{label} events don't reach this computer any more.")
            };
            removal_reportln!(
                "{ended} To get them again, run `{}` on this computer.",
                source.connect_command()
            );
        }
    }

    /// Whether the service refused because the other computer is gone already. The refusal
    /// alone doesn't say whose removal it means, so the list has to confirm it.
    async fn already_removed(&self, error: &ClientError, jwt: &str, key_id: &str) -> bool {
        let gone = matches!(error, ClientError::Api { code, .. }
            if matches!(code.as_str(), "machine_revoked" | "machine_not_found"));
        if !gone || jwt.is_empty() {
            return false;
        }
        status::read_keys(self.client, jwt)
            .await
            .is_ok_and(|keys| !live_keys(&keys.keys, jwt).any(|key| key.key_id == key_id))
    }

    /// `say_last` is whether to say that this is the account's last computer. With `None`, the
    /// account's list decides. The removal doesn't need the list, so a list that can't be read
    /// only leaves the line out.
    async fn self_revoke(
        &self,
        session: &Session,
        jwt: Option<zeroize::Zeroizing<String>>,
        say_last: Option<bool>,
        terminal: &impl Terminal,
    ) -> Result<(), DevicesError> {
        let principal = if let Some(jwt) = jwt {
            Principal {
                machine: session.machine.clone(),
                jwt,
            }
        } else {
            session
                .principal_calling(self.client)
                .await
                .map_err(|refusal| {
                    refusal
                        .error
                        .unwrap_or_else(|| DevicesError::Usage(refusal.message))
                })?
        };
        let say_last = match say_last {
            Some(say_last) => say_last,
            None => status::read_keys(self.client, &principal.jwt)
                .await
                .is_ok_and(|list| is_last_computer(&list.keys, &principal.jwt)),
        };
        let (challenge, last_approver) = principal
            .self_removal_challenge(self.client)
            .await
            .map_err(|error| match error {
                ApprovalError::Invalid
                | ApprovalError::Transcript(_)
                | ApprovalError::Client(ClientError::MalformedResponse(_)) => DevicesError::Usage(
                    "The account service returned an invalid removal challenge. Nothing was removed.".into(),
                ),
                other => DevicesError::Approval(other),
            })?;
        let mut heading = format!(
            "Removing this computer from account {}.\n",
            session.machine.account
        );
        if say_last {
            heading.push_str("It is the last computer in your account.\n");
        }
        heading.push_str(ONLY_THE_ACCOUNT_KEY);
        heading.push('\n');
        terminal
            .show_list(&heading, true)
            .map_err(DevicesError::Output)?;
        if last_approver {
            confirm_last_approver_self_removal(terminal)?;
        } else if say_last && terminal.interactive() {
            // The heading names the consequence. A script that names this computer goes on
            // without a question, as before.
            confirm_self_removal(terminal)?;
        }
        // Only the service decides whether the answer came too late: this clock can be wrong.
        let removal = principal
            .sign_removal(
                self.client,
                &session.signer,
                RemovalAction::Authorize,
                &challenge,
                true,
            )
            .await
            .map_err(operation_reply_error)?;
        show_removal(&removal, &session.machine);
        match removal.state.as_str() {
            "retiring" | "removed" => {
                println!("This computer's account key is removed.");
                if removal.state == "retiring" {
                    println!("This decision is final. Your other devices are still being told.");
                }
            }
            _ => println!("This computer's key is retired once the removal shows it is removed."),
        }
        println!("{ONLY_THE_ACCOUNT_KEY}");
        // This computer can't ask any more what the others use, so it says what to do if they
        // relied on its connection.
        let made_here = self
            .relay()
            .map(|relay| relay.recorded_sources())
            .unwrap_or_default();
        for source in made_here {
            println!(
                "If your other computers got {} events through this one, run `{}` on one of them to get them again.",
                source.label(),
                source.connect_command()
            );
        }
        Ok(())
    }

    pub async fn removal_cancel(&self, removal_id: &str) -> Result<(), DevicesError> {
        require_explicit_id(removal_id)?;
        let session = Session::load()?;
        let principal = session.principal(self.client).await?;
        let removals = principal.removals(self.client).await?;
        let view = removals
            .iter()
            .find(|r| r.removal_id == removal_id)
            .ok_or_else(|| approval_refusal("removal_not_found"))?;
        if view.state != "pending" {
            return Err(approval_refusal("removal_already_decided"));
        }
        show_removal(view, &session.machine);
        let challenge = principal
            .challenge_removal(self.client, RemovalAction::Cancel, view)
            .await
            .map_err(DevicesError::Approval)?;
        check_removal_challenge(&challenge, view, RemovalAction::Cancel)?;
        let cancelled = principal
            .sign_removal(
                self.client,
                &session.signer,
                RemovalAction::Cancel,
                &challenge,
                false,
            )
            .await
            .map_err(operation_reply_error)?;
        show_removal(&cancelled, &session.machine);
        println!("The removal was cancelled, so the device keeps its access.");
        Ok(())
    }

    /// Vetoes a held account merge by signing its merge transcript.
    pub async fn merge_cancel(&self, merge_id: &str) -> Result<(), DevicesError> {
        require_explicit_id(merge_id)?;
        let mut session = Session::load()?;
        if let Collected::StillPending { .. } =
            session.reconcile(self.client, &LiveTerminal).await?
        {
            return Err(DevicesError::NotCollected);
        }
        let principal = session.principal(self.client).await?;
        let view = principal
            .merge(self.client, merge_id)
            .await
            .map_err(DevicesError::Approval)?;
        show_merge(&view, &session.machine);
        if view.state != "pending" {
            return Err(approval_refusal("merge_already_committed"));
        }
        let challenge = principal
            .challenge_merge(self.client, &view)
            .await
            .map_err(DevicesError::Approval)?;
        check_merge_challenge(&challenge, &view)?;
        let cancelled = principal
            .sign_merge(self.client, &session.signer, &challenge)
            .await
            .map_err(operation_reply_error)?;
        show_merge(&cancelled, &session.machine);
        println!("The merge was vetoed, so the two accounts stay separate.");
        Ok(())
    }
}

/// The request that this computer itself may wait with, read without the vault. It can also be
/// left over from before the computer was let in.
fn own_waiting_request() -> Result<Option<enrollment_state::Pending>, DevicesError> {
    let machine = match Machine::load(&machine::state_path()?) {
        Ok(machine) => machine,
        Err(MachineError::NotEnrolled) => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    Ok(enrollment_state::load(&enrollment_state::path()?)?
        .filter(|pending| enrollment_state::belongs_to(pending, &machine)))
}

/// A computer that has its own account key waits only if the other half of a pair is missing.
fn waits_with(pending: &enrollment_state::Pending, machine: &Machine) -> bool {
    (machine.key_id.is_none() || pending.pair.is_some())
        && enrollment_state::belongs_to(pending, machine)
}

fn lock_own_request(path: &Path) -> Result<enrollment_state::TransitionLock, DevicesError> {
    enrollment_state::TransitionLock::acquire(path).map_err(|error| match error {
        MachineError::EnrollmentBusy => DevicesError::Usage(
            "Another program is using this computer's request. If `ck account login` still waits in another window, press Ctrl-C there. Then run this command again.".into(),
        ),
        error => error.into(),
    })
}

fn confirm_withdrawal(terminal: &impl Terminal) -> Result<(), DevicesError> {
    let answer = terminal.prompt("Withdraw the request? [y/N]: ")?;
    if matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
        return Ok(());
    }
    Err(DevicesError::Usage(
        "Nothing was withdrawn. The request still waits.".into(),
    ))
}

fn ask_again(command: &str) -> String {
    format!("To ask again, run `{command}`. The account can make you wait up to 24 hours before it accepts a new request.")
}

/// Asks once, then withdraws the request to sign in only Connected Devices, which this computer
/// saved. Whether it still waits is what Connected Devices says, before the question and again
/// after it.
fn withdraw_connected_devices(
    request_id: Option<&str>,
    terminal: &impl Terminal,
) -> Result<(), DevicesError> {
    use join_enroll::State;
    if !terminal.interactive() {
        return Err(DevicesError::NeedsTerminal);
    }
    let _transition = lock_own_request(&enrollment_state::path()?)?;
    let path = join_enroll::path()?;
    // Another program may have finished the request before this one got the lock.
    let Some(saved) = join_enroll::load(&path)
        .filter(|saved| request_id.is_none_or(|id| id == saved.enrollment_id))
    else {
        return Err(nothing_to_withdraw());
    };
    let join = ConnectedDevices::default();
    match join_enroll::ask(&join) {
        Ok(State::Waits { request, .. }) if request.as_ref() == Some(&saved.enrollment_id) => {}
        Ok(State::Joined { request, .. }) if request.as_ref() == Some(&saved.enrollment_id) => {
            join_enroll::remove(&path);
            return Err(DevicesError::Usage(
                "Connected Devices on this computer has joined your account already, so its request can't be withdrawn any more. To sign it out, run `ck callosum devices remove this-computer`.".into(),
            ));
        }
        Ok(_) => {
            join_enroll::remove(&path);
            return Err(nothing_to_withdraw());
        }
        Err(StepError::Unavailable { .. }) => {
            return Err(DevicesError::Usage(
                "Connected Devices can't check the request right now, so nothing was withdrawn. Try again in a minute.".into(),
            ));
        }
        Err(_) => {
            return Err(DevicesError::Usage(
                "Connected Devices didn't say whether it still waits to join, so nothing was withdrawn. If it does, end that with `ck callosum join cancel`.".into(),
            ));
        }
    }
    println!(
        "Connected Devices on this computer waits to join account {}. If you withdraw the request, it won't join. This computer's account key stays.",
        saved.account
    );
    confirm_withdrawal(terminal)?;
    if let Some(left) = pair_login::stop_request(&join, &saved.enrollment_id, &saved.account) {
        return Err(DevicesError::Usage(left.into()));
    }
    join_enroll::remove(&path);
    println!(
        "The request is withdrawn. Connected Devices on this computer won't join the account."
    );
    println!("{}", ask_again(resume_command(true)));
    Ok(())
}

fn nothing_to_withdraw() -> DevicesError {
    DevicesError::Usage(
        "This computer has no request that waits. To cancel the request of another device, add its id from `ck account devices list`."
            .into(),
    )
}

fn live_keys<'a: 'j, 'j>(
    keys: &'a [MachineKey],
    jwt: &'j str,
) -> impl Iterator<Item = &'a MachineKey> + 'j {
    keys.iter().filter(move |key| is_live_key(key, jwt))
}

pub(crate) fn is_live_key(key: &MachineKey, jwt: &str) -> bool {
    key.revoked_at_ms.is_none()
        && validate_ulid("key_id", &key.key_id).is_ok()
        && !display::contains_secret(&key.key_id, &[jwt])
}

/// Whether the account has only one computer left. The callers ask about the one that they run on.
fn is_last_computer(keys: &[MachineKey], jwt: &str) -> bool {
    live_keys(keys, jwt).count() == 1
}

/// One line for each computer that can still use the account, this computer first.
fn computer_lines(
    keys: &[MachineKey],
    own_key: Option<&str>,
    jwt: &str,
    local: &DeviceNames,
) -> Vec<String> {
    let is_own = |key: &MachineKey| own_key == Some(&key.key_id);
    let mut live: Vec<_> = live_keys(keys, jwt).collect();
    live.sort_by_key(|key| !is_own(key));
    if live.is_empty() {
        return vec!["No computers to show.".into()];
    }
    live.into_iter()
        .map(|key| {
            let name = key.names(local).shown(&[jwt]);
            let own = if is_own(key) { " (this computer)" } else { "" };
            let added = local_time(key.created_at_ms);
            let used = key.last_used_at_ms.map_or_else(
                || "never used".to_owned(),
                |ms| format!("last used {}", local_time(ms)),
            );
            format!("{name} ({}){own} — added {added}; {used}", key.key_id)
        })
        .collect()
}

const ANOTHER_ENTRY: &str =
    "Another entry of that computer may still be there. Check with `ck callosum devices list`.";
const FINAL_REMOVAL: &str = "This decision is final. Your other devices are still being told.";

struct OtherComputer(Option<String>);

impl OtherComputer {
    fn new(names: ComputerNames<'_>, secrets: &[&str]) -> Self {
        let name = names.shown(secrets);
        Self(
            (name != "[unavailable]"
                && !name.trim().eq_ignore_ascii_case("this computer")
                && (names.connected_label(secrets).is_some()
                    || !names.account.chars().any(display::unsafe_character)))
            .then_some(name),
        )
    }

    fn inside(&self) -> &str {
        self.0.as_deref().unwrap_or("the other computer")
    }

    fn subject(&self) -> &str {
        self.0.as_deref().unwrap_or("The other computer")
    }

    fn already_removed(&self) {
        removal_reportln!("{} was already removed from your account.", self.subject());
        removal_reportln!("{ANOTHER_ENTRY}");
    }

    fn uncertain(&self, terminal: Option<TerminalRefusal>) -> DevicesError {
        DevicesError::RemovalUncertain {
            message: format!("It is not known whether {} was removed. Run `ck account devices list` before you try again.", self.inside()),
            terminal,
        }
    }

    fn other_error(&self, error: OtherRemovalError) -> Result<(), DevicesError> {
        use OtherRemovalRefusal as Row;

        let OtherRemovalError::Refused {
            row,
            error: refusal,
        } = error
        else {
            return Err(match error {
                OtherRemovalError::Uncertain => self.uncertain(None),
                OtherRemovalError::UncertainTerminal(terminal) => self.uncertain(Some(terminal)),
                OtherRemovalError::Handoff(machine::RemovalHandoffError::Output(error)) => {
                    DevicesError::Output(error)
                }
                other => DevicesError::SignedRemoval(other),
            });
        };
        let message = match row {
            Row::TargetNotFound => {
                removal_reportln!("The account entry of {} is already gone. {ANOTHER_ENTRY}", self.inside());
                return Ok(());
            }
            Row::Changed => "What would be removed has changed. Nothing was removed. Run the command again to review it.",
            Row::RemovalSelf => "The target is this computer. To remove its account key, run `ck account devices remove this-computer`. Nothing was removed.",
            Row::ConfirmationInvalid => "The confirmation does not fit or is too old. Nothing was removed. Run the command again.",
            Row::ConfirmationSpent => "The confirmation was already used. Check `ck account devices list` first.",
            Row::NotSupported => "The service does not support this removal now. Nothing was removed.",
            Row::MachineRevoked | Row::StartMachineRevoked => {
                return Err(DevicesError::RemovalRefused {
                    message: format!("This computer was removed from your account, so it cannot remove another one. This command did not remove {}.", self.inside()),
                    refusal,
                });
            }
            Row::StartMachineNotFound | Row::General => {
                return Err(DevicesError::SignedRemoval(OtherRemovalError::Refused { row, error: refusal }));
            }
        };
        Err(DevicesError::RemovalRefused {
            message: message.into(),
            refusal,
        })
    }

    fn show_signed_decision(&self, decision: &VerifiedOtherRemoval) {
        match decision.scope {
            RemovalScope::Account if linked_entries(&decision.entries) => {
                removal_reportln!(
                    "{} is removed from your account and from Connected Devices.",
                    self.subject()
                );
            }
            RemovalScope::Account => {
                removal_reportln!("{} is removed from your account.", self.subject())
            }
            RemovalScope::Entry => removal_reportln!(
                "The account entry of {} is removed. {ANOTHER_ENTRY}",
                self.inside()
            ),
        }
        if decision.removal.state == "retiring" {
            removal_reportln!("{FINAL_REMOVAL}");
        }
    }
}

fn linked_entries(entries: &[RemovalEntry]) -> bool {
    entries
        .iter()
        .any(|entry| matches!(entry, RemovalEntry::Rendezvous(_)))
}

fn required_removal_text(terminal: &impl Terminal, text: &str) -> Result<(), DevicesError> {
    terminal.show_list(text, true).map_err(DevicesError::Output)
}

fn show_removal_impact(
    terminal: &impl Terminal,
    name: &OtherComputer,
    impact: &RemovalImpact,
) -> Result<(), DevicesError> {
    let name = name.inside();
    let scope = match impact.scope {
        RemovalScope::Account if linked_entries(&impact.entries) => {
            format!("This removes {name} from your account and from Connected Devices.\n")
        }
        RemovalScope::Account => format!("This removes {name} from your account. Its entry in Connected Devices is already gone.\n"),
        RemovalScope::Entry => format!("This removes only the account entry of {name}. {ANOTHER_ENTRY}\n"),
    };
    required_removal_text(terminal, &scope)?;
    let further_machine_ids = impact
        .entries
        .iter()
        .skip(1)
        .filter_map(|entry| match entry {
            RemovalEntry::Machine(id) => Some(id.as_str()),
            RemovalEntry::Rendezvous(_) => None,
        })
        .collect::<Vec<_>>();
    if !further_machine_ids.is_empty() {
        required_removal_text(
            terminal,
            &format!(
                "Its other account entries go with it: {}.\n",
                further_machine_ids.join(", ")
            ),
        )?;
    }
    if impact.last_approver {
        required_removal_text(terminal, &format!("Once {name} has left your account, none of your devices can approve a new one. A new device then waits 48 hours after all warnings arrive, or up to 7 days.\n"))?;
    }
    Ok(())
}

fn confirm_changed_removal(
    terminal: &impl Terminal,
    name: &OtherComputer,
    before: &RemovalImpact,
    after: &RemovalImpact,
) -> Result<(), DevicesError> {
    required_removal_text(terminal, "This removal has changed since you signed in.\n")?;
    show_removal_impact(terminal, name, after)?;
    for line in changed_entries(&before.entries, &after.entries) {
        required_removal_text(terminal, &line)?;
    }
    if terminal.interactive() {
        required_removal_text(terminal, &format!("Remove {} now? [y/N]: ", name.inside()))?;
        let answer = removal_prompt(terminal, "").map_err(removal_stopped)?;
        if matches!(answer.trim(), "y" | "Y" | "yes" | "YES" | "Yes") {
            return Ok(());
        }
    } else {
        terminal
            .show_required_error("Run this command in a terminal to confirm.\n")
            .map_err(DevicesError::Output)?;
    }
    Err(DevicesError::Usage("Nothing was removed.".into()))
}

fn changed_entries(before: &[RemovalEntry], after: &[RemovalEntry]) -> Vec<String> {
    let left: Vec<_> = before
        .iter()
        .filter(|entry| !after.contains(entry))
        .collect();
    let joined: Vec<_> = after
        .iter()
        .filter(|entry| !before.contains(entry))
        .collect();
    let display_id = |id: &str| {
        let prefix: String = id.chars().take(8).collect();
        if before.iter().chain(after).any(|entry| {
            matches!(entry, RemovalEntry::Rendezvous(other) if other != id && other.starts_with(&prefix))
        }) {
            id.to_owned()
        } else {
            prefix
        }
    };
    if let ([RemovalEntry::Rendezvous(old)], [RemovalEntry::Rendezvous(new)]) =
        (left.as_slice(), joined.as_slice())
    {
        return vec![format!(
            "The entry in Connected Devices changed from {} to {}.\n",
            display_id(old),
            display_id(new)
        )];
    }
    let display_entry = |entry: &RemovalEntry| match entry {
        RemovalEntry::Machine(id) => format!("account entry {id}"),
        RemovalEntry::Rendezvous(id) => format!("Connected Devices entry {}", display_id(id)),
    };
    left.into_iter()
        .map(|entry| {
            format!(
                "No longer part of this removal: {}.\n",
                display_entry(entry)
            )
        })
        .chain(
            joined
                .into_iter()
                .map(|entry| format!("Now also part of this removal: {}.\n", display_entry(entry))),
        )
        .collect()
}

fn matching_names<'a>(names: ComputerNames<'a>, target: &str, jwt: &str) -> [Option<&'a str>; 2] {
    let account =
        (machine::nfc_name(&names.account_label(&[jwt])) == target).then_some(names.account);
    let connected = names.connected.filter(|_| {
        names
            .connected_label(&[jwt])
            .is_some_and(|shown| machine::nfc_name(&shown) == target)
    });
    [account, connected]
}

/// Whether `target` is the list's whole "name (other name)" for a computer with two names.
fn is_listed_pair(names: ComputerNames<'_>, target: &str, jwt: &str) -> bool {
    names.connected_label(&[jwt]).is_some() && machine::nfc_name(&names.shown(&[jwt])) == target
}

fn listed_name_matches(names: ComputerNames<'_>, target: &str, jwt: &str) -> bool {
    is_listed_pair(names, target, jwt)
        || matching_names(names, target, jwt)
            .into_iter()
            .any(|name| name.is_some())
}

fn ambiguous_computers<'a>(
    heading: &str,
    candidates: impl IntoIterator<Item = &'a MachineKey>,
    missing_own_id: Option<&str>,
    local: &DeviceNames,
    jwt: &str,
) -> DevicesError {
    let mut message =
        format!("{heading} Nothing was removed. Use a key ID from `ck account devices list`:");
    if let Some(id) = missing_own_id {
        message.push_str(&format!("\n  This computer ({id})"));
    }
    let mut seen = std::collections::HashSet::new();
    for key in candidates
        .into_iter()
        .filter(|key| seen.insert(&key.key_id))
    {
        let name = key.names(local).shown(&[jwt]);
        let added = local_time(key.created_at_ms);
        message.push_str(&format!("\n  {name} ({}) — added {added}", key.key_id));
    }
    DevicesError::Usage(message)
}

fn duplicate_removal_key() -> DevicesError {
    DevicesError::Usage(
        "The list of your computers has more than one entry for this key ID. Nothing was removed."
            .into(),
    )
}

fn resolve_computer<'a>(
    target: &str,
    keys: &'a [MachineKey],
    jwt: &str,
    local: &DeviceNames,
) -> Result<Option<&'a MachineKey>, DevicesError> {
    let target = &machine::nfc_name(target);
    let mut keys = live_keys(keys, jwt);
    if is_key_id(target) {
        // The list is only used to add a name. An exact key ID works without it.
        return Ok(keys.find(|key| key.key_id == *target));
    }
    // Room for both names and the brackets around the second.
    if display::text(target, 2 * COMPUTER_NAME_CHARS + 3) != *target {
        return Err(unknown_computer());
    }
    // Hidden characters can make two listed names look identical. Count all such rows
    // before checking whether the name is complete enough to select any one of them.
    let mut matching = keys.filter(|key| listed_name_matches(key.names(local), target, jwt));
    let key = matching.next().ok_or_else(unknown_computer)?;
    if let Some(other) = matching.next() {
        let candidates: Vec<_> = [key, other].into_iter().chain(matching).collect();
        if candidates.iter().all(|other| other.key_id == key.key_id) {
            return Err(duplicate_removal_key());
        }
        return Err(ambiguous_computers(
            "More than one computer has that name.",
            candidates,
            None,
            local,
            jwt,
        ));
    }
    let names = key.names(local);
    let complete = |name: &str| {
        display::text(name, COMPUTER_NAME_CHARS + 1).chars().count() <= COMPUTER_NAME_CHARS
    };
    let single = matching_names(names, target, jwt)
        .into_iter()
        .flatten()
        .any(complete);
    let pair = is_listed_pair(names, target, jwt)
        && complete(names.account)
        && names.connected.is_some_and(complete);
    if target == "[unavailable]" || !single && !pair {
        return Err(DevicesError::Usage(
            "The list doesn't show the full name. Nothing was removed. Use the key ID from `ck account devices list`.".into(),
        ));
    }
    Ok(Some(key))
}

/// Asks before a name removes the computer that the person is using.
fn confirm_this_computer(
    name: &str,
    last: bool,
    terminal: &impl Terminal,
) -> Result<(), DevicesError> {
    let computer = format!("\"{name}\"");
    if !terminal.interactive() {
        return Err(DevicesError::NameIsThisComputer { computer, last });
    }
    let last = if last {
        " It is also the last computer in your account."
    } else {
        ""
    };
    let answer = removal_prompt(terminal, &format!(
        "{computer} is this very computer, the one that you are using now.{last}\nRemove this computer from your account? [y/N]: "
    ))?;
    if matches!(answer.trim(), "y" | "Y" | "yes" | "YES" | "Yes") {
        Ok(())
    } else {
        Err(DevicesError::Usage(
            "Nothing was removed. To see your computers and their key IDs, run `ck account devices list`.".into(),
        ))
    }
}

pub(crate) const LAST_APPROVER_WARNING: &str = "Once this computer has left your account, none of your devices can approve a new one. A new device then waits 48 hours after all warnings arrive, or up to 7 days.\n";

fn confirm_last_approver_self_removal(terminal: &impl Terminal) -> Result<(), DevicesError> {
    if !terminal.interactive() {
        terminal
            .show_required_error(&format!(
                "{LAST_APPROVER_WARNING}Run this command in a terminal to confirm.\n"
            ))
            .map_err(DevicesError::Output)?;
        return Err(DevicesError::Usage("Nothing was removed.".into()));
    }
    terminal
        .show_list(LAST_APPROVER_WARNING, true)
        .map_err(DevicesError::Output)?;
    confirm_self_removal(terminal)
}

fn confirm_self_removal(terminal: &impl Terminal) -> Result<(), DevicesError> {
    const QUESTION: &str = "Remove this computer's account key now? [y/N]: ";
    terminal
        .show_list(QUESTION, true)
        .map_err(DevicesError::Output)?;
    let answer = removal_prompt(terminal, "")?;
    if matches!(answer.trim(), "y" | "Y" | "yes" | "YES" | "Yes") {
        Ok(())
    } else {
        Err(DevicesError::Usage("Nothing was removed.".into()))
    }
}

fn removal_prompt(terminal: &impl Terminal, label: &str) -> Result<String, DevicesError> {
    terminal.prompt(label).map_err(|error| match error {
        DevicesError::Flow(flow::FlowError::Io(error)) => DevicesError::Output(error),
        other => other,
    })
}

fn removal_stopped(error: DevicesError) -> DevicesError {
    match error {
        DevicesError::Output(_) | DevicesError::NotLookedUp(_) => error,
        other => DevicesError::RemovalStopped(Box::new(other)),
    }
}

fn removal_flow_error(error: flow::FlowError) -> DevicesError {
    match error {
        flow::FlowError::Io(error) => DevicesError::Output(error),
        other => removal_stopped(other.into()),
    }
}

fn invalid_removal_account() -> DevicesError {
    DevicesError::Usage("The account service returned a malformed or mismatched account reply. Nothing was removed.".into())
}

fn is_key_id(target: &str) -> bool {
    validate_ulid("key_id", target).is_ok()
}

fn lookup_failed(error: DevicesError) -> DevicesError {
    match error {
        DevicesError::Client(cause) | DevicesError::Machine(MachineError::Client(cause))
            if !matches!(cause, ClientError::Terminal(_)) =>
        {
            DevicesError::NotLookedUp(cause)
        }
        error => error,
    }
}

fn unknown_computer() -> DevicesError {
    DevicesError::Usage(
        "Computer not found. Use its exact name or key ID from `ck account devices list`. To remove a Connected Device, use `ck callosum devices remove`. Nothing was removed."
            .into(),
    )
}

fn approval_refusal(code: &str) -> DevicesError {
    DevicesError::Usage(
        refusal_next_step(code)
            .unwrap_or("the server refused this request")
            .to_owned(),
    )
}

#[derive(Clone, Copy)]
enum ApprovalPrompt<'a> {
    Device,
    ConnectedDevices(&'a ApprovalComparisonCode),
}

/// Approves this computer's own Connected Devices request, if it is still pending and
/// this vault can ask the person before signing.
pub(crate) async fn approve_connected_devices(
    client: &AccountClient,
    saved: &join_enroll::Saved,
    terminal: &impl Terminal,
) -> Result<bool, DevicesError> {
    let Ok(signer) = VaultSigner::from_env() else {
        return Ok(false);
    };
    if !signer.verifies_device_approvals() {
        return Ok(false);
    }
    let session = Session::load_with_signer(signer)?;
    let principal = session.principal(client).await?;
    let enrollments = principal.enrollments(client).await?;
    let Some(view) = enrollments.iter().find(|view| {
        view.enrollment_id == saved.enrollment_id
            && view.account == saved.account
            && view.state == "pending"
    }) else {
        return Ok(false);
    };
    let target = view
        .target()
        .map_err(|_| DevicesError::Approval(ApprovalError::Invalid))?;
    // Both sources use the same three groups of four digits.
    if target.code.to_string() != saved.code {
        return Err(DevicesError::CodeMismatch);
    }
    approve_view(
        client,
        &principal,
        session.signer,
        view,
        &target.approval_fingerprint,
        terminal,
        ApprovalPrompt::ConnectedDevices(&target.code),
    )
    .await?;
    Ok(true)
}

async fn approve_view(
    client: &AccountClient,
    principal: &Principal,
    signer: VaultSigner,
    view: &EnrollmentView,
    fingerprint: &str,
    terminal: &impl Terminal,
    prompt: ApprovalPrompt<'_>,
) -> Result<EnrollmentView, DevicesError> {
    // Never sign a challenge for a request that changed after its code was checked.
    let challenge = principal
        .challenge_enrollment(client, Action::Approve, view)
        .await
        .map_err(DevicesError::Approval)?;
    check_action_challenge(&challenge, view, Action::Approve, fingerprint)?;
    approve_with_interrupt(client, principal, signer, &challenge, terminal, prompt).await
}

async fn approve_with_interrupt(
    client: &AccountClient,
    principal: &Principal,
    signer: VaultSigner,
    challenge: &ActionChallenge,
    terminal: &impl Terminal,
    prompt: ApprovalPrompt<'_>,
) -> Result<EnrollmentView, DevicesError> {
    use crate::helper_io::RunError;

    let bytes = principal.action_bytes(Action::Approve, challenge)?;
    let mut interrupts = terminal_echo::interrupts().map_err(MachineError::Io)?;
    // Ctrl-C belongs to this question until it ends, and then has to end the program again:
    // the sign-in may go on and wait for another device.
    let _foreground = terminal_echo::ForegroundInterrupt::take_over();
    match prompt {
        ApprovalPrompt::Device => {
            terminal.show("The Credential Vault may now ask you to verify it's you.\n");
        }
        ApprovalPrompt::ConnectedDevices(code) => terminal.show(&format!(
            "This computer is in your account already, so you can connect it right here.\n  Code: {code}\nThe Credential Vault now asks you to verify it's you. Its question shows the same code.\n"
        )),
    }
    let interrupted = Arc::new(AtomicBool::new(false));
    let child_interrupt = Arc::clone(&interrupted);
    let mut signing = tokio::task::spawn_blocking(move || {
        signer.sign_device_approval_interruptibly(&bytes, &child_interrupt)
    });
    let signature = tokio::select! {
        biased;
        _ = interrupts.recv() => {
            interrupted.store(true, Ordering::Relaxed);
            // Wait for the worker to kill and reap ck-auth before ending this process.
            let _ = signing.await;
            approval_interrupted(prompt, false);
        }
        result = &mut signing => result.map_err(|_| ApprovalError::Machine(MachineError::Vault))?,
    };
    let signature = match signature {
        // A terminal can deliver Ctrl-C directly to ck-auth before we see it ourselves.
        Err(MachineError::VaultProcess(RunError::Interrupted)) => {
            approval_interrupted(prompt, false)
        }
        result => principal.check_approval_signature(result.map_err(ApprovalError::Machine)?)?,
    };

    let submitting = Cell::new(false);
    let submit = async {
        // Once the HTTP request is polled, the service might receive it even if we stop waiting.
        submitting.set(true);
        principal
            .submit_action(client, Action::Approve, challenge, signature)
            .await
    };
    tokio::select! {
        biased;
        _ = interrupts.recv() => approval_interrupted(prompt, submitting.get()),
        result = submit => result.map_err(operation_reply_error),
    }
}

fn approval_interrupted(prompt: ApprovalPrompt<'_>, submitting: bool) -> ! {
    let message = match (prompt, submitting) {
        (ApprovalPrompt::Device, false) => "Nothing was approved.",
        (ApprovalPrompt::Device, true) => OPERATION_UNCONFIRMED,
        (ApprovalPrompt::ConnectedDevices(_), false) => "Nothing was allowed. The request stays open: run `ck account login --pair` again to go on.",
        (ApprovalPrompt::ConnectedDevices(_), true) => "It isn't sure whether this was allowed. Run `ck account login --pair` again: it goes on from where things stand.",
    };
    cortexkit_cli_output::errln!("{message}");
    terminal_echo::end_by_interrupt();
}

const OPERATION_UNCONFIRMED: &str = "the requested outcome is unconfirmed; local enrollment state was kept. Run the command again to check the operation's state.";

fn operation_reply_error(error: ApprovalError) -> DevicesError {
    // The operation may have completed even if its reply was lost or unreadable.
    // Keep local recovery state and ask for a fresh view rather than claim success.
    match error {
        ApprovalError::Client(
            ClientError::MalformedResponse(_)
            | ClientError::ResponseTooLarge
            | ClientError::Transport(_),
        ) => DevicesError::OperationUnconfirmed,
        other => DevicesError::Approval(other),
    }
}

fn require_explicit_id(id: &str) -> Result<(), DevicesError> {
    validate_ulid("id", id).map_err(|_| {
        DevicesError::Usage(
            "give the exact 26-character id from `ck account devices list`; no default is used"
                .into(),
        )
    })
}

/// Accepts the code only when it is exactly the 12 digits `expected`, which this
/// computer derives from the request's public keys, in any of the three group forms.
/// The prompt never shows `expected`: the person copies the code from the joining
/// device. A mismatch, an empty answer and any override attempt all refuse.
pub fn confirm_code(expected: String, terminal: &impl Terminal) -> Result<(), DevicesError> {
    let typed = terminal
        .prompt("Type the 12-digit code shown on the new device's own screen to approve: ")?;
    let digits: String = typed.chars().filter(|c| !matches!(c, '-' | ' ')).collect();
    if digits.len() != 12 || !digits.bytes().all(|b| b.is_ascii_digit()) || digits != expected {
        return Err(DevicesError::CodeMismatch);
    }
    Ok(())
}

fn check_action_challenge(
    challenge: &ActionChallenge,
    view: &EnrollmentView,
    action: Action,
    fingerprint: &str,
) -> Result<(), DevicesError> {
    let unchanged = OperationContext::action(challenge) == OperationContext::enrollment(view)
        && challenge.action == action.word()
        && challenge.enrollment_version == view.state_version
        && challenge.target_approval_fingerprint == fingerprint;
    if unchanged {
        Ok(())
    } else {
        Err(DevicesError::Usage(
            "the request changed since it was shown, so nothing was signed. Run the command again to see the current request.".into(),
        ))
    }
}

fn check_removal_challenge(
    challenge: &RemovalChallenge,
    view: &RemovalView,
    action: RemovalAction,
) -> Result<(), DevicesError> {
    let target = view
        .target()
        .map_err(|_| DevicesError::Approval(ApprovalError::Invalid))?;
    let unchanged = OperationContext::removal(challenge) == OperationContext::removal_view(view)
        && challenge.action == action.word()
        && challenge.removal_version == view.state_version
        && challenge.target_approval_fingerprint == target.approval_fingerprint;
    if unchanged {
        Ok(())
    } else {
        Err(DevicesError::Usage(
            "the removal changed since it was shown, so nothing was signed. Run the command again."
                .into(),
        ))
    }
}

fn check_merge_challenge(challenge: &MergeChallenge, view: &MergeView) -> Result<(), DevicesError> {
    let unchanged = OperationContext::merge(challenge) == OperationContext::merge_view(view)
        && challenge.merge_version == view.state_version;
    if unchanged {
        Ok(())
    } else {
        Err(DevicesError::Usage(
            "the merge changed since it was shown, so nothing was signed. Run the command again."
                .into(),
        ))
    }
}

fn show_removal(view: &RemovalView, machine: &Machine) {
    show_lines(&Words::for_machine(machine).removal(view));
}

fn show_merge(view: &MergeView, machine: &Machine) {
    show_lines(&Words::for_machine(machine).merge(view));
}

fn show_lines(lines: &[String]) {
    println!();
    for line in lines {
        println!("{line}");
    }
}

/// A status read for a request this computer started but has not yet stored (its
/// token lives only in this process until the first save).
pub async fn enroll_status(
    client: &AccountClient,
    enrollment: &Enrollment,
) -> Result<EnrollmentStatus, DevicesError> {
    enrollment
        .status(client)
        .await
        .map_err(DevicesError::Approval)
}

impl From<crate::notice::ViewError> for DevicesError {
    fn from(error: crate::notice::ViewError) -> Self {
        match error {
            crate::notice::ViewError::Transcript(error) => DevicesError::Approval(error.into()),
            _ => DevicesError::Approval(ApprovalError::Invalid),
        }
    }
}

impl From<crate::device_transcript::TranscriptError> for DevicesError {
    fn from(error: crate::device_transcript::TranscriptError) -> Self {
        DevicesError::Approval(ApprovalError::Transcript(error))
    }
}

impl From<crate::device_scalar::ScalarError> for DevicesError {
    fn from(error: crate::device_scalar::ScalarError) -> Self {
        DevicesError::Approval(ApprovalError::Transcript(error.into()))
    }
}

impl From<io::Error> for DevicesError {
    fn from(_: io::Error) -> Self {
        DevicesError::NeedsTerminal
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn removal_refuses_account_names_that_look_the_same_in_the_list() {
        let key = |id: &str, label: &str| MachineKey {
            key_id: id.into(),
            public_key: String::new(),
            fingerprint: String::new(),
            label: label.into(),
            created_at_ms: 0,
            last_used_at_ms: None,
            revoked_at_ms: None,
            linked: status::Link::Unknown,
        };
        let a = "01ARZ3NDEKTSV4RRFFQ69G5FAY";
        let b = "01ARZ3NDEKTSV4RRFFQ69G5FAZ";
        let keys = [key(a, "Workstation"), key(b, "Work\u{ad}station")];
        let local = DeviceNames::default();
        let error = resolve_computer("Workstation", &keys, "", &local).unwrap_err();
        assert!(error
            .to_string()
            .contains("More than one computer has that name"));
        assert!(error.to_string().contains(a));
        assert!(error.to_string().contains(b));
        assert!(resolve_computer(b, &keys, "", &local).unwrap().is_some());
    }

    #[test]
    fn a_computer_is_found_by_a_name_written_in_either_unicode_form() {
        let key = |label: &str| MachineKey {
            key_id: "01ARZ3NDEKTSV4RRFFQ69G5FAZ".into(),
            public_key: String::new(),
            fingerprint: String::new(),
            label: label.into(),
            created_at_ms: 0,
            last_used_at_ms: None,
            revoked_at_ms: None,
            linked: status::Link::Unknown,
        };
        let local = DeviceNames::default();
        let (composed, decomposed) = ("B\u{fc}ro", "Bu\u{308}ro");
        for saved in [composed, decomposed] {
            for typed in [composed, decomposed] {
                let keys = [key(saved)];
                assert!(resolve_computer(typed, &keys, "", &local)
                    .unwrap()
                    .is_some());
            }
        }
        assert!(resolve_computer("Buro", &[key(composed)], "", &local).is_err());
    }
}
