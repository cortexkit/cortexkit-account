//! Why a computer wasn't added with a code, in words for people who don't know how it works.

use serde_json::{json, Value};

use super::steps::{detail, StepFailure};
use crate::{
    client::{certificate_fault_text, proxy_fault_text, ClientError},
    connected_devices::StepError,
    deletion::{self, TerminalRefusal},
    machine::{self, Error},
    pair_login::PairError,
};

#[derive(Debug, thiserror::Error)]
pub enum Refusal {
    #[error("No code was shown, because nobody confirmed on this computer. Nothing was changed.")]
    NotConfirmed,
    #[error("The codes were used up without adding this computer. Try again {}.", in_a_while(*.0))]
    TooManyCodes(Option<u64>),
    #[error("This computer wasn't added. You can try again.")]
    NotAdded,
    #[error(
        "This computer was taken out of your account again before it was ready. You can try again."
    )]
    TakenBack,
    #[error("This computer is in another account now. Take it out of that account first.")]
    InOtherAccount {
        account: Option<String>,
        account_name: Option<String>,
    },
    #[error("This computer is in your account and connected already.")]
    AlreadyAdded {
        account: String,
        account_name: Option<String>,
    },
    #[error(
        "CortexKit on this computer can't be added with a code yet. Update it, or sign in instead."
    )]
    Unsupported,
    #[error("This computer wasn't added, because the answers of your device and of CortexKit name different accounts. Nothing was changed.")]
    AccountsDiffer,
    #[error("This name can't be used for a computer. Take a shorter one, without | and without line breaks.")]
    InvalidName,
    #[error("This computer has no name. Give it one in the system settings, then try again.")]
    MissingName,
    #[error("This computer is no longer in your account.")]
    NotInAccount,
    /// Only the background asks before the time has come.
    #[error("{}", waits_text(*.0))]
    NotYet(Option<u64>),
    /// The time of a run in the background is over. The next one goes on.
    #[error("This computer is in your account, but isn't ready yet. It goes on by itself.")]
    Unfinished,
    /// The approval is here, but this computer isn't in the account yet.
    #[error("This computer is still being added to your account. Try again in a minute.")]
    StillJoining,
    /// `devices leave` has the person's yes, but the account service hasn't heard of it.
    #[error("This computer isn't out of your account yet, because CortexKit didn't answer. Check its internet connection, then run `ck account devices leave` again.")]
    StillLeaving,
    #[error("{}", client_text(.0))]
    Service(#[source] ClientError),
    #[error("{}", step_text(.0))]
    Step(#[source] StepError),
    #[error("{}", machine_text(.0))]
    Machine(#[source] Error),
    #[error("{}", pair_text(.0))]
    Pair(#[source] PairError),
}

impl From<ClientError> for Refusal {
    fn from(error: ClientError) -> Self {
        if super::service::is_unknown(&error) {
            Self::Unsupported
        } else {
            Self::Service(error)
        }
    }
}

impl From<StepError> for Refusal {
    fn from(error: StepError) -> Self {
        let StepError::Refused { code, .. } = &error else {
            return Self::Step(error);
        };
        let account = detail(&error, "account_id")
            .and_then(Value::as_str)
            .filter(|account| machine::ulid(account).is_ok())
            .map(str::to_owned);
        match code.as_str() {
            "not_confirmed" => Self::NotConfirmed,
            "too_many_codes" => {
                Self::TooManyCodes(detail(&error, "retry_after_s").and_then(Value::as_u64))
            }
            "in_other_account" => Self::InOtherAccount {
                account,
                account_name: None,
            },
            _ => Self::Step(error),
        }
    }
}

impl From<StepFailure> for Refusal {
    fn from(failure: StepFailure) -> Self {
        match failure {
            StepFailure::Unknown => Self::Unsupported,
            StepFailure::Step(error) => error.into(),
        }
    }
}

impl From<Error> for Refusal {
    fn from(error: Error) -> Self {
        match error {
            Error::Client(error) => Self::Service(error),
            Error::VaultDeclined => Self::NotConfirmed,
            error => Self::Machine(error),
        }
    }
}

impl From<PairError> for Refusal {
    fn from(error: PairError) -> Self {
        match error {
            PairError::Machine(error) => error.into(),
            PairError::Step(error) => error.into(),
            error => Self::Pair(error),
        }
    }
}

impl Refusal {
    pub fn code(&self) -> &'static str {
        match self {
            Self::NotConfirmed => "not_confirmed",
            Self::TooManyCodes(_) => "too_many_codes",
            Self::NotAdded | Self::TakenBack => "not_added",
            Self::InOtherAccount { .. } => "in_other_account",
            Self::AlreadyAdded { .. } => "already_added",
            Self::Unsupported => "new_computer_unsupported",
            Self::AccountsDiffer => "account_mismatch",
            Self::InvalidName => "invalid_machine_name",
            Self::MissingName => "missing_machine_name",
            Self::NotInAccount => "not_in_account",
            Self::NotYet(_) | Self::Unfinished => "nothing_to_resume",
            Self::StillJoining => "not_ready",
            Self::StillLeaving => "leave_incomplete",
            Self::Service(error) => client_code(error),
            Self::Step(error) => match error {
                StepError::Terminal(terminal) => terminal_code(*terminal),
                StepError::Refused { .. } => "connected_devices_refused",
                StepError::Unavailable { .. } => "connected_devices_unavailable",
                StepError::Failed { .. } => "connected_devices_failed",
                StepError::Invalid => "connected_devices_invalid",
            },
            Self::Machine(error) => match error {
                Error::EnrollmentBusy => "enrollment_busy",
                error if error.is_from_vault() => "vault_error",
                Error::State(_) => "state_error",
                Error::Io(_) => "io_error",
                Error::EnrollmentIdentityMismatch | Error::InvalidIdentity => "invalid_identity",
                Error::Invalid => "invalid_machine_response",
                Error::JoinRefused { .. } | Error::OtherHalfEnded => "join_refused",
                Error::JoinUnreadable => "join_unreadable",
                Error::JoinEnded { .. } => "join_ended",
                _ => "login_failed",
            },
            Self::Pair(error) => match error {
                PairError::EnrolledElsewhere => "in_other_account",
                PairError::TooManyComputers | PairError::TooManyDevices => "account_full",
                PairError::AccountGone(terminal) | PairError::HeldByDeletion(terminal) => {
                    terminal_code(*terminal)
                }
                PairError::UntrustedRendezvous => "untrusted_rendezvous",
                PairError::Mismatch => "pair_mismatch",
                PairError::ReplyLost => "pair_reply_lost",
                PairError::ReplyUnconfirmed(_)
                | PairError::NotReady(_)
                | PairError::TooManyRequests(_)
                | PairError::UnknownConflict(_) => "pair_reply_unconfirmed",
                PairError::DeviceReplaced
                | PairError::AlreadyJoined { .. }
                | PairError::AccountNotNamed
                | PairError::WaitsForAnother => "connected_devices_refused",
                _ => "service_refused",
            },
        }
    }

    /// Whether an answer is missing, so that the same thing can work a little later.
    pub(crate) fn is_without_an_answer(&self) -> bool {
        match self {
            Self::Service(error) => super::service::is_lost(error),
            Self::StillLeaving
            | Self::Step(StepError::Unavailable { .. })
            | Self::Pair(PairError::ReplyLost) => true,
            _ => false,
        }
    }

    pub fn retry_after_s(&self) -> Option<u64> {
        match self {
            Self::TooManyCodes(seconds) => *seconds,
            error => crate::client::Pause::from_error(error).map(|pause| pause.0),
        }
    }

    /// Members that only some refusals have.
    pub fn add_members(&self, line: &mut Value) {
        let (account, name) = match self {
            Self::InOtherAccount {
                account,
                account_name,
            } => (account.as_deref(), account_name),
            Self::AlreadyAdded {
                account,
                account_name,
            } => (Some(account.as_str()), account_name),
            Self::Pair(PairError::EnrolledElsewhere) => (None, &None),
            _ => return,
        };
        line["account"] = json!(account);
        line["account_name"] = json!(name);
    }

    pub fn exit_code(&self) -> i32 {
        if let Some(terminal) = TerminalRefusal::from_error(self) {
            return terminal.exit_code();
        }
        match self {
            Self::NotConfirmed
            | Self::TooManyCodes(_)
            | Self::NotAdded
            | Self::TakenBack
            | Self::InOtherAccount { .. }
            | Self::AlreadyAdded { .. }
            | Self::Unsupported
            | Self::AccountsDiffer
            | Self::NotInAccount
            | Self::Step(StepError::Refused { .. }) => 3,
            Self::NotYet(_)
            | Self::Unfinished
            | Self::StillJoining
            | Self::Step(StepError::Unavailable { .. }) => 4,
            _ => 1,
        }
    }
}

fn terminal_code(terminal: TerminalRefusal) -> &'static str {
    match terminal {
        TerminalRefusal::Deleted => deletion::ACCOUNT_DELETED,
        TerminalRefusal::Pending => deletion::DELETION_PENDING,
    }
}

fn client_code(error: &ClientError) -> &'static str {
    match error {
        ClientError::Terminal(terminal) => terminal_code(*terminal),
        ClientError::Transport(_) => "transport_error",
        ClientError::Api { code, .. } => match code.as_str() {
            "enroll_limit" | "key_limit" => "account_full",
            _ => "service_refused",
        },
        ClientError::ResponseTooLarge => "response_too_large",
        ClientError::MalformedResponse(_) | ClientError::InvalidCredential => "malformed_response",
        _ => "service_refused",
    }
}

fn in_a_while(seconds: Option<u64>) -> String {
    let (count, unit) = match seconds {
        None => return "later".into(),
        Some(seconds) if seconds <= 90 * 60 => (seconds.div_ceil(60).max(1), "minute"),
        Some(seconds) => (seconds.div_ceil(60 * 60), "hour"),
    };
    format!("in {count} {unit}{}", if count == 1 { "" } else { "s" })
}

fn waits_text(until_ms: Option<u64>) -> String {
    match until_ms {
        Some(ms) => format!(
            "This computer is in your account. For your safety it works with your other computers from {}, and there is nothing to do before.",
            crate::notice::local_time(ms)
        ),
        None => "Your device hasn't told CortexKit yet that this computer may join, so there is nothing to finish.".into(),
    }
}

fn deletion_text(terminal: TerminalRefusal) -> &'static str {
    match terminal {
        TerminalRefusal::Deleted => {
            "That account doesn't exist any more, so this computer wasn't added."
        }
        TerminalRefusal::Pending => "Your account is waiting to be deleted, so no computer can be added. Stop the deletion on another computer first.",
    }
}

fn client_text(error: &ClientError) -> String {
    let ClientError::Api { code, pause, .. } = error else {
        return match error {
            ClientError::Terminal(terminal) => deletion_text(*terminal).into(),
            ClientError::Transport(error) => {
                let reason = certificate_fault_text(error)
                    .or_else(|| proxy_fault_text(error).map(str::to_owned))
                    .unwrap_or_else(|| "Check its internet connection.".into());
                format!("This computer can't reach CortexKit right now. {reason} Then try again.")
            }
            _ => "This computer couldn't understand CortexKit's answer. Update CortexKit on this computer, then try again.".into(),
        };
    };
    let later = in_a_while(pause.map(|pause| pause.0));
    match code.as_str() {
        "rate_limited" => format!("New codes were asked for too often from this network. Try again {later}."),
        "add_busy" => format!("Too many computers are being added everywhere right now. Try again {later}."),
        "approval_unavailable" | "account_check_unavailable" | "exchange_disabled" => {
            format!("CortexKit can't add a computer to your account right now. Try again {later}.")
        }
        "account_not_active" => "Your account can't be used right now, so this computer wasn't added. Try again later.".into(),
        "enroll_limit" | "key_limit" => FULL.into(),
        "enrolled_elsewhere" => OTHER.into(),
        "enroll_conflict" | "key_already_enrolled" => IN_THE_LIST.into(),
        "key_retired" => "This computer was in an account before and needs a new key for it. Try again to get a new code.".into(),
        "add_not_found" | "add_conflict" | "auth_failed" | "signin_context_required" => {
            "The code can't be used any more. Try again to get a new one.".into()
        }
        "bad_request" | "invalid_request" | "label_invalid" => "CortexKit didn't understand this computer. Update CortexKit on this computer, then try again.".into(),
        _ => format!("CortexKit didn't add this computer. Try again {later}."),
    }
}

const FULL: &str = "Your account has no place left for another computer. Remove one that you don't use any more, then try again.";
const OTHER: &str = "This computer is in another account now. Take it out of that account first.";
const IN_THE_LIST: &str = "This computer is still in the list of your account. Remove it there on another computer, then try again.";

fn step_text(error: &StepError) -> String {
    match error {
        StepError::Terminal(terminal) => deletion_text(*terminal).into(),
        StepError::Unavailable { .. } => "CortexKit on this computer is still starting, or it doesn't run. Try again in a minute.".into(),
        StepError::Refused { code, message, .. }
            if matches!(code.as_str(), "account_key_unproven" | "account_key_mismatch") =>
        {
            message.clone()
        }
        StepError::Refused { code, .. } if code == "already_waiting" => {
            "This computer was added already, and that isn't finished yet. Check its internet connection, then try again in a minute.".into()
        }
        StepError::Refused { .. } | StepError::Failed { .. } => {
            "CortexKit on this computer couldn't get ready to be added. Restart it, then try again.".into()
        }
        StepError::Invalid => "The parts of CortexKit on this computer don't fit together. Update CortexKit, then try again.".into(),
    }
}

fn machine_text(error: &Error) -> String {
    match error {
        Error::EnrollmentBusy => "Another window is adding this computer or signing it in right now. Finish it there or close it, then try again.".into(),
        Error::VaultLocked | Error::VaultRefused | Error::VaultCannotAsk => error.to_string(),
        Error::Helper(_) => {
            "A part of CortexKit is missing on this computer. Run its Setup again, then try again.".into()
        }
        Error::Vault | Error::VaultKeyGone | Error::VaultProcess(_) => {
            "The Credential Vault on this computer didn't answer. Try again in a minute.".into()
        }
        Error::State(_) | Error::Io(_) => {
            "This computer couldn't save or read its own files. Check that its disk isn't full, then try again.".into()
        }
        Error::JoinRefused { code, message }
            if matches!(code.as_str(), "account_key_unproven" | "account_key_mismatch") =>
        {
            message.clone()
        }
        _ => "This computer couldn't finish joining your account. Try again: it goes on where it stopped.".into(),
    }
}

fn pair_text(error: &PairError) -> String {
    match error {
        PairError::EnrolledElsewhere => OTHER.into(),
        PairError::TooManyComputers | PairError::TooManyDevices => FULL.into(),
        PairError::AlreadyOnAccount => IN_THE_LIST.into(),
        PairError::AccountGone(terminal) | PairError::HeldByDeletion(terminal) => {
            deletion_text(*terminal).into()
        }
        PairError::NotReady(pause) | PairError::TooManyRequests(pause) => format!(
            "CortexKit can't add a computer to your account right now. Try again {}: this computer goes on where it stopped.",
            in_a_while(pause.map(|pause| pause.0))
        ),
        PairError::ReplyLost | PairError::ReplyUnconfirmed(_) | PairError::UnknownConflict(_) => {
            "CortexKit's answer didn't arrive. Try again: this computer goes on where it stopped.".into()
        }
        PairError::DeviceReplaced => error.to_string(),
        PairError::AccountNotNamed | PairError::UntrustedRendezvous | PairError::Mismatch => {
            step_text(&StepError::Invalid)
        }
        _ => "This computer couldn't be added. Try again later.".into(),
    }
}
