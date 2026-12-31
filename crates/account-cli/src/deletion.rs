//! Account deletion wire types and routes. The inbox and all deletion commands share this decoder.

use std::{io, path::Path};

use reqwest::{Method, StatusCode};
use serde::{de::DeserializeOwned, Deserialize, Deserializer, Serialize};
use serde_json::json;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::{
    client::{AccountClient, ClientError, RawReply},
    device_scalar::{decimal_string, small_integer, validate_decimal, validate_ulid},
    notice::{local_moment, local_time},
};

pub const NOTICE_KIND: &str = "account-deletion-v1";
pub const ACCOUNT_DELETED: &str = "account_deleted";
pub const DELETION_PENDING: &str = "account_deletion_pending";
pub const DELETED_MESSAGE: &str =
    "This account no longer exists. Run `ck account forget` to clear its account files and keys from this computer.";
pub const PENDING_MESSAGE: &str =
    "This account is being deleted. To cancel the deletion, run `ck account delete --cancel` on a connected computer.";

const PERSON_ROUTE: &str = "/v1/account/deletion";
const COMPUTER_ROUTE: &str = "/v1/machine/deletion";
const COMPUTER_CANCEL_ROUTE: &str = "/v1/machine/deletion/cancel";
pub const SIGN_IN_INTENT: &str = "account_delete";

pub const EXIT_ACCOUNT_DELETED: i32 = 5;
pub const EXIT_DELETION_PENDING: i32 = 6;
pub const EXIT_FORGET_REFUSED: i32 = 7;

const TOKEN_FILE: &str = "account.jwt";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CompletedSignIn {
    status: CompletedStatus,
    #[serde(deserialize_with = "secret")]
    pub account_jwt: Zeroizing<String>,
    #[serde(deserialize_with = "secret")]
    pub attestation: Zeroizing<String>,
}

#[derive(Deserialize)]
enum CompletedStatus {
    #[serde(rename = "complete")]
    Complete,
}

fn secret<'de, D: Deserializer<'de>>(d: D) -> Result<Zeroizing<String>, D::Error> {
    let value = Zeroizing::new(String::deserialize(d)?);
    if value.is_empty() {
        return Err(serde::de::Error::custom("empty sign-in credential"));
    }
    Ok(value)
}

impl CompletedSignIn {
    pub(crate) fn credentials(self) -> (Zeroizing<String>, Zeroizing<String>) {
        match self.status {
            CompletedStatus::Complete => (self.account_jwt, self.attestation),
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Pending,
    Cancelled,
    Erasing,
    Erased,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Hold {
    CoverageIncomplete,
    SecurityEmailUnavailable,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SignInMethod {
    Github,
    Google,
    Apple,
    Email,
    Passkey,
}

impl SignInMethod {
    fn label(self) -> &'static str {
        match self {
            Self::Github => "GitHub",
            Self::Google => "Google",
            Self::Apple => "Apple",
            Self::Email => "email code",
            Self::Passkey => "passkey",
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CancelReason {
    Requested,
    OrgAdminRequired,
}

fn ulid<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    let text = String::deserialize(d)?;
    validate_ulid("id", &text).map_err(serde::de::Error::custom)?;
    Ok(text)
}

fn positive_decimal<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    let text = String::deserialize(d)?;
    validate_decimal("state_version", &text, true).map_err(serde::de::Error::custom)?;
    Ok(text)
}

// With deserialize_with, Serde still rejects an absent member even when its value may be null.
fn nullable<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Option<T>, D::Error> {
    Option::deserialize(d)
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DeletionView {
    #[serde(deserialize_with = "ulid")]
    pub deletion_id: String,
    #[serde(deserialize_with = "ulid")]
    pub account: String,
    pub state: State,
    #[serde(deserialize_with = "positive_decimal")]
    pub state_version: String,
    #[serde(deserialize_with = "decimal_string")]
    pub created_at_ms: String,
    #[serde(deserialize_with = "decimal_string")]
    pub execute_after_ms: String,
    #[serde(deserialize_with = "nullable")]
    pub automatic_hold: Option<Hold>,
    pub requested_method: SignInMethod,
    #[serde(deserialize_with = "nullable")]
    pub cancel_reason: Option<CancelReason>,
}

fn shown_time(ms: &str) -> String {
    ms.parse().map(local_time).unwrap_or_else(|_| ms.into())
}

impl DeletionView {
    fn valid(&self) -> bool {
        (self.state == State::Cancelled) == self.cancel_reason.is_some()
    }

    fn computer_visible(&self) -> bool {
        self.valid() && matches!(self.state, State::Pending | State::Cancelled)
    }

    /// Whether this is the deletion `deletion_id` and it still waits.
    pub fn still_waits(&self, deletion_id: &str) -> bool {
        self.state == State::Pending && self.deletion_id == deletion_id
    }

    /// The request, once the deletion was cancelled. The complete list prints it above its
    /// cancellation, where the request alone would say that the account is about to be deleted.
    pub fn ended_line(&self) -> String {
        format!(
            "Account deletion was requested on {} and has been cancelled since.",
            shown_time(&self.created_at_ms)
        )
    }

    /// The end of this one request. A newer request can still be waiting.
    pub fn cancelled_line(&self) -> String {
        let reason = match self.cancel_reason {
            Some(CancelReason::OrgAdminRequired) => {
                " because you are the only admin of an organization with other members"
            }
            _ => "",
        };
        format!(
            "A deletion requested on {} was cancelled{reason}.",
            shown_time(&self.created_at_ms)
        )
    }

    /// For a computer that is in this account.
    pub fn lines(&self) -> Vec<String> {
        self.lines_with("To cancel, run `ck account delete --cancel`.")
    }

    /// `cancel` is the line about cancelling. It depends on where the person reads it,
    /// because `ck account delete --cancel` works only on a computer of the same account.
    pub fn lines_with(&self, cancel: &str) -> Vec<String> {
        let mut lines = match self.state {
            State::Pending => vec![format!(
                "Account deletion is pending (not before {}).",
                self.execute_after_ms
                    .parse()
                    .map_or_else(|_| self.execute_after_ms.clone(), local_moment)
            )],
            // Status shows this for days after the cancellation, so it must not read as if
            // something were still going on.
            State::Cancelled => {
                return vec![format!("{} Nothing is pending.", self.cancelled_line())];
            }
            State::Erasing => {
                return vec!["The account was deleted at once. Erasure is underway.".into()]
            }
            State::Erased => return vec!["The account has been erased.".into()],
        };
        lines.push(format!(
            "Requested using {} sign-in.",
            self.requested_method.label()
        ));
        if self.state == State::Pending {
            if let Some(hold) = self.automatic_hold {
                let reason = match hold {
                    Hold::CoverageIncomplete => "Some notices have not been accepted yet.",
                    // Every deletion starts with this hold, because the mail goes out up to a
                    // minute after the request. So it says nothing of a failure.
                    Hold::SecurityEmailUnavailable => "The security email hasn't been sent yet.",
                };
                lines.push(format!(
                    "{reason} The deletion time moves once the last hold clears."
                ));
            }
            lines.push(cancel.into());
        }
        lines
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum AppleRevocation {
    None,
    Offered,
    Ready,
}

impl AppleRevocation {
    fn valid(self, deletion: Option<&DeletionView>) -> bool {
        self == Self::None || deletion.is_some_and(|view| view.state == State::Pending)
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateReply {
    pub status: State,
    pub deletion: DeletionView,
    pub apple_revocation: AppleRevocation,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersonReply {
    #[serde(deserialize_with = "nullable")]
    pub deletion: Option<DeletionView>,
    pub apple_revocation: AppleRevocation,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ComputerReply {
    #[serde(deserialize_with = "nullable")]
    deletion: Option<DeletionView>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeletionNotice {
    #[serde(deserialize_with = "ulid")]
    pub notice_id: String,
    #[serde(deserialize_with = "decimal_string")]
    pub server_seq: String,
    kind: DeletionNoticeKind,
    #[serde(deserialize_with = "ulid")]
    pub operation_id: String,
    #[serde(deserialize_with = "positive_decimal")]
    pub state_version: String,
    pub deletion: DeletionView,
}

#[derive(Clone, Debug, Deserialize)]
enum DeletionNoticeKind {
    #[serde(rename = "account-deletion-v1")]
    AccountDeletion,
}

impl DeletionNotice {
    pub fn valid(&self) -> bool {
        self.deletion.computer_visible()
            && self.operation_id == self.deletion.deletion_id
            && self.state_version == self.deletion.state_version
    }

    pub fn kind(&self) -> &'static str {
        match self.kind {
            DeletionNoticeKind::AccountDeletion => NOTICE_KIND,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(tag = "error", rename_all = "snake_case", deny_unknown_fields)]
enum Refusal {
    StepUpRequired {},
    OrgAdminRequired {
        orgs: Vec<String>,
    },
    DeletionNotFound {},
    DeletionNotPending {},
    NotFound {},
    AccountDeleted {},
    AccountDeletionPending {},
    DevicePending {},
    ApprovalUnavailable {
        #[serde(deserialize_with = "small_integer")]
        retry_after_s: u64,
    },
    RateLimited {},
}

pub(crate) fn terminal_reply(status: StatusCode, body: &[u8]) -> Option<TerminalRefusal> {
    if !matches!(status, StatusCode::FORBIDDEN | StatusCode::CONFLICT) {
        return None;
    }
    match (status, serde_json::from_slice::<Refusal>(body).ok()?) {
        (StatusCode::FORBIDDEN, Refusal::AccountDeleted {}) => Some(TerminalRefusal::Deleted),
        (StatusCode::CONFLICT, Refusal::AccountDeletionPending {}) => {
            Some(TerminalRefusal::Pending)
        }
        _ => None,
    }
}

#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
pub enum TerminalRefusal {
    #[error("{DELETED_MESSAGE}")]
    Deleted,
    #[error("{PENDING_MESSAGE}")]
    Pending,
}

impl TerminalRefusal {
    pub fn exit_code(self) -> i32 {
        match self {
            Self::Deleted => EXIT_ACCOUNT_DELETED,
            Self::Pending => EXIT_DELETION_PENDING,
        }
    }

    pub fn from_error(mut error: &(dyn std::error::Error + 'static)) -> Option<Self> {
        loop {
            if let Some(terminal) = error.downcast_ref::<Self>() {
                return Some(*terminal);
            }
            error = error.source()?;
        }
    }
}

#[derive(Debug, Error)]
pub enum DeletionError {
    #[error("A fresh sign-in is required. Run `ck account delete` again.")]
    StepUpRequired,
    #[error("You are the only admin of these organizations with other members: {0}. To delete the account, dissolve the organizations or remove their other members first.")]
    OrgAdminRequired(String),
    #[error("There is no pending deletion to cancel.")]
    NotFound,
    #[error("The deletion isn't waiting any more. Nothing was changed.")]
    NotPending,
    #[error("Account deletion isn't available on the account service yet. Nothing was changed.")]
    NotSupported,
    #[error("{DELETED_MESSAGE}")]
    AccountDeleted,
    /// This computer has nothing of that account, so there is nothing to clear either.
    #[error("This account no longer exists, so there is nothing left to delete.")]
    AccountDeletedElsewhere,
    #[error("This computer is still waiting for approval. Try again once it is approved.")]
    DevicePending,
    #[error(
        "The account service cannot decide on the deletion right now. Try again in {0} seconds."
    )]
    Unavailable(u64),
    #[error("Too many deletion requests today. Try again in {0} seconds.")]
    RateLimited(u64),
    #[error("The account service returned an invalid deletion response.")]
    Invalid,
    /// The answer is about another account than `0`, the one that it was asked about.
    #[error("The account service answered about another account, so the result isn't confirmed. To check it, run `ck account status` on a computer that is in account {0}, or use the link in the email about the deletion.")]
    Unconfirmed(String),
    #[error(transparent)]
    Client(ClientError),
}

impl From<ClientError> for DeletionError {
    fn from(error: ClientError) -> Self {
        if matches!(error, ClientError::Terminal(TerminalRefusal::Deleted)) {
            Self::AccountDeleted
        } else {
            Self::Client(error)
        }
    }
}

impl DeletionError {
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::StepUpRequired => 8,
            Self::OrgAdminRequired(_) => 9,
            Self::NotFound => 10,
            Self::AccountDeleted | Self::AccountDeletedElsewhere => EXIT_ACCOUNT_DELETED,
            Self::Unavailable(_) => 11,
            Self::RateLimited(_) => 12,
            Self::NotSupported => 13,
            Self::NotPending
            | Self::DevicePending
            | Self::Invalid
            | Self::Unconfirmed(_)
            | Self::Client(_) => 1,
        }
    }

    pub fn lost_reply(&self) -> bool {
        matches!(self, Self::Client(ClientError::Transport(error)) if !error.is_builder())
    }
}

fn decode<T: DeserializeOwned>(reply: RawReply) -> Result<T, DeletionError> {
    if reply.status == StatusCode::OK {
        return serde_json::from_slice(&reply.body).map_err(|_| DeletionError::Invalid);
    }
    use DeletionError as E;
    use StatusCode as S;
    let refusal = serde_json::from_slice::<Refusal>(&reply.body).map_err(|_| E::Invalid)?;
    Err(match (reply.status, refusal) {
        (S::FORBIDDEN, Refusal::StepUpRequired {}) => E::StepUpRequired,
        (S::CONFLICT, Refusal::OrgAdminRequired { orgs }) => {
            E::OrgAdminRequired(orgs.join(", ").replace(char::is_control, "�"))
        }
        (S::NOT_FOUND, Refusal::DeletionNotFound {}) => E::NotFound,
        (S::CONFLICT, Refusal::DeletionNotPending {}) => E::NotPending,
        (S::NOT_FOUND, Refusal::NotFound {}) => E::NotSupported,
        (S::FORBIDDEN, Refusal::AccountDeleted {}) => E::AccountDeleted,
        (S::FORBIDDEN, Refusal::DevicePending {}) => E::DevicePending,
        (S::SERVICE_UNAVAILABLE, Refusal::ApprovalUnavailable { retry_after_s }) => {
            E::Unavailable(retry_after_s)
        }
        (S::TOO_MANY_REQUESTS, Refusal::RateLimited {}) => {
            E::RateLimited(reply.retry_after.ok_or(E::Invalid)?)
        }
        _ => E::Invalid,
    })
}

/// An unauthenticated read lets older servers say the route is absent before a person signs in.
/// A server with the route can refuse the probe for lack of a computer credential.
pub async fn check_route(client: &AccountClient) -> Result<(), DeletionError> {
    let reply = client
        .public_raw::<()>(Method::GET, COMPUTER_ROUTE, None)
        .await?;
    if reply.status == StatusCode::NOT_FOUND {
        return Err(DeletionError::NotSupported);
    }
    Ok(())
}

/// An answer about another account than the one that was asked about proves nothing.
pub fn confirm_account(view: &DeletionView, account: &str) -> Result<(), DeletionError> {
    if view.account == account {
        Ok(())
    } else {
        Err(DeletionError::Unconfirmed(account.into()))
    }
}

/// Requests the deletion of `account`, which the bearer is signed in to.
pub async fn request(
    client: &AccountClient,
    bearer: &str,
    attestation: &str,
    account: &str,
) -> Result<CreateReply, DeletionError> {
    post(client, bearer, attestation, &json!({}), account).await
}

/// Adds an Apple sign-in to the deletion `deletion`, so that the service can remove the
/// Apple link. The request names the deletion: without that, the service would start a new one
/// if this one was cancelled a moment ago. It answers `deletion_not_pending` instead.
pub async fn attach_apple(
    client: &AccountClient,
    bearer: &str,
    apple_attestation: &str,
    deletion: &DeletionView,
) -> Result<CreateReply, DeletionError> {
    let body = json!({"attach_to": deletion.deletion_id});
    post(client, bearer, apple_attestation, &body, &deletion.account).await
}

async fn post(
    client: &AccountClient,
    bearer: &str,
    attestation: &str,
    body: &serde_json::Value,
    account: &str,
) -> Result<CreateReply, DeletionError> {
    let reply: CreateReply = decode(
        client
            .machine_raw(
                Method::POST,
                PERSON_ROUTE,
                Some(body),
                Some(bearer),
                Some(attestation),
            )
            .await?,
    )?;
    if !matches!(reply.status, State::Pending | State::Erasing)
        || reply.status != reply.deletion.state
        || !reply.deletion.valid()
        || !reply.apple_revocation.valid(Some(&reply.deletion))
    {
        return Err(DeletionError::Invalid);
    }
    confirm_account(&reply.deletion, account)?;
    Ok(reply)
}

pub async fn read_person(
    client: &AccountClient,
    bearer: &str,
    account: &str,
) -> Result<PersonReply, DeletionError> {
    let reply: PersonReply = decode(
        client
            .machine_raw(Method::GET, PERSON_ROUTE, None, Some(bearer), None)
            .await?,
    )?;
    if reply
        .deletion
        .as_ref()
        .is_some_and(|view| !view.computer_visible())
        || !reply.apple_revocation.valid(reply.deletion.as_ref())
    {
        return Err(DeletionError::Invalid);
    }
    if let Some(view) = &reply.deletion {
        confirm_account(view, account)?;
    }
    Ok(reply)
}

pub async fn computer(
    client: &AccountClient,
    bearer: &str,
    cancel: bool,
) -> Result<Option<DeletionView>, DeletionError> {
    let (method, path, body) = if cancel {
        (Method::POST, COMPUTER_CANCEL_ROUTE, Some(json!({})))
    } else {
        (Method::GET, COMPUTER_ROUTE, None)
    };
    let reply: ComputerReply = decode(
        client
            .machine_raw(method, path, body.as_ref(), Some(bearer), None)
            .await?,
    )?;
    if reply
        .deletion
        .as_ref()
        .is_some_and(|view| !view.computer_visible() || (cancel && view.state != State::Cancelled))
    {
        return Err(DeletionError::Invalid);
    }
    Ok(reply.deletion)
}

/// The account that a saved account token names, if it can be read.
fn token_account(path: &Path) -> Option<String> {
    let bytes = crate::secret_file::with_state_file(path, |file| {
        crate::secret_file::read_state(&file, crate::secret_file::MAX_STATE_BYTES)
            .map(Zeroizing::new)
            .map_err(crate::machine::Error::Io)
    })
    .ok()?;
    let token = std::str::from_utf8(&bytes).ok()?.trim_end();
    let claims = crate::machine::jwt_claims(token).ok()?;
    claims["account_id"].as_str().map(str::to_owned)
}

/// The saved requests beside `machine_path` that belong to another account or another key than
/// `machine`, and an account token of another account. One that can't be read names neither, so
/// it isn't in the list: it is removed, because a request would stop every later sign-in.
fn foreign_files(machine_path: &Path, machine: &crate::machine::Machine) -> Vec<&'static str> {
    use crate::enrollment_state::{load, load_registration, load_run, registration_belongs_to};
    let (enrollment, registration) = ("enrollment.json", "pair-registration.json");
    let mut found = Vec::new();
    if token_account(&machine_path.with_file_name(TOKEN_FILE))
        .is_some_and(|account| account != machine.account)
    {
        found.push(TOKEN_FILE);
    }
    let path = machine_path.with_file_name(enrollment);
    let sign_in = load(&path).ok().flatten().is_some_and(|saved| {
        saved.account != machine.account || saved.ed25519_pubkey_hex != machine.public_key_hex
    });
    let run = load_run(&path).ok().flatten().is_some_and(|run| {
        run.account != machine.account || run.machine_public != machine.public_key_hex
    });
    if sign_in || run {
        found.push(enrollment);
    }
    if let Ok(Some(saved)) = load_registration(&machine_path.with_file_name(registration)) {
        if !registration_belongs_to(&saved, &machine.account, &machine.public_key_hex) {
            found.push(registration);
        }
    }
    let connected_devices = machine_path.with_file_name(crate::join_enroll::FILE_NAME);
    if crate::join_enroll::load(&connected_devices)
        .is_some_and(|saved| saved.account != machine.account)
    {
        found.push(crate::join_enroll::FILE_NAME);
    }
    found
}

/// Remove only the fixed files owned by this CLI, never files from --output or other tools. A
/// saved request or token of another account or key stays, and the returned list names it. `None`
/// means that this computer's record isn't `expected` any more, so nothing was removed.
/// The caller holds the `TransitionLock`, so no login changes a saved request meanwhile.
pub fn remove_account_files(
    machine_path: &Path,
    expected: &crate::machine::Machine,
) -> Result<Option<Vec<&'static str>>, crate::machine::Error> {
    use crate::machine::Machine;

    // Before the folder is locked below, because reading these files can take the same lock.
    let kept = foreign_files(machine_path, expected);

    #[cfg(unix)]
    let (parent, machine_leaf) = crate::secret_file::open_existing_parent(machine_path)?;
    #[cfg(unix)]
    crate::secret_file::lock_parent(&parent)?;
    #[cfg(unix)]
    let file = crate::enrollment_state::open_leaf(&parent, &machine_leaf)?;
    #[cfg(windows)]
    let parent = crate::secret_file::Parent::open(machine_path, false)?;
    #[cfg(windows)]
    let _lock = parent.lock()?;
    #[cfg(windows)]
    let file = crate::secret_file::open_checked(&parent.leaf(machine_path)?)?;

    // Login may have replaced the saved account while the confirmation was on screen.
    if Machine::load_opened(file)? != *expected {
        return Ok(None);
    }

    // `enrollment.json` and `machine.json` let the service confirm that this computer's
    // account was deleted. They go last, so that `forget` can be run again if another file
    // can't be removed. If one of these two can't be removed, a second `forget` could no longer
    // prove the deletion, so the message names the steps that are left instead.
    for name in [
        TOKEN_FILE,
        "pair-registration.json",
        crate::join_enroll::FILE_NAME,
        "relay.json",
        "computer-name.json",
        crate::new_computer::saved::PAGE_FILE,
        "enrollment.json",
        "machine.json",
    ]
    .into_iter()
    .filter(|name| !kept.contains(name))
    {
        #[cfg(unix)]
        let result = {
            use std::{ffi::CString, os::fd::AsRawFd};
            let name = CString::new(name).expect("fixed file name contains no nul");
            // SAFETY: the directory fd and C string are valid and no leaf symlink is followed.
            let rc = unsafe { libc::unlinkat(parent.as_raw_fd(), name.as_ptr(), 0) };
            if rc == 0 {
                Ok(())
            } else {
                Err(io::Error::last_os_error())
            }
        };
        #[cfg(windows)]
        let result = std::fs::remove_file(parent.leaf(Path::new(name))?);
        match result {
            Err(error) if error.kind() != io::ErrorKind::NotFound => {
                let next = match name {
                    "enrollment.json" => by_hand("enrollment.json and machine.json", expected),
                    "machine.json" => by_hand("machine.json", expected),
                    _ => "Remove it yourself, then run `ck account forget` again.".into(),
                };
                return Err(io::Error::new(
                    error.kind(),
                    format!(
                        "Could not remove {}: {error}. {next}",
                        machine_path.with_file_name(name).display()
                    ),
                )
                .into());
            }
            _ => {}
        }
    }
    Ok(Some(kept))
}

/// What is left to do for a person when `files`, the last ones, have to be deleted by hand.
fn by_hand(files: &str, machine: &crate::machine::Machine) -> String {
    let key = machine
        .vault_key_id
        .as_ref()
        .map_or_else(String::new, |id| {
            format!(" Then remove this computer's old key: ck auth remove --id {id}")
        });
    format!("Delete {files} in that folder yourself.{key}")
}
