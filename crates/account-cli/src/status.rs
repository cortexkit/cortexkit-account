//! The signed-in account and this computer, from local metadata and live service reads.
//!
//! A missing machine file is a signed-out state, not an error. Once local metadata
//! exists, service failures still produce a report so callers can distinguish a removed
//! computer from a temporary failure without ever displaying credentials.

use std::io::{self, IsTerminal, Write};

use cortexkit_cli_output::{errln, write_all, Report as OutputReport};
use reqwest::{Method, StatusCode};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

use crate::{
    callosum_account::{self, Account as ConnectedAccount},
    client::{is_printable_code, AccountClient, ClientError, Pause, RawReply, ReplyWithMetadata},
    connected_devices::DeviceNames,
    device_scalar::{validate_hex32, validate_ulid},
    devices::{self, DevicesError, Joining, JoiningRead, Session},
    display, enrollment_state,
    flow::LoginMethod,
    join_enroll,
    machine::{self, Machine},
    notice::local_time,
};

pub(crate) const SIGNED_OUT_MESSAGE: &str = "Not signed in. Run `ck account login`.";

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum MethodKind {
    Github,
    Google,
    Apple,
    Email,
    Passkey,
    #[serde(untagged)]
    Other(String),
}

impl MethodKind {
    fn plain_name(&self) -> &str {
        match self {
            Self::Github => "GitHub",
            Self::Google => "Google",
            Self::Apple => "Apple",
            Self::Email => "Email",
            Self::Passkey => "Passkey",
            Self::Other(name) => name,
        }
    }

    pub(crate) fn login_method(&self) -> Option<LoginMethod> {
        Some(match self {
            Self::Github => LoginMethod::Github,
            Self::Google => LoginMethod::Google,
            Self::Apple => LoginMethod::Apple,
            Self::Email => LoginMethod::Email,
            Self::Passkey => LoginMethod::Passkey,
            Self::Other(_) => return None,
        })
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct SignInMethod {
    pub kind: MethodKind,
    pub label: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct AccountSelf {
    pub account_id: String,
    pub created_at_ms: u64,
    pub methods: Vec<SignInMethod>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct KeyList {
    pub keys: Vec<MachineKey>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct MachineKey {
    pub key_id: String,
    pub public_key: String,
    pub fingerprint: String,
    pub label: String,
    pub created_at_ms: u64,
    pub last_used_at_ms: Option<u64>,
    pub revoked_at_ms: Option<u64>,
    #[serde(default, deserialize_with = "decode_link", skip_serializing)]
    pub(crate) linked: Link,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) enum Link {
    #[default]
    Unknown,
    Absent,
    Rendezvous(String),
}

impl Link {
    fn device_id(&self) -> Option<&str> {
        match self {
            Self::Rendezvous(id) => Some(id),
            _ => None,
        }
    }
}

fn decode_link<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Link, D::Error> {
    // An omitted member means the service didn't report the link. Null means no link.
    let value = Value::deserialize(deserializer)?;
    if value.is_null() {
        return Ok(Link::Absent);
    }
    if value.get("roster").and_then(Value::as_str) == Some("rendezvous") {
        if let Some(id) = value
            .get("device_id")
            .and_then(Value::as_str)
            .filter(|id| validate_hex32("device_id", id).is_ok())
        {
            return Ok(Link::Rendezvous(id.to_owned()));
        }
    }
    Ok(Link::Unknown)
}

impl MachineKey {
    pub(crate) fn has_link(&self) -> bool {
        self.linked.device_id().is_some()
    }

    pub(crate) fn names<'a>(&'a self, local: &'a DeviceNames) -> ComputerNames<'a> {
        ComputerNames {
            account: &self.label,
            connected: self.linked.device_id().and_then(|id| local.get(id)),
        }
    }
}

pub(crate) const COMPUTER_NAME_CHARS: usize = 64;

#[derive(Clone, Copy, Default)]
pub(crate) struct ComputerNames<'a> {
    pub(crate) account: &'a str,
    pub(crate) connected: Option<&'a str>,
}

impl ComputerNames<'_> {
    pub(crate) fn account_label(self, secrets: &[&str]) -> String {
        display::label(self.account, COMPUTER_NAME_CHARS, secrets)
    }

    pub(crate) fn connected_label(self, secrets: &[&str]) -> Option<String> {
        let label = display::label(self.connected?, COMPUTER_NAME_CHARS, secrets);
        (label != "[unavailable]").then_some(label)
    }

    pub(crate) fn shown(self, secrets: &[&str]) -> String {
        let account = self.account_label(secrets);
        match self.connected_label(secrets) {
            Some(connected) if connected != account => format!("{connected} ({account})"),
            _ => account,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Computer {
    pub label: String,
    #[serde(skip)]
    shown_name: Option<String>,
    pub key_id: Option<String>,
    pub created_at_ms: Option<u64>,
    pub last_used_at_ms: Option<u64>,
    pub revoked: bool,
}

impl Computer {
    fn local(machine: &Machine) -> Self {
        Self {
            label: crate::display::label(&machine.label, 64, &[]),
            shown_name: None,
            key_id: machine
                .key_id
                .as_ref()
                .filter(|id| machine::ulid(id).is_ok())
                .cloned(),
            created_at_ms: None,
            last_used_at_ms: None,
            revoked: false,
        }
    }

    fn live(key: &MachineKey, jwt: &str, show_connected_name: bool) -> Self {
        let names =
            DeviceNames::read(show_connected_name && key.has_link() && key.revoked_at_ms.is_none());
        let names = key.names(&names);
        Self {
            label: names.account_label(&[jwt]),
            shown_name: names.connected_label(&[jwt]).map(|_| names.shown(&[jwt])),
            key_id: Some(key.key_id.clone()),
            created_at_ms: Some(key.created_at_ms),
            last_used_at_ms: key.last_used_at_ms,
            revoked: key.revoked_at_ms.is_some(),
        }
    }

    fn shown_name(&self) -> &str {
        self.shown_name.as_deref().unwrap_or(&self.label)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ReportError {
    pub code: String,
    pub message: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Report {
    pub signed_in: bool,
    pub account_id: Option<String>,
    pub methods: Option<Vec<SignInMethod>>,
    pub computer: Option<Computer>,
    pub deletion: Option<crate::deletion::DeletionView>,
    pub reachable: bool,
    pub error: Option<ReportError>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub joining: Option<Joining>,
    /// Somebody still has to say on this computer that the account is the right one.
    #[serde(skip_serializing_if = "Option::is_none")]
    added_not_used: Option<crate::new_computer::NotUsed>,
    /// Only for a person; the JSON object doesn't have it.
    #[serde(skip)]
    pause: Option<Pause>,
    /// The service says that this computer's key is gone. Another refusal can carry the same
    /// code, so the code alone doesn't tell.
    #[serde(skip)]
    key_removed: bool,
}

impl Report {
    fn signed_out() -> Self {
        Self {
            signed_in: false,
            account_id: None,
            methods: None,
            computer: None,
            deletion: None,
            reachable: false,
            error: None,
            joining: None,
            added_not_used: None,
            pause: None,
            key_removed: false,
        }
    }

    fn joining(joining: Joining) -> Self {
        Self {
            joining: Some(joining),
            ..Self::signed_out()
        }
    }

    pub(crate) fn local(machine: &Machine) -> Self {
        Self {
            signed_in: true,
            account_id: (machine::ulid(&machine.account).is_ok()).then(|| machine.account.clone()),
            methods: None,
            computer: Some(Computer::local(machine)),
            deletion: None,
            reachable: false,
            error: None,
            joining: None,
            added_not_used: None,
            pause: None,
            key_removed: false,
        }
    }

    pub(crate) fn exit_code(&self) -> i32 {
        if self
            .error
            .as_ref()
            .is_some_and(|error| error.code == crate::deletion::ACCOUNT_DELETED)
        {
            return crate::deletion::EXIT_ACCOUNT_DELETED;
        }
        i32::from(self.error.is_some() && !self.deletion_status_unavailable())
    }

    fn deletion_status_unavailable(&self) -> bool {
        self.methods.is_some()
            && self
                .error
                .as_ref()
                .is_some_and(|error| error.code == DELETION_STATUS_UNAVAILABLE)
    }

    /// What can be said when this computer's own files or its vault can't be read.
    pub(crate) fn unread(error: &DevicesError) -> Self {
        use crate::deletion::TerminalRefusal;
        use machine::Error;
        if TerminalRefusal::from_error(error) == Some(TerminalRefusal::Deleted) {
            return Self::account_deleted();
        }
        let code = match error {
            DevicesError::Machine(
                Error::Vault
                | Error::VaultLocked
                | Error::VaultKeyGone
                | Error::Helper(_)
                | Error::VaultProcess(_),
            ) => "vault_error",
            _ => "state_error",
        };
        machine::state_path()
            .and_then(|path| Machine::load(&path))
            .ok()
            .filter(|machine| machine.key_id.is_some())
            .map_or_else(Self::signed_out, |machine| Self::local(&machine))
            .failure(code, error.to_string(), false)
    }

    fn account_deleted() -> Self {
        Self::signed_out().failure(
            crate::deletion::ACCOUNT_DELETED,
            crate::deletion::DELETED_MESSAGE.into(),
            true,
        )
    }

    fn failure(mut self, code: &str, message: String, reachable: bool) -> Self {
        self.methods = None;
        self.reachable = reachable;
        self.error = Some(ReportError {
            code: code.to_owned(),
            message,
        });
        self
    }

    fn removed(mut self, code: &str) -> Self {
        let message = format!(
            "This computer's account key was removed from account {}. Run `ck account login` to add it again.",
            self.account_id.as_deref().unwrap_or("unknown")
        );
        if let Some(computer) = &mut self.computer {
            computer.revoked = code == "machine_revoked";
        }
        self.key_removed = true;
        self.failure(code, message, true)
    }
}

const DELETION_STATUS_UNAVAILABLE: &str = "deletion_status_unavailable";
const DELETION_STATUS_MESSAGE: &str = "Deletion status: unavailable";

pub(crate) async fn read_account(
    client: &AccountClient,
    jwt: &str,
) -> Result<AccountSelf, ClientError> {
    client
        .machine_request(Method::GET, "/v1/machine/account", None, Some(jwt), None)
        .await
}

/// A discovery read retains the reply separately from the account it documents.
pub enum AccountRead {
    Available {
        account: AccountSelf,
        response: ReplyWithMetadata,
    },
    NotSupported {
        response: ReplyWithMetadata,
    },
}

/// Reads the account for removal discovery. Only the exact endpoint-not-found
/// response allows an older service to proceed without an account object.
pub async fn read_account_with_metadata(
    client: &AccountClient,
    jwt: &str,
) -> Result<AccountRead, ClientError> {
    let response = client
        .machine_raw_with_metadata(Method::GET, "/v1/machine/account", None, Some(jwt), None)
        .await?;
    let body = &response.reply.body;
    match response.reply.status {
        StatusCode::OK => {
            let account = decode_account_object(body).map_err(ClientError::MalformedResponse)?;
            Ok(AccountRead::Available { account, response })
        }
        StatusCode::NOT_FOUND if endpoint_not_found(body) => {
            Ok(AccountRead::NotSupported { response })
        }
        _ => Err(response.reply.api_error()),
    }
}

fn decode_account_object(body: &[u8]) -> serde_json::Result<AccountSelf> {
    let value: serde_json::Value = serde_json::from_slice(body)?;
    if !value.is_object()
        || !value["methods"]
            .as_array()
            .is_some_and(|rows| rows.iter().all(serde_json::Value::is_object))
    {
        return Err(serde::de::Error::custom(
            "expected an account object with method objects",
        ));
    }
    // Decode the original body so serde still rejects duplicate members that a Value folds into one.
    serde_json::from_slice(body)
}

fn endpoint_not_found(body: &[u8]) -> bool {
    // Allow formatting whitespace, not escaped spellings, additional members or trailing data.
    let Ok(mut rest) = std::str::from_utf8(body) else {
        return false;
    };
    const JSON_SPACE: [char; 4] = [' ', '\t', '\r', '\n'];
    for token in ["{", "\"error\"", ":", "\"not_found\"", "}"] {
        let Some(next) = rest.trim_start_matches(JSON_SPACE).strip_prefix(token) else {
            return false;
        };
        rest = next;
    }
    rest.trim_start_matches(JSON_SPACE).is_empty()
}

pub(crate) async fn read_keys(client: &AccountClient, jwt: &str) -> Result<KeyList, ClientError> {
    client
        .machine_request(Method::GET, "/v1/machine/keys", None, Some(jwt), None)
        .await
}

pub(crate) async fn read_linked_keys(
    client: &AccountClient,
    jwt: &str,
) -> Result<KeyList, ClientError> {
    read_linked_key_reply(client, jwt)
        .await
        .map(|(list, _)| list)
}

async fn read_linked_key_reply(
    client: &AccountClient,
    jwt: &str,
) -> Result<(KeyList, RawReply), ClientError> {
    let reply = client
        .machine_raw(
            Method::GET,
            "/v1/machine/keys?linked=1",
            None,
            Some(jwt),
            None,
        )
        .await?;
    // Older services may reject the query. Only then retry without it.
    let legacy = matches!(
        reply.status,
        StatusCode::BAD_REQUEST | StatusCode::NOT_FOUND
    );
    let reply = if legacy {
        client
            .machine_raw(Method::GET, "/v1/machine/keys", None, Some(jwt), None)
            .await?
    } else {
        reply
    };
    if !reply.status.is_success() {
        return Err(reply.api_error());
    }
    let mut list: KeyList =
        serde_json::from_slice(&reply.body).map_err(ClientError::MalformedResponse)?;
    if legacy {
        for key in &mut list.keys {
            key.linked = Link::Unknown;
        }
    }
    Ok((list, reply))
}

pub(crate) struct RemovalKeyList {
    pub keys: Vec<MachineKey>,
    explicit_live_rows: Vec<bool>,
}

impl RemovalKeyList {
    pub fn validates_target(&self, key_id: &str) -> bool {
        self.keys
            .iter()
            .zip(&self.explicit_live_rows)
            .any(|(key, explicit_live)| {
                *explicit_live
                    && key.key_id == key_id
                    && validate_ulid("key_id", &key.key_id).is_ok()
                    && validate_hex32("public_key", &key.public_key).is_ok()
                    && machine::unhex(&key.public_key, 32)
                        .is_ok_and(|bytes| machine::hash(&bytes) == key.fingerprint)
            })
    }
}

/// Keeps the row-shape evidence from the original list. The legacy decoder is
/// more permissive, but a signed removal needs an independently identified live key.
pub(crate) async fn read_keys_for_removal(
    client: &AccountClient,
    jwt: &str,
) -> Result<RemovalKeyList, ClientError> {
    let (list, reply) = read_linked_key_reply(client, jwt).await?;
    let body = serde_json::from_slice::<serde_json::Value>(&reply.body).ok();
    let explicit_live_rows = body
        .as_ref()
        .and_then(|body| body.get("keys").or_else(|| body.get(0)))
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .map(|row| {
            row.get("revoked_at_ms")
                .is_some_and(serde_json::Value::is_null)
        })
        .collect();
    Ok(RemovalKeyList {
        keys: list.keys,
        explicit_live_rows,
    })
}

/// Checks a sign-in request without collecting the account key or opening the vault.
pub(crate) async fn read_joining(
    client: &AccountClient,
    machine: &Machine,
    read: JoiningRead,
) -> Result<Option<Report>, DevicesError> {
    // A request that waits is reported without the vault, which may be closed.
    let enrollment_path = enrollment_state::path()?;
    if let Some(pending) = enrollment_state::load(&enrollment_path)?
        .filter(|pending| enrollment_state::belongs_to(pending, machine))
    {
        let joining = devices::joining(client, machine, &enrollment_path, pending, read).await;
        return Ok(Some(joining.map_or_else(
            |error| match error {
                // This computer was never in that account.
                ClientError::Terminal(crate::deletion::TerminalRefusal::Deleted) => {
                    Report::signed_out().failure(
                        crate::deletion::ACCOUNT_DELETED,
                        machine::what_ended_request(&error).to_string(),
                        true,
                    )
                }
                error => service_failure(Report::signed_out(), error),
            },
            Report::joining,
        )));
    }
    if machine.key_id.is_none() {
        return Ok(unanswered(machine)?.map(Report::joining));
    }
    Ok(None)
}

/// Reads local state and, when possible, refreshes it from the account service.
/// Local metadata and vault failures remain ordinary errors, which `run` puts into the JSON
/// object if one was asked for; HTTP refusals and
/// transport failures become a report because they have a defined human/JSON rendering.
pub async fn report(client: &AccountClient) -> Result<Report, DevicesError> {
    report_with_options(client, false, false).await
}

async fn report_with_options(
    client: &AccountClient,
    show_local_approval: bool,
    check_pair: bool,
) -> Result<Report, DevicesError> {
    if let Some(joining) = crate::new_computer::joining().await? {
        return Ok(Report::joining(joining));
    }
    let machine = match Machine::load(&machine::state_path()?) {
        Ok(machine) => machine,
        Err(machine::Error::NotEnrolled) => return Ok(Report::signed_out()),
        Err(error) => return Err(error.into()),
    };
    if let Some(report) = read_joining(
        client,
        &machine,
        JoiningRead::Status {
            show_local_approval,
            check_pair,
        },
    )
    .await?
    {
        return Ok(report);
    }
    if machine.key_id.is_none() {
        return Ok(Report::signed_out());
    }
    let session = Session::load()?;
    let machine = session.machine.clone();
    let mut local = Report::local(&machine);
    let Some(key_id) = machine.key_id.as_deref() else {
        return Err(session.waiting(client).await);
    };

    let jwt = match machine
        .exchange(client, &session.signer, machine::ACCOUNT_AUD)
        .await
    {
        Ok(jwt) => jwt,
        Err(machine::Error::Client(error)) => return Ok(service_failure(local, error)),
        Err(error) => return Err(error.into()),
    };
    if let Some(computer) = &mut local.computer {
        computer.label = crate::display::label(&machine.label, 64, &[&jwt]);
    }
    let account = match read_account(client, &jwt).await {
        Ok(account) => account,
        Err(error) => return Ok(service_failure(local, error)),
    };
    if account.account_id != machine.account
        || machine::ulid(&account.account_id).is_err()
        || crate::display::contains_secret(&account.account_id, &[&jwt])
    {
        return Ok(local.failure(
            "invalid_response",
            "the service returned a different account".into(),
            true,
        ));
    }
    // The name that Alfonso shows needs the key's link to Connected Devices, which the service
    // sends only if it is asked for. The JSON object doesn't have that name.
    let keys = if show_local_approval {
        read_linked_keys(client, &jwt).await
    } else {
        read_keys(client, &jwt).await
    };
    let keys = match keys {
        Ok(keys) => keys,
        Err(error) => return Ok(service_failure(local, error)),
    };
    let Some(key) = keys.keys.iter().find(|key| {
        key.key_id == key_id
            && machine::ulid(&key.key_id).is_ok()
            && !crate::display::contains_secret(&key.key_id, &[&jwt])
    }) else {
        return Ok(local.removed("machine_not_found"));
    };

    let mut live = local;
    live.computer = Some(Computer::live(key, &jwt, show_local_approval));
    if key.revoked_at_ms.is_some() {
        return Ok(live.removed("machine_revoked"));
    }
    live.account_id = Some(account.account_id);
    live.methods = Some(
        account
            .methods
            .into_iter()
            .map(|mut method| {
                method.label = crate::display::label(&method.label, 254, &[&jwt]);
                if let MethodKind::Other(name) = &mut method.kind {
                    if !is_printable_code(name) || crate::display::contains_secret(name, &[&jwt]) {
                        *name = "unknown".into();
                    }
                }
                method
            })
            .collect(),
    );
    live.reachable = true;
    use crate::deletion::{self, DeletionError};
    let deletion = match deletion::computer(client, &jwt, false).await {
        // The lines about it name a command for this computer's own account.
        Ok(Some(view)) => deletion::confirm_account(&view, &machine.account).map(|()| Some(view)),
        read => read,
    };
    live.deletion = match deletion {
        Ok(view) => view,
        Err(DeletionError::AccountDeleted) => return Ok(Report::account_deleted()),
        Err(_) => {
            // The account and its key were both read successfully. A failed optional
            // deletion read must not hide that information or make the account unreachable.
            live.error = Some(ReportError {
                code: DELETION_STATUS_UNAVAILABLE.into(),
                message: DELETION_STATUS_MESSAGE.into(),
            });
            None
        }
    };
    Ok(live)
}

/// A request that was sent without getting an answer. Only the next login can find out what
/// became of it. After a request has ended, `machine.json` stays without a key ID, and that
/// alone doesn't count as a request.
fn unanswered(machine: &Machine) -> Result<Option<Joining>, machine::Error> {
    let registration =
        enrollment_state::load_registration(&enrollment_state::registration_path()?)?;
    let message = if registration.is_some_and(|sent| {
        enrollment_state::registration_belongs_to(&sent, &machine.account, &machine.public_key_hex)
            && !sent.is_too_late()
    }) {
        machine::Error::ResumePair.to_string()
    } else if machine.enrollment_jti.is_some() {
        "This computer's sign-in isn't finished yet. Run `ck account login` to finish it.".into()
    } else {
        return Ok(None);
    };
    Ok(Some(Joining {
        state: devices::JoiningState::Unknown,
        account_id: machine.account.clone(),
        by_itself_at_ms: None,
        message,
        refusal: None,
    }))
}

pub(crate) fn service_failure(local: Report, error: ClientError) -> Report {
    match error {
        ClientError::Terminal(crate::deletion::TerminalRefusal::Deleted) => {
            Report::account_deleted()
        }
        ClientError::Terminal(crate::deletion::TerminalRefusal::Pending) => local.failure(
            crate::deletion::DELETION_PENDING,
            crate::deletion::PENDING_MESSAGE.into(),
            true,
        ),
        ClientError::Api {
            status,
            code,
            pause,
        } => {
            if crate::machine::refusal_ends_key(status, &code) {
                local.removed(&code)
            } else {
                let reason = crate::client::refusal_sentence(&code, pause)
                    .unwrap_or("The account service refused the request.");
                let message = format!("{reason} (HTTP {})", status.as_u16());
                Report {
                    pause,
                    ..local.failure(&code, message, true)
                }
            }
        }
        ClientError::Transport(error) => {
            let reason = if let Some(text) = crate::client::certificate_fault_text(&error) {
                text
            } else if let Some(text) = crate::client::proxy_fault_text(&error) {
                text.into()
            } else if error.is_timeout() {
                "request timed out".into()
            } else {
                "connection failed".into()
            };
            local.failure("unreachable", reason, false)
        }
        ClientError::MalformedResponse(_) => {
            local.failure("invalid_response", "malformed JSON response".into(), true)
        }
        ClientError::ResponseTooLarge => {
            local.failure("invalid_response", "response exceeded 1 MiB".into(), true)
        }
        _ => local.failure(
            "invalid_response",
            "the client could not decode the service response".into(),
            false,
        ),
    }
}

/// Prints one report and returns the process exit code. Bare `ck account` uses the
/// same renderer and adds only the documented help hint.
pub async fn run(client: &AccountClient, json: bool, bare: bool) -> Result<i32, DevicesError> {
    debug_assert!(!(json && bare));
    let mut report = match report_with_options(client, !json, !bare).await {
        Err(error) if json => Report::unread(&error),
        report => report?,
    };
    let exit_code = report.exit_code();
    let outside = report.key_removed
        || matches!(&report.joining, Some(joining) if joining.state == devices::JoiningState::Cancelled);
    if !outside {
        report.added_not_used = crate::new_computer::not_used().await;
    }
    let delivery = if json {
        let mut text =
            serde_json::to_string(&report).expect("status report serialization cannot fail");
        text.push('\n');
        write_all(text.as_bytes())
    } else {
        let connected = if report.joining.is_none()
            && (io::stdout().is_terminal() || crate::flow::terminal_assumed())
        {
            callosum_account::read().await
        } else {
            None
        };
        write_human(&report, bare, connected)
    };
    if let Err(error) = delivery {
        let error = DevicesError::Output(error);
        if exit_code == 0 {
            return Err(error);
        }
        errln!("ck account: {error}");
    }
    Ok(exit_code)
}

fn write_human(report: &Report, bare: bool, connected: Option<ConnectedAccount>) -> io::Result<()> {
    let connected_requests_pair = matches!(connected, Some(ConnectedAccount::SignedOut));
    let connected = connected_line(connected, report);
    let mut output = OutputReport::new(io::stdout().lock());
    print_human(&mut output, report)?;
    if report.key_removed
        || (!report.signed_in && report.joining.is_none() && report.error.is_none())
    {
        // The Connected Devices signed-out line already gives the same next step.
        if !connected_requests_pair {
            writeln!(output, "{}", crate::login_choice::PAIR_TIP)?;
        }
    }
    if let Some(line) = connected {
        writeln!(output, "{line}")?;
    }
    if report.added_not_used.is_some() {
        writeln!(
            output,
            "This computer isn't used yet: run `ck setup join` to finish adding it."
        )?;
    }
    if let Some(pause) = report.pause {
        writeln!(output, "{pause}")?;
    }
    if bare {
        writeln!(output, "Run `ck account --help` for other commands.")?;
    }
    output.flush()
}

fn connected_line(connected: Option<ConnectedAccount>, report: &Report) -> Option<&'static str> {
    let own_account = report.account_id.as_deref();
    match connected? {
        ConnectedAccount::Joined(account) if own_account.is_some_and(|own| own != account) => {
            Some("Connected Devices uses a different account on this computer.")
        }
        ConnectedAccount::Joined(_) => None,
        ConnectedAccount::SignedOut
            if report.signed_in && !report.key_removed
                && own_account.is_some_and(connected_request_is_saved) =>
        {
            Some("Connected Devices hasn't finished signing in on this computer. Run `ck account login --pair` to see where it stands.")
        }
        ConnectedAccount::SignedOut => Some("Connected Devices is signed out on this computer. Run `ck account login --pair` to connect it to your other devices."),
        ConnectedAccount::Deleted => Some("Connected Devices still belongs to a deleted account on this computer."),
        ConnectedAccount::InvalidCredential => Some("Connected Devices can't read its sign-in on this computer."),
    }
}

fn connected_request_is_saved(account: &str) -> bool {
    // Join status can collect an approval; the saved request is enough to explain this state.
    join_enroll::path()
        .ok()
        .and_then(|path| join_enroll::load(&path))
        .is_some_and(|saved| saved.account == account)
}

fn print_human(output: &mut impl Write, report: &Report) -> io::Result<()> {
    if !report.signed_in {
        if let Some(joining) = &report.joining {
            writeln!(output, "{}", joining.message())?;
        } else if let Some(error) = &report.error {
            writeln!(output, "{}", error.message)?;
        } else {
            writeln!(output, "{SIGNED_OUT_MESSAGE}")?;
        }
        return Ok(());
    }
    if let Some(error) = &report.error {
        if report.key_removed {
            return writeln!(output, "{}", error.message);
        }
    }

    let account = report.account_id.as_deref().unwrap_or("unknown");
    let computer = report.computer.as_ref();
    if let Some(error) = report
        .error
        .as_ref()
        .filter(|_| !report.deletion_status_unavailable())
    {
        return writeln!(
            output,
            "Signed in to CortexKit account {account} as \"{}\" ({}: {})",
            computer.map_or("unknown", Computer::shown_name),
            if report.reachable {
                "the account service answered with an error"
            } else {
                "couldn't reach the account service"
            },
            error.message
        );
    }

    writeln!(output, "Signed in to CortexKit account {account}")?;
    let methods = report.methods.as_deref().unwrap_or_default();
    if methods.is_empty() {
        writeln!(output, "  Sign-in methods: none")?;
    } else {
        // One method per line: an account can carry several addresses, and a single
        // comma-separated line wraps unreadably in a terminal.
        writeln!(output, "  Sign-in methods:")?;
        let width = methods
            .iter()
            .filter(|method| !is_generic_label(&method.label))
            .map(|method| method.kind.plain_name().len())
            .max()
            .unwrap_or(0);
        for method in methods {
            writeln!(output, "    {}", format_method(method, width))?;
        }
    }
    if let Some(computer) = computer {
        let now_ms = machine::now_ms();
        let mut line = format!("  This computer: \"{}\"", computer.shown_name());
        if let Some(created_at_ms) = computer.created_at_ms {
            line.push_str(&format!(", added {}", format_date(created_at_ms, now_ms)));
        }
        if let Some(last_used_at_ms) = computer.last_used_at_ms {
            line.push_str(&format!(
                ", last used {}",
                format_date(last_used_at_ms, now_ms)
            ));
        }
        writeln!(output, "{line}")?;
    }
    if let Some(deletion) = &report.deletion {
        for line in deletion.lines() {
            writeln!(output, "  {line}")?;
        }
    } else if report.deletion_status_unavailable() {
        writeln!(output, "{DELETION_STATUS_MESSAGE}")?;
    }
    Ok(())
}

fn format_method(method: &SignInMethod, width: usize) -> String {
    if !matches!(method.kind, MethodKind::Other(_)) && is_generic_label(&method.label) {
        method.label.clone()
    } else {
        format!("{:<width$}  {}", method.kind.plain_name(), method.label)
    }
}

fn is_generic_label(label: &str) -> bool {
    label == "GitHub account"
        || label == "Passkey"
        || label.strip_suffix(" passkeys").is_some_and(|count| {
            !count.is_empty() && count.bytes().all(|byte| byte.is_ascii_digit())
        })
}

fn format_date(ms: u64, now_ms: u64) -> String {
    let Some(date) = local_day(ms) else {
        return format!("{ms} (Unix milliseconds)");
    };
    if let (Some(day), Some(today)) = (
        day_number(&date),
        local_day(now_ms).and_then(|day| day_number(&day)),
    ) {
        match today - day {
            0 => return "today".into(),
            1 => return "yesterday".into(),
            _ => {}
        }
    }
    let month = match &date[5..7] {
        "01" => "Jan",
        "02" => "Feb",
        "03" => "Mar",
        "04" => "Apr",
        "05" => "May",
        "06" => "Jun",
        "07" => "Jul",
        "08" => "Aug",
        "09" => "Sep",
        "10" => "Oct",
        "11" => "Nov",
        "12" => "Dec",
        _ => return date,
    };
    format!(
        "{} {} {}",
        date[8..10].trim_start_matches('0'),
        month,
        &date[..4]
    )
}

/// Reuses the notice formatter's platform local-time rules and returns its ISO date
/// portion only when it produced a complete calendar timestamp.
fn local_day(ms: u64) -> Option<String> {
    let text = local_time(ms);
    let bytes = text.as_bytes();
    if bytes.len() == 16
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes[10] == b' '
        && bytes[13] == b':'
        && bytes
            .iter()
            .enumerate()
            .all(|(index, byte)| matches!(index, 4 | 7 | 10 | 13) || byte.is_ascii_digit())
    {
        Some(text[..10].to_owned())
    } else {
        None
    }
}

/// Howard Hinnant's days-from-civil conversion. Comparing local calendar ordinals,
/// rather than subtracting 24 hours, keeps "yesterday" correct across DST changes.
fn day_number(date: &str) -> Option<i64> {
    let year = date[..4].parse::<i64>().ok()?;
    let month = date[5..7].parse::<i64>().ok()?;
    let day = date[8..10].parse::<i64>().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let adjusted_year = year - i64::from(month <= 2);
    let era = adjusted_year.div_euclid(400);
    let year_of_era = adjusted_year - era * 400;
    let adjusted_month = month + if month > 2 { -3 } else { 9 };
    let day_of_year = (153 * adjusted_month + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    Some(era * 146_097 + day_of_era - 719_468)
}
