//! Account-facing relay operations shared by the CLI and desktop clients.

use std::{
    collections::BTreeMap,
    fs,
    path::PathBuf,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use reqwest::Method;
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use crate::relay_wire::{Consumer, Installation, LastClose, Timestamp};
use crate::{
    client::{AccountClient, Pause},
    flow::LoginMethod,
    helper::{self, Helper},
    login_choice,
    machine::{self, Machine},
    machine_signer::VaultSigner,
    relay_secret::Secret,
    relay_vault::Vault,
    relay_wire::{self as wire, Attempt, AttemptResult, AttemptState, RemoteStatus},
    secret_file::{default_jwt_path, write_secret_atomic},
};

/// All account-facing relay paths live here so route renames stay localized.
pub const ROUTES: Routes = Routes {
    connect: "/v1/relay/{source}/connect",
    attempt: "/v1/relay/{source}/connect/{id}",
    status: "/v1/relay/{source}/status",
    credentials: "/v1/relay/{source}/credentials",
    credential: "/v1/relay/{source}/credentials/{id}",
    installation: "/v1/relay/{source}/installations/{id}",
};

const MAX_STATE_BYTES: usize = 1024 * 1024;

pub struct Routes {
    pub connect: &'static str,
    pub attempt: &'static str,
    pub status: &'static str,
    pub credentials: &'static str,
    pub credential: &'static str,
    pub installation: &'static str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Source {
    Github,
    GithubApps,
}

impl Source {
    pub(crate) const ALL: [Self; 2] = [Self::Github, Self::GithubApps];

    pub(crate) fn parse(name: &str) -> Option<Self> {
        match name {
            "github" => Some(Self::Github),
            "github-apps" => Some(Self::GithubApps),
            _ => None,
        }
    }

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Github => "github",
            Self::GithubApps => "github-apps",
        }
    }

    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Github => "GitHub",
            Self::GithubApps => "GitHub Apps",
        }
    }

    /// The command that a person runs to connect this source, or to connect it again.
    pub(crate) fn connect_command(self) -> &'static str {
        match self {
            Self::Github => "ck account relay connect github",
            Self::GithubApps => "ck account relay connect github-apps",
        }
    }

    /// The vault entry that holds the one credential all computers with this vault share.
    fn vault_id(self) -> String {
        format!("relay:{}", self.as_str())
    }
}

fn route(template: &str, source: Source, id: &str) -> String {
    template
        .replace("{source}", source.as_str())
        .replace("{id}", id)
}

/// Supply alternate paths, process adapters, and timing for offline callers.
pub struct Config {
    pub base_url: String,
    pub account_base_url: String,
    /// Non-secret machine enrollment metadata, never a saved human JWT.
    pub session_path: PathBuf,
    pub state_path: PathBuf,
    #[cfg(feature = "test-seam")]
    pub auth_bin: Option<PathBuf>,
    pub poll_interval: Duration,
    pub poll_timeout: Duration,
    pub open_browser: Box<dyn Fn(&reqwest::Url) -> bool + Send + Sync>,
}

#[derive(Debug, Error, Serialize)]
#[serde(tag = "error", rename_all = "snake_case")]
pub enum Error {
    #[error("{}", crate::deletion::DELETED_MESSAGE)]
    AccountDeleted,
    #[error("{}", crate::deletion::PENDING_MESSAGE)]
    AccountDeletionPending,
    #[error("Run `ck account login` first.")]
    NoSession,
    #[error("The machine token was refused. Retry with a fresh possession proof.")]
    Unauthorized,
    #[error("{message}")]
    Machine {
        message: String,
        #[serde(skip)]
        cause: Option<crate::machine_cause::MachineCause>,
        /// Only for a person; the JSON replies don't have it.
        #[serde(skip)]
        #[source]
        pause: Option<Pause>,
    },
    #[error("{message}")]
    Refused { reason: String, message: String },
    #[error("{message}")]
    Retryable { reason: String, message: String },
    #[error("Could not reach the webhook relay. Please try again.")]
    Transport,
    #[error("The webhook relay returned an unreadable response. Please try again.")]
    InvalidResponse,
    #[error("The github-apps status reply has no credentials array. Update the webhook relay before trying again.")]
    MissingCredentials,
    #[error("--add-repositories is only supported for github, not github-apps.")]
    AddRepositoriesUnsupported,
    #[error("Could not read or save relay connection state.")]
    State,
    #[cfg(windows)]
    #[error("LOCALAPPDATA is unavailable; cannot locate CortexKit account state")]
    LocalAppDataUnavailable,
    #[error("Could not run ck-auth. Repair the CortexKit installation and try again.")]
    AuthUnavailable,
    #[error("{message}")]
    Helper {
        #[source]
        message: helper::Error,
    },
    #[error("{message}")]
    Vault { message: String },
    #[error("Could not send the relay credential to ck-auth over stdin.")]
    Payload,
    #[error("The relay returned an unsafe authorization link.")]
    UnsafeUrl,
    #[error("{message}\nCould not finish removing the unused relay credential. Run Disconnect GitHub to retry.")]
    Cleanup { message: String },
    #[error("{message}\nCould not finish removing the unused relay credential. Run `ck account relay disconnect github-apps` to retry.")]
    GithubAppsCleanup { message: String },
    #[error("Another relay operation is running. Try again after it finishes.")]
    Busy,
    #[error("Another connection command is running. If you're connecting GitHub, finish the steps in your browser and terminal. Then check again.")]
    #[serde(rename = "busy")]
    GithubStatusBusy,
    #[error("The machine token was refused. Run connect again for a fresh possession proof.")]
    ResumeLogin,
    #[error("The GitHub install wasn't finished. Run connect again to retry.")]
    TimedOut,
    #[error("{message}\nRun connect again to retry.")]
    AttemptEnded { reason: String, message: String },
    #[error("{source_name} is not supported yet. Only github is supported.")]
    Unsupported { source_name: String },
}

impl Error {
    pub fn terminal(&self) -> Option<crate::deletion::TerminalRefusal> {
        use crate::deletion::TerminalRefusal;
        match self {
            Self::AccountDeleted => Some(TerminalRefusal::Deleted),
            Self::AccountDeletionPending => Some(TerminalRefusal::Pending),
            _ => None,
        }
    }
}

impl From<crate::deletion::TerminalRefusal> for Error {
    fn from(terminal: crate::deletion::TerminalRefusal) -> Self {
        use crate::deletion::TerminalRefusal;
        match terminal {
            TerminalRefusal::Deleted => Self::AccountDeleted,
            TerminalRefusal::Pending => Self::AccountDeletionPending,
        }
    }
}

#[derive(Default, Deserialize, Serialize)]
struct State {
    #[serde(default)]
    sources: BTreeMap<String, SourceState>,
}

/// Keep replaced relay credential ids until revocation succeeds, even across restarts.
#[derive(Default, Deserialize, Serialize)]
struct SourceState {
    current: Option<String>,
    #[serde(default)]
    ids: Vec<String>,
    // Keep existing string-id journals readable; missing metadata means unknown parentage.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    parent_key_ids: BTreeMap<String, String>,
    #[serde(default)]
    attempt: Option<SavedAttempt>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending_mint: Option<PendingMint>,
}

// Old journals may contain an authorization URL. Ignore it on read and never
// serialize it again; polling a live attempt needs only the public id and expiry.
#[derive(Clone, Deserialize, Serialize)]
struct SavedAttempt {
    attempt_id: String,
    expires_at: wire::Timestamp,
}

enum AttemptPoll {
    Connected(AttemptResult),
    Missing(Error),
    Ended(Error),
}

impl SourceState {
    fn forget(&mut self, id: &str) {
        self.ids.retain(|saved| saved != id);
        self.parent_key_ids.remove(id);
        if self.current.as_deref() == Some(id) {
            self.current = None;
        }
    }
}

fn unconfirmed_revoke(ids: &[String], other_failure: Option<&Error>) -> Error {
    let ids = ids
        .iter()
        .map(|id| wire::display_text(id))
        .collect::<Vec<_>>()
        .join(", ");
    let mut message = format!("Relay credential removal is unconfirmed for {ids}. Cleanup remains journaled because the parent machine key is different or unknown.");
    if let Some(error) = other_failure {
        message.push_str(&format!(" Other credential cleanup also failed: {error}"));
    }
    Error::Refused {
        reason: "credential_unconfirmed".into(),
        message,
    }
}

#[derive(Deserialize, Serialize)]
struct PendingMint {
    request_id: String,
    parent_key_id: String,
}

struct CleanupContext<'a> {
    current_key_id: &'a str,
    remote: &'a RemoteStatus,
}

fn pending_child<'a>(
    pending: &PendingMint,
    cleanup: &CleanupContext<'a>,
) -> Result<Option<&'a wire::Credential>, Error> {
    let refuse = |message: &str| Error::Refused {
        reason: "mint_unconfirmed".into(),
        message: format!(
            "The relay credential mint result is unconfirmed: {message}. \
             The pending mint remains journaled; no lost child was removed."
        ),
    };
    let mut matches = cleanup
        .remote
        .credentials
        .iter()
        .filter(|c| c.request_id.as_deref() == Some(pending.request_id.as_str()));
    let Some(child) = matches.next() else {
        // No live child remains to remove, even if its mint used a retired key.
        return Ok(None);
    };
    if matches.next().is_some() {
        return Err(refuse(
            "status lists more than one child for the mint request",
        ));
    }
    match child.parent_key_id.as_deref() {
        None => return Err(refuse("the matching child has a null parent machine key")),
        Some(parent) if parent != pending.parent_key_id => {
            return Err(refuse(
                "the matching child belongs to a different parent machine key",
            ));
        }
        Some(parent) if parent != cleanup.current_key_id => {
            return Err(refuse(
                "this computer re-enrolled with a different machine key",
            ));
        }
        Some(_) => {}
    }
    Ok(Some(child))
}

fn require_confirmed_mint(state: &State, source: Source) -> Result<(), Error> {
    if state
        .sources
        .get(source.as_str())
        .is_some_and(|s| s.pending_mint.is_some())
    {
        return Err(Error::Refused {
            reason: "mint_unconfirmed".into(),
            message: format!("The relay credential mint result is unconfirmed. Cleanup remains journaled and needs the account service to confirm ownership before another mint or disconnect. Run `ck account relay status{argument}` to see the current state.", argument = match source {
                Source::Github => "",
                Source::GithubApps => " github-apps",
            }),
        });
    }
    Ok(())
}

#[derive(Clone, Copy, Default)]
pub struct ConnectOptions {
    pub rotate: bool,
    pub add_repositories: bool,
    /// Abandon a saved, unfinished GitHub authorization and start a new one.
    pub restart: bool,
    pub saved: SavedConnection,
}

/// What Service Connections says about the credential in the vault. The relay's list of
/// credentials can't tell, because it doesn't say which of them the vault holds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SavedConnection {
    /// It gave no answer, or one that settles nothing.
    #[default]
    Unknown,
    /// Events arrive with it, whichever computer made it. A credential of this computer would
    /// only take up one of the few places that the account has.
    Works,
    /// The relay refuses it, so `connect` makes a new one, as `rotate` does.
    Refused,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum Progress {
    Message {
        message: String,
    },
    /// Waiting for GitHub. `reason` is a validated, changed pending-attempt reason
    /// (the person came back without finishing), never an arbitrary string.
    /// The authorization URL is never a `Progress` member: it goes only to
    /// `Config::open_browser` (which `--json` replaces with the `link` event writer),
    /// so serializing progress events can never leak the URL into logs.
    Waiting {
        reason: Option<String>,
    },
    /// A saved attempt from an earlier run is being resumed without a new link.
    Resumed,
    /// Minting and storing this machine's relay credential in the vault is starting.
    Saving,
}

fn say(progress: &mut impl FnMut(Progress), message: &str) {
    progress(Progress::Message {
        message: message.into(),
    });
}

impl Config {
    pub fn from_env() -> Result<Self, Error> {
        let session_path = default_jwt_path()
            .map_err(|_| {
                #[cfg(windows)]
                {
                    Error::LocalAppDataUnavailable
                }
                #[cfg(not(windows))]
                {
                    Error::State
                }
            })?
            .with_file_name("machine.json");
        let state_path = session_path
            .parent()
            .ok_or(Error::State)?
            .join("relay.json");
        #[cfg(feature = "test-seam")]
        let poll_interval = std::env::var("CK_ACCOUNT_TEST_RELAY_POLL_INTERVAL_MS")
            .ok()
            .and_then(|value| value.parse::<u64>().ok())
            .map(Duration::from_millis)
            .unwrap_or(Duration::from_secs(2));
        #[cfg(not(feature = "test-seam"))]
        let poll_interval = Duration::from_secs(2);
        Ok(Self {
            base_url: crate::client::RELAY_ORIGIN.into(),
            account_base_url: crate::client::ACCOUNT_ORIGIN.into(),
            session_path,
            state_path,
            #[cfg(feature = "test-seam")]
            auth_bin: None,
            poll_interval,
            poll_timeout: Duration::from_secs(15 * 60),
            open_browser: Box::new(crate::flow::try_open_browser),
        })
    }
}

impl From<helper::Error> for Error {
    fn from(message: helper::Error) -> Self {
        Self::Helper { message }
    }
}

pub struct Relay {
    config: Config,
    client: AccountClient,
    helper: Helper,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionState {
    Connected,
    AlreadyConnected,
}

#[derive(Debug, Serialize)]
pub struct ConnectOutcome {
    pub source: String,
    pub state: ConnectionState,
    pub message: String,
    pub installation_count: usize,
    pub repository_count: u64,
    /// Every linked installation, ordered by installation id.
    pub installations: Vec<Installation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old_connection: Option<OldConnection>,
}

/// Where a connection that this computer made earlier may still work. Set only in the outcome that
/// drops this computer's record of it, so that is the one time the person can be told.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OldConnection {
    /// The account that this computer is in now can neither see that connection nor end it.
    InAnotherAccount,
}

impl OldConnection {
    /// What the person reads about it. `source` is the outcome's own.
    pub fn warning(self, source: &str) -> String {
        let Self::InAnotherAccount = self;
        let label = Source::parse(source).unwrap_or(Source::Github).label();
        format!("An old {label} connection of this computer may still work in another CortexKit account. To end it, look for this computer with `ck account devices list` on a computer of that account, and remove it there.")
    }
}

/// What became of a credential that this computer has recorded.
enum Removal {
    Done,
    /// It belongs to a key that this account never had, so only another account can end it.
    InAnotherAccount,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StatusState {
    Connected,
    NeedsAttention,
    NotConnected,
}

#[derive(Debug, Serialize)]
pub struct StatusOutcome {
    pub source: String,
    pub state: StatusState,
    pub message: String,
    pub credential_recorded: bool,
    pub credential_present: bool,
    pub credential_live: bool,
    /// Every relay credential the relay reports live for this account.
    pub live_credential_ids: Vec<String>,
    pub this_computer_credential_ids: Vec<String>,
    pub other_computers_credential_ids: Vec<String>,
    pub legacy_credential_ids: Vec<String>,
    /// Legacy ids whose saved mint replies prove they belong to this computer.
    pub journaled_legacy_credential_ids: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pending_mint_message: Option<String>,
    /// Whether Service Connections may read the credential, by a grant that somebody made or
    /// by the read access that it declares itself.
    pub plexus_grant: bool,
    pub installation_count: usize,
    pub repository_count: u64,
    /// GitHub App installations the relay reports for the account, with repository counts.
    pub installations: Vec<Installation>,
    pub consumer: Consumer,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plexus: Option<crate::plexus_relay::Status>,
    /// The connection works, and another of the person's computers receives the events now.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub watched_by_other_computer: bool,
}

impl StatusOutcome {
    /// Prefer Plexus's reported state over the account service's consumer socket view.
    pub fn with_plexus(mut self, status: crate::plexus_relay::Status) -> Self {
        self.plexus = Some(status);
        self.summarize();
        self
    }

    /// Replace the account service's consumer socket snapshot without calling the bus.
    pub fn with_consumer(mut self, consumer: Consumer) -> Self {
        self.consumer = consumer.sanitized();
        self.summarize();
        self
    }

    fn summarize(&mut self) {
        let source = Source::parse(&self.source).unwrap_or(Source::Github);
        let label = source.label();
        self.watched_by_other_computer = false;
        if let Some(message) = &self.pending_mint_message {
            self.state = StatusState::NeedsAttention;
            self.message = format!("{label} needs attention ({message})");
            return;
        }
        // The vault holds no connection, and this computer has none of its own. The App can
        // still be installed at GitHub, for another computer or because the person never
        // removed it there.
        if !self.credential_present
            && !self.credential_live
            && self.legacy_credential_ids.is_empty()
            && (self.this_computer_credential_ids.is_empty()
                || !self.credential_recorded
                    && self.installation_count == 0
                    && self.this_computer_credential_ids.len() == 1)
        {
            self.state = StatusState::NotConnected;
            self.message = format!("{label}: not connected");
            return;
        }
        let plexus = self.plexus.as_ref();
        // The vault shares one credential with all of the person's computers, and one computer
        // at a time watches GitHub with it. If Service Connections says that this works, it
        // doesn't matter which computer made the credential or which grant lets it be read.
        let works = self.credential_present && plexus.is_some_and(|s| s.events_arrive());
        let missing = if plexus.is_some_and(|s| s.credential_refused()) {
            Some(connection_refused(source))
        } else if works {
            self.missing_installation(source).map(str::to_owned)
        } else {
            plexus
                .filter(|s| !s.events_arrive())
                .and_then(|s| s.attention())
                .or_else(|| self.missing_by_service(source))
        };
        if let Some(missing) = missing {
            self.state = StatusState::NeedsAttention;
            self.message = format!("{label} needs attention ({missing})");
            return;
        }
        self.state = StatusState::Connected;
        self.message = match source {
            Source::Github => format!(
                "{label}: connected ({} repositories)",
                self.repository_count
            ),
            Source::GithubApps => format!("{label}: connected"),
        };
        self.watched_by_other_computer =
            works && plexus.is_some_and(|s| s.another_computer_watches());
        if self.watched_by_other_computer {
            self.message
                .push_str(". Another of your computers watches GitHub right now.");
        }
    }

    fn missing_installation(&self, source: Source) -> Option<&'static str> {
        (source == Source::Github && self.installation_count == 0)
            .then_some("GitHub App installation is missing")
    }

    /// What is missing as far as the vault and the account service can tell, without an answer
    /// from Service Connections.
    fn missing_by_service(&self, source: Source) -> Option<String> {
        let missing = if !self.credential_present {
            if self.credential_recorded {
                "credential missing from the vault"
            } else {
                "no credential recorded"
            }
        } else if self.live_credential_ids.is_empty() {
            // Any live credential can be the one in the vault, also one that another
            // computer made.
            return Some(connection_refused(source));
        } else if self.this_computer_credential_ids.len() > 1 {
            "more than one relay credential is live for this computer"
        } else if !self.legacy_credential_ids.is_empty() {
            if self.journaled_legacy_credential_ids.is_empty() {
                "a legacy relay credential predates machine sign-in and is not removed automatically"
            } else if self.journaled_legacy_credential_ids.len() == self.legacy_credential_ids.len()
            {
                "a journaled legacy relay credential predates machine sign-in; disconnect or connect --rotate removes it"
            } else {
                "legacy relay credentials predate machine sign-in; disconnect or connect --rotate removes journaled ones; unjournaled ones are not removed automatically"
            }
        } else if !self.plexus_grant {
            "Plexus read access is missing"
        } else if let Some(missing) = self.missing_installation(source) {
            missing
        } else if !self.consumer.connected {
            self.consumer
                .last_close
                .as_ref()
                .map_or("Plexus is not connected", |close| close.reason.as_str())
        } else {
            return None;
        };
        Some(missing.to_owned())
    }
}

fn connection_refused(source: Source) -> String {
    format!(
        "The saved connection doesn't work any more, usually because the computer that made it was removed. To connect again, run `{}`.",
        source.connect_command()
    )
}

#[derive(Debug, Serialize)]
pub struct DisconnectOutcome {
    pub source: String,
    pub message: String,
    /// The relay connection state after disconnecting: `not_connected`. It is the state of all
    /// computers that share their keys with this one.
    pub state: StatusState,
    /// The GitHub installations that still exist on GitHub. GitHub goes on sending their
    /// events to CortexKit, but none of these computers receives them any more. Disconnect
    /// never uninstalls GitHub Apps.
    pub installations: Vec<Installation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old_connection: Option<OldConnection>,
}

struct StateLock {
    _file: fs::File,
    #[cfg(unix)]
    _parent: std::os::fd::OwnedFd,
    #[cfg(windows)]
    _parent: crate::secret_file::Parent,
}

impl Relay {
    /// Unbinding changes routing for every machine, so it always needs a fresh human ceremony.
    pub async fn unbind(
        &self,
        installation_id: u64,
        paste: bool,
        no_browser: bool,
        requested_method: Option<LoginMethod>,
    ) -> Result<(), Error> {
        let (jwt, _) = self.jwt().await?;
        let status = self.remote(Source::Github, &jwt).await?;
        let installation = status
            .installations
            .iter()
            .find(|i| i.installation_id == installation_id)
            .ok_or(Error::InvalidResponse)?;
        let generation = installation
            .binding_gen
            .filter(|g| *g > 0 && *g <= 9_007_199_254_740_991)
            .ok_or_else(|| machine_error(machine::Error::MissingGeneration))?;
        let machine = Machine::load(&self.config.session_path).map_err(machine_error)?;
        let account =
            AccountClient::new(&self.config.account_base_url).map_err(|_| Error::UnsafeUrl)?;
        let account_jwt = if requested_method.is_none() {
            match self
                .worker_token(&account, &machine, machine::ACCOUNT_AUD)
                .await
            {
                Err(error) if error.terminal().is_some() => return Err(error),
                token => token.ok(),
            }
        } else {
            None
        };
        let method = login_choice::for_confirmation(
            &account,
            requested_method,
            &machine.account,
            account_jwt.as_ref().map(|jwt| jwt.as_str()),
        )
        .await
        .map_err(|error| machine_error(error.into()))?;
        let human = crate::flow::authenticate(
            &account,
            method,
            None,
            false,
            crate::flow::Binding::Ordinary,
            no_browser,
        )
        .await
        .map_err(|e| machine_error(e.into()))?
        .token;
        let signer = crate::machine_signer::StepUpSigner::generate();
        use crate::machine_signer::MachineSigner;
        let public = signer.public_key().map_err(machine_error)?;
        let handoff = machine::Handoff::new(paste).map_err(machine_error)?;
        let target = serde_json::json!({"account":machine.account,"source":Source::Github.as_str(),"installation_id":installation_id,"binding_gen":generation});
        println!("Unbinding affects every machine on this account. Incoming unbound events drop, not pause.");
        let start = machine::start_step_up(&account, &human, &public, &target, &handoff, method)
            .await
            .map_err(machine_error)?;
        let code = handoff
            .receive(&account, &start, no_browser)
            .await
            .map_err(machine_error)?;
        let completed = machine::complete(
            &account,
            &signer,
            &public,
            &start.flow_id,
            &code,
            &machine.account,
        )
        .await
        .map_err(machine_error)?;
        machine::redeem_unbind(
            &self.client,
            installation_id,
            &completed.authorization,
            &completed,
        )
        .await
        .map_err(machine_error)
    }

    pub fn new(config: Config) -> Result<Self, Error> {
        let client = AccountClient::new(&config.base_url).map_err(|_| Error::UnsafeUrl)?;
        let helper = Helper::Auth;
        #[cfg(feature = "test-seam")]
        let helper = config.auth_bin.clone().map_or(helper, Helper::AuthOverride);
        Ok(Self {
            config,
            client,
            helper,
        })
    }

    fn source(&self, source: &str) -> Result<Source, Error> {
        Source::parse(source).ok_or_else(|| Error::Unsupported {
            source_name: source.into(),
        })
    }

    async fn jwt(&self) -> Result<(Secret, String), Error> {
        let machine = Machine::load(&self.config.session_path).map_err(machine_error)?;
        // Keep the authenticating key with the token if the session file later changes.
        let key_id = machine
            .key_id
            .clone()
            .ok_or_else(|| machine_error(machine::Error::NotEnrolled))?;
        let client =
            AccountClient::new(&self.config.account_base_url).map_err(|_| Error::UnsafeUrl)?;
        Ok((
            Secret(
                self.worker_token(&client, &machine, machine::RELAY_AUD)
                    .await?,
            ),
            key_id,
        ))
    }

    async fn worker_token(
        &self,
        client: &AccountClient,
        machine: &Machine,
        audience: &str,
    ) -> Result<zeroize::Zeroizing<String>, Error> {
        let signer = VaultSigner::with_helper(self.helper.clone())
            .for_machine(machine.vault_key_id.as_deref())
            .map_err(machine_error)?;
        machine
            .exchange(client, &signer, audience)
            .await
            .map_err(machine_error)
    }

    fn load(&self) -> Result<State, Error> {
        use crate::secret_file::{self, SecretFileError};
        let bytes = secret_file::with_state_file(&self.config.state_path, |file| {
            secret_file::read_state(&file, MAX_STATE_BYTES).map_err(SecretFileError::from)
        });
        match bytes {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(|_| Error::State),
            Err(SecretFileError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {
                Ok(State::default())
            }
            Err(_) => Err(Error::State),
        }
    }

    fn save(&self, state: &State) -> Result<(), Error> {
        let bytes = serde_json::to_vec(state).map_err(|_| Error::State)?;
        // The atomic writer adds a newline, which also counts against the reader's limit.
        if bytes.len() >= MAX_STATE_BYTES {
            return Err(Error::State);
        }
        write_secret_atomic(&self.config.state_path, &bytes).map_err(|_| Error::State)
    }

    #[cfg(unix)]
    fn lock(&self) -> Result<StateLock, Error> {
        use std::os::fd::AsRawFd;

        let path = self.config.state_path.with_extension("lock");
        let (parent, name) = crate::secret_file::open_parent(&path).map_err(|_| Error::State)?;
        let file = crate::secret_file::open_state_lock(&parent, &name).map_err(|_| Error::State)?;
        // A fork can keep a copy of the lock descriptor until the child execs.
        // Wait briefly for that copy to close before reporting a competing operation.
        let deadline = Instant::now() + LOCK_WAIT;
        while unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            if Instant::now() >= deadline {
                return Err(Error::Busy);
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        Ok(StateLock {
            _file: file,
            _parent: parent,
        })
    }

    #[cfg(windows)]
    fn lock(&self) -> Result<StateLock, Error> {
        let parent = crate::secret_file::Parent::open(&self.config.state_path, true)
            .map_err(|_| Error::State)?;
        let path = parent
            .leaf(&self.config.state_path.with_extension("lock"))
            .map_err(|_| Error::State)?;
        let file = crate::secret_file::private_lock(&path).map_err(|e| {
            if e.raw_os_error() == Some(32) {
                Error::Busy
            } else {
                Error::State
            }
        })?;
        Ok(StateLock {
            _file: file,
            _parent: parent,
        })
    }

    fn vault(&self) -> Vault<'_> {
        Vault {
            helper: &self.helper,
            deadline: None,
        }
    }

    async fn remote(&self, source: Source, jwt: &Secret) -> Result<RemoteStatus, Error> {
        let remote =
            wire::status(&self.client, jwt, &route(ROUTES.status, source, ""), source).await?;
        if remote.source != source.as_str()
            || remote.credentials.iter().any(|credential| {
                safe_segment(&credential.id).is_err()
                    || crate::display::contains_secret(&credential.id, &[&jwt.0])
            })
            || remote
                .installations
                .iter()
                .any(|installation| !public_login(&installation.account_login, jwt))
        {
            return Err(Error::InvalidResponse);
        }
        Ok(remote)
    }

    pub async fn status(
        &self,
        source: &str,
        mut progress: impl FnMut(Progress),
    ) -> Result<StatusOutcome, Error> {
        let source = self.source(source)?;
        let source_name = source.as_str();
        let (jwt, current_key_id) = self.jwt().await?;
        let _lock = self.lock().map_err(|error| match error {
            Error::Busy if source == Source::Github => Error::GithubStatusBusy,
            _ => error,
        })?;
        let state = self.load()?;
        let remote = self.remote(source, &jwt).await?;
        let id = state
            .sources
            .get(source_name)
            .and_then(|s| s.current.as_ref());
        let mut mine = Vec::new();
        let mut others = Vec::new();
        let mut legacy = Vec::new();
        let mut journaled_legacy = Vec::new();
        for credential in &remote.credentials {
            let group = match credential.parent_key_id.as_deref() {
                Some(parent) if parent == current_key_id => &mut mine,
                Some(_) => &mut others,
                None => {
                    if state
                        .sources
                        .get(source_name)
                        .is_some_and(|s| s.ids.contains(&credential.id))
                    {
                        journaled_legacy.push(wire::display_text(&credential.id));
                    }
                    &mut legacy
                }
            };
            group.push(wire::display_text(&credential.id));
        }
        let pending_mint_message = state.sources.get(source_name).and_then(|s| {
            s.pending_mint.as_ref().map(|pending| {
                let matches = remote.credentials.iter().filter(|c| c.request_id.as_deref() == Some(&pending.request_id)).count();
                match pending_child(pending, &CleanupContext { current_key_id: &current_key_id, remote: &remote }) {
                    Ok(Some(_)) => "The lost relay credential is live; the next connect or disconnect removes it before continuing.".into(),
                    Ok(None) => "Status shows no lost relay credential; the next connect or disconnect clears the pending mint, or removes the lost child if it appears.".into(),
                    Err(error) => format!("Status shows {matches} matching lost relay credentials. {error}"),
                }
            })
        });
        let mut outcome = StatusOutcome {
            source: source_name.into(),
            state: StatusState::NotConnected,
            message: String::new(),
            credential_recorded: id.is_some(),
            credential_present: self.vault().present(&source.vault_id())?,
            credential_live: id.is_some_and(|id| remote.credentials.iter().any(|c| &c.id == id)),
            live_credential_ids: remote
                .credentials
                .iter()
                .map(|c| wire::display_text(&c.id))
                .collect(),
            this_computer_credential_ids: mine,
            other_computers_credential_ids: others,
            legacy_credential_ids: legacy,
            journaled_legacy_credential_ids: journaled_legacy,
            pending_mint_message,
            plexus_grant: self.vault().readable(&source.vault_id())?,
            installation_count: remote.installations.len(),
            repository_count: remote
                .installations
                .iter()
                .map(|i| i.repository_count)
                .try_fold(0_u64, u64::checked_add)
                .ok_or(Error::InvalidResponse)?,
            installations: {
                let mut installations = remote.installations.clone();
                for installation in &mut installations {
                    installation.account_login = wire::display_text(&installation.account_login);
                }
                installations
            },
            consumer: remote.consumer.sanitized(),
            plexus: None,
            watched_by_other_computer: false,
        };
        outcome.summarize();
        say(
            &mut progress,
            if outcome.credential_recorded && outcome.credential_present && outcome.credential_live
            {
                "Relay credential: recorded, present in the vault, and live"
            } else if outcome.credential_present
                && !outcome.credential_live
                && !outcome.other_computers_credential_ids.is_empty()
            {
                "Relay credential: present in the vault, made by another of your computers"
            } else {
                "Relay credential: missing or not live"
            },
        );
        let legacy_label = if outcome.journaled_legacy_credential_ids.is_empty() {
            "legacy, predating machine sign-in; not removed automatically".into()
        } else if outcome.journaled_legacy_credential_ids.len()
            == outcome.legacy_credential_ids.len()
        {
            "legacy, predating machine sign-in; disconnect or connect --rotate removes these journaled credentials".into()
        } else {
            format!("legacy, predating machine sign-in; journaled [{}]: disconnect or connect --rotate removes them; unjournaled credentials are not removed automatically", outcome.journaled_legacy_credential_ids.join(", "))
        };
        for (label, ids) in [
            ("this computer", &outcome.this_computer_credential_ids),
            ("other computers", &outcome.other_computers_credential_ids),
            (legacy_label.as_str(), &outcome.legacy_credential_ids),
        ] {
            say(
                &mut progress,
                &format!(
                    "Relay credentials ({label}): {} live ({})",
                    ids.len(),
                    ids.join(", ")
                ),
            );
        }
        if let Some(message) = &outcome.pending_mint_message {
            say(&mut progress, message);
        }
        say(
            &mut progress,
            if outcome.plexus_grant {
                "Plexus read access: granted"
            } else {
                "Plexus read access: missing"
            },
        );
        if source == Source::Github {
            say(
                &mut progress,
                &format!(
                    "GitHub installations: {} ({} repositories)",
                    outcome.installation_count, outcome.repository_count
                ),
            );
        }
        Ok(outcome)
    }
}

fn machine_error(error: machine::Error) -> Error {
    if let Some(terminal) = crate::deletion::TerminalRefusal::from_error(&error) {
        return terminal.into();
    }
    let cause = crate::machine_cause::MachineCause::from_machine(&error);
    if machine::key_was_removed(&error) {
        return Error::Machine {
            message: "This machine key is retired. Run `ck account login` to enroll a new key."
                .into(),
            cause: Some(crate::machine_cause::MachineCause::KeyRetired),
            pause: None,
        };
    }
    if matches!(error, machine::Error::NotEnrolled) {
        Error::NoSession
    } else {
        Error::Machine {
            message: error.to_string(),
            cause,
            pause: Pause::from_error(&error),
        }
    }
}

impl Relay {
    async fn reconcile(
        &self,
        source: Source,
        jwt: &Secret,
        state: &mut State,
        cleanup: &CleanupContext<'_>,
    ) -> Result<(), Error> {
        let source_name = source.as_str();
        let pending = state
            .sources
            .get(source_name)
            .and_then(|s| s.pending_mint.as_ref());
        // Validate before changing any journal entries: ambiguous parentage must
        // preserve the evidence needed to resolve a lost reply.
        let lost_id = pending
            .map(|p| pending_child(p, cleanup))
            .transpose()?
            .flatten()
            .map(|c| c.id.clone());
        let mut changed = pending.is_some();
        if let Some(id) = &lost_id {
            state
                .sources
                .entry(source_name.into())
                .or_default()
                .parent_key_ids
                .insert(id.clone(), cleanup.current_key_id.into());
        }
        // Parentless credentials without a saved mint reply may serve an unknown
        // consumer, so only children of the current machine key are adopted.
        for child in &cleanup.remote.credentials {
            if child.parent_key_id.as_deref() == Some(cleanup.current_key_id) {
                let record = state.sources.entry(source_name.into()).or_default();
                if !record.ids.contains(&child.id) {
                    record.ids.push(child.id.clone());
                    record
                        .parent_key_ids
                        .insert(child.id.clone(), cleanup.current_key_id.into());
                    changed = true;
                }
            }
        }
        if changed {
            state
                .sources
                .entry(source_name.into())
                .or_default()
                .pending_mint = None;
            // Persist ownership before DELETE so an interrupted cleanup remains
            // retryable, including children committed after an earlier status read.
            self.save(state)?;
        }
        if let Some(id) = lost_id {
            // The lost plaintext cannot be recovered. Free its live-credential
            // slot before requesting a new permit or minting a replacement.
            self.revoke(
                source,
                jwt,
                &id,
                state,
                cleanup.current_key_id,
                Some(cleanup.remote),
            )
            .await?;
            state
                .sources
                .entry(source_name.into())
                .or_default()
                .forget(&id);
            self.save(state)?;
        }
        Ok(())
    }

    pub async fn connect(
        &self,
        source: &str,
        options: ConnectOptions,
        progress: impl FnMut(Progress),
    ) -> Result<ConnectOutcome, Error> {
        self.connect_with_notice(source, options, progress, |_| false)
            .await
    }

    /// Return true from `notice` only if the person was shown the notice. Until then,
    /// keep the ended attempt so a later terminal run can explain what happened.
    pub async fn connect_with_notice(
        &self,
        source: &str,
        options: ConnectOptions,
        mut progress: impl FnMut(Progress),
        notice: impl FnOnce(&str) -> bool,
    ) -> Result<ConnectOutcome, Error> {
        let source = self.source(source)?;
        if source == Source::GithubApps && options.add_repositories {
            return Err(Error::AddRepositoriesUnsupported);
        }
        let source_name = source.as_str();
        let (jwt, current_key_id) = self.jwt().await?;
        let _lock = self.lock()?;
        let mut state = self.load()?;
        let remote = self.remote(source, &jwt).await?;
        let cleanup = CleanupContext {
            current_key_id: &current_key_id,
            remote: &remote,
        };
        self.reconcile(source, &jwt, &mut state, &cleanup).await?;
        let vault_id = source.vault_id();
        let present = self.vault().present(&vault_id)?;
        let readable = self.vault().readable(&vault_id)?;
        let rotate = options.rotate || options.saved == SavedConnection::Refused;
        let old_id = state
            .sources
            .get(source_name)
            .and_then(|s| s.current.clone());
        let live = old_id
            .as_ref()
            .is_some_and(|id| remote.credentials.iter().any(|c| &c.id == id));
        let usable = live || options.saved == SavedConnection::Works;
        let mut installations = remote.installations.clone();
        let saved_attempt = state
            .sources
            .get(source_name)
            .is_some_and(|s| s.attempt.is_some());
        let working = usable && present && readable;
        let has_installations = !installations.is_empty();
        // Replacing or repairing a local credential must not wait for an old browser tab.
        let authorize = source == Source::Github
            && (!has_installations
                || options.add_repositories
                || (saved_attempt && (options.restart || (working && !rotate))));
        let authorized = if authorize {
            self.authorize(
                &jwt,
                &mut state,
                options,
                has_installations,
                &mut progress,
                notice,
            )
            .await?
        } else {
            None
        };
        let completed = authorized.is_some();
        if let Some(result) = authorized {
            // One connect can link several installations; each replaces any earlier
            // record of the same installation.
            for linked in result
                .checked_installations()
                .ok_or(Error::InvalidResponse)?
            {
                if !public_login(&linked.account_login, &jwt) {
                    return Err(Error::InvalidResponse);
                }
                installations.retain(|i| i.installation_id != linked.installation_id);
                installations.push(linked);
            }
            installations.sort_by_key(|i| i.installation_id);
        } else if working && !rotate {
            return connect_outcome(
                source_name,
                installations,
                ConnectionState::AlreadyConnected,
            );
        }
        let mut left_elsewhere = Vec::new();
        if rotate || !usable || !present {
            say(
                &mut progress,
                "Saving this machine's relay credential in the vault...",
            );
            progress(Progress::Saving);
            left_elsewhere = self
                .mint_store(source, &jwt, &cleanup, &mut state, rotate || present)
                .await?;
        }
        if !readable {
            say(
                &mut progress,
                "Granting Plexus read access to the relay credential...",
            );
            self.vault().grant("grant", &vault_id)?;
        }
        if let Some(record) = state.sources.get_mut(source_name) {
            // A connected attempt stays resumable until the local setup succeeds.
            if completed {
                record.attempt = None;
            }
            // Nothing here can fail any more, so the person hears of these below.
            for id in &left_elsewhere {
                record.forget(id);
            }
        }
        self.save(&state)?;
        let mut outcome = connect_outcome(source_name, installations, ConnectionState::Connected)?;
        outcome.old_connection =
            (!left_elsewhere.is_empty()).then_some(OldConnection::InAnotherAccount);
        Ok(outcome)
    }

    async fn authorize(
        &self,
        jwt: &Secret,
        state: &mut State,
        options: ConnectOptions,
        has_installations: bool,
        progress: &mut impl FnMut(Progress),
        notice: impl FnOnce(&str) -> bool,
    ) -> Result<Option<AttemptResult>, Error> {
        let source = Source::Github.as_str();
        let started = Instant::now();
        if let Some(saved) = state.sources.get(source).and_then(|s| s.attempt.clone()) {
            if options.restart {
                self.forget_attempt(state, &saved)?;
            } else {
                let error = if settle_deadline(saved.expires_at.millis()) <= now_millis() {
                    None
                } else {
                    say(
                        progress,
                        "Resuming the GitHub connection you started earlier.",
                    );
                    say(progress, "Waiting for GitHub. If the original browser tab is closed, press Ctrl-C and run `ck account relay connect github --restart`.");
                    progress(Progress::Resumed);
                    progress(Progress::Waiting { reason: None });
                    match self.poll_attempt(jwt, &saved, started, progress).await? {
                        AttemptPoll::Connected(result) => return Ok(Some(result)),
                        AttemptPoll::Missing(_) => None,
                        AttemptPoll::Ended(error) => Some(error),
                    }
                };
                if has_installations && !options.add_repositories {
                    if notice("The earlier request to add repositories has ended; run `ck account relay connect github --add-repositories` to start a new one.") {
                        self.forget_attempt(state, &saved)?;
                    }
                    return Ok(None);
                }
                self.forget_attempt(state, &saved)?;
                if let Some(error) = error.filter(|_| !has_installations) {
                    return Err(error);
                }
            }
        }
        let saved = self.start_attempt(jwt, state, progress).await?;
        match self.poll_attempt(jwt, &saved, started, progress).await? {
            AttemptPoll::Connected(result) => Ok(Some(result)),
            AttemptPoll::Missing(error) | AttemptPoll::Ended(error) => {
                self.forget_attempt(state, &saved)?;
                Err(error)
            }
        }
    }

    fn forget_attempt(&self, state: &mut State, ended: &SavedAttempt) -> Result<(), Error> {
        if let Some(record) = state.sources.get_mut(Source::Github.as_str()) {
            if record.attempt.as_ref().is_some_and(|saved| {
                saved.attempt_id == ended.attempt_id
                    && saved.expires_at.millis() == ended.expires_at.millis()
            }) {
                record.attempt = None;
                self.save(state)?;
            }
        }
        Ok(())
    }

    async fn start_attempt(
        &self,
        jwt: &Secret,
        state: &mut State,
        progress: &mut impl FnMut(Progress),
    ) -> Result<SavedAttempt, Error> {
        let source = Source::Github.as_str();
        say(progress, "Connect GitHub: opening GitHub authorization...");
        let new: Attempt = wire::request(
            &self.client,
            jwt,
            Method::POST,
            &route(ROUTES.connect, Source::Github, ""),
        )
        .await?
        .ok_or(Error::InvalidResponse)?;
        safe_segment(&new.attempt_id)?;
        if crate::display::contains_secret(&new.attempt_id, &[&jwt.0]) {
            return Err(Error::InvalidResponse);
        }
        let url = crate::oauth::authorization_url(
            &new.authorize_url,
            crate::oauth::Provider::RelayGithub,
            &self.client,
            None,
            &[jwt.0.as_str()],
        )
        .ok_or(Error::UnsafeUrl)?;
        // The link is shown to the person, so it mustn't carry a relay secret either.
        if crate::display::contains_secret(url.as_str(), &[jwt.0.as_str()]) {
            return Err(Error::UnsafeUrl);
        }
        let saved = SavedAttempt {
            attempt_id: new.attempt_id,
            expires_at: new.expires_at,
        };
        state.sources.entry(source.into()).or_default().attempt = Some(saved.clone());
        self.save(state)?;
        (self.config.open_browser)(&url);
        say(
            progress,
            "Waiting for you to finish in your browser. Press Ctrl-C to stop.",
        );
        progress(Progress::Waiting { reason: None });
        Ok(saved)
    }

    async fn poll_attempt(
        &self,
        jwt: &Secret,
        active: &SavedAttempt,
        started: Instant,
        progress: &mut impl FnMut(Progress),
    ) -> Result<AttemptPoll, Error> {
        safe_segment(&active.attempt_id)?;
        let mut deadline = settle_deadline(active.expires_at.millis());
        let mut last_pending_reason: Option<String> = None;
        loop {
            let until_expiry = Duration::from_millis(deadline.saturating_sub(now_millis()));
            if until_expiry.is_zero() {
                return Ok(AttemptPoll::Ended(Error::TimedOut));
            }
            let remaining =
                until_expiry.min(self.config.poll_timeout.saturating_sub(started.elapsed()));
            if remaining.is_zero() {
                return Err(Error::TimedOut);
            }
            let response = tokio::time::timeout(
                remaining,
                wire::attempt(
                    &self.client,
                    jwt,
                    &route(ROUTES.attempt, Source::Github, &active.attempt_id),
                ),
            )
            .await
            .map_err(|_| Error::TimedOut)?;
            let (result, wait) = match response {
                Err(Error::Unauthorized) => return Err(Error::ResumeLogin),
                Ok(None) => {
                    let (reason, message) = wire::refusal_message("attempt_not_found", None);
                    return Ok(AttemptPoll::Missing(Error::Refused {
                        reason: reason.into(),
                        message,
                    }));
                }
                other => other?.ok_or(Error::InvalidResponse)?,
            };
            if result.attempt_id != active.attempt_id {
                return Err(Error::InvalidResponse);
            }
            match result.state {
                AttemptState::Connected => return Ok(AttemptPoll::Connected(result)),
                AttemptState::Refused => {
                    let (reason, message) = wire::refusal_message(
                        result.reason.as_deref().ok_or(Error::InvalidResponse)?,
                        wait,
                    );
                    return Ok(AttemptPoll::Ended(Error::AttemptEnded {
                        reason: reason.into(),
                        message,
                    }));
                }
                AttemptState::Expired => {
                    let (reason, message) = wire::refusal_text("expired");
                    return Ok(AttemptPoll::Ended(Error::AttemptEnded {
                        reason: reason.into(),
                        message: message.into(),
                    }));
                }
                AttemptState::Pending => {
                    // A cancel on GitHub leaves the attempt pending with a reason. Tell a
                    // streaming caller once per new reason so it can offer the same link again.
                    if let Some(reason) = result
                        .reason
                        .as_deref()
                        .filter(|reason| is_pending_reason(reason))
                    {
                        if last_pending_reason.as_deref() != Some(reason) {
                            progress(Progress::Waiting {
                                reason: Some(reason.to_owned()),
                            });
                        }
                    }
                    last_pending_reason = result.reason.clone();
                    deadline = deadline.min(settle_deadline(result.expires_at.millis()));
                    let remaining = Duration::from_millis(deadline.saturating_sub(now_millis()))
                        .min(self.config.poll_timeout.saturating_sub(started.elapsed()));
                    tokio::time::sleep(self.config.poll_interval.min(remaining)).await;
                }
            }
        }
    }

    /// Returns the recorded credentials that only another account can end. They stay recorded until
    /// the caller has finished.
    async fn mint_store(
        &self,
        source: Source,
        jwt: &Secret,
        cleanup: &CleanupContext<'_>,
        state: &mut State,
        replace: bool,
    ) -> Result<Vec<String>, Error> {
        require_confirmed_mint(state, source)?;
        let source_name = source.as_str();
        let machine = Machine::load(&self.config.session_path).map_err(machine_error)?;
        let account =
            AccountClient::new(&self.config.account_base_url).map_err(|_| Error::UnsafeUrl)?;
        let request_id = machine::request_id();
        let permit = machine
            .permit_for_source(
                &account,
                &VaultSigner::with_helper(self.helper.clone())
                    .for_machine(machine.vault_key_id.as_deref())
                    .map_err(machine_error)?,
                source,
                &request_id,
            )
            .await
            .map_err(machine_error)?;
        // A permit is one-use and cannot recover a lost plaintext response. Journal
        // the possible child before POST so interruption cannot silently consume
        // another live-credential slot on retry. Status parentage lets a later
        // command revoke the lost child without recovering its plaintext.
        state
            .sources
            .entry(source_name.into())
            .or_default()
            .pending_mint = Some(PendingMint {
            request_id: request_id.clone(),
            parent_key_id: machine
                .key_id
                .clone()
                .ok_or_else(|| machine_error(machine::Error::NotEnrolled))?,
        });
        self.save(state)?;
        #[derive(Serialize)]
        struct MintRequest<'a> {
            permit: &'a str,
            request_id: &'a str,
        }
        let minted = match wire::mint(
            &self.client,
            jwt,
            &route(ROUTES.credentials, source, ""),
            &MintRequest {
                permit: &permit,
                request_id: &request_id,
            },
        )
        .await
        {
            Ok(minted) => minted,
            Err(error) => {
                if matches!(
                    error,
                    Error::Refused { .. } | Error::Retryable { .. } | Error::Unauthorized
                ) {
                    // An explicit refusal confirms no child was minted. Transport or
                    // decoding failures leave the result indeterminate and journaled.
                    state
                        .sources
                        .entry(source_name.into())
                        .or_default()
                        .pending_mint = None;
                    self.save(state)?;
                }
                return Err(error);
            }
        };
        safe_segment(&minted.id)?;
        if crate::display::contains_secret(&minted.id, &[&jwt.0, &permit, &minted.credential.0]) {
            return Err(Error::InvalidResponse);
        }
        let record = state.sources.entry(source_name.into()).or_default();
        record.ids.push(minted.id.clone());
        record.parent_key_ids.insert(
            minted.id.clone(),
            record
                .pending_mint
                .as_ref()
                .ok_or(Error::State)?
                .parent_key_id
                .clone(),
        );
        record.pending_mint = None;
        // Journal ownership before invoking another process so a crash or cleanup
        // failure can be completed by disconnect without touching others' ids.
        let cleanup_error = |error: &Error| match source {
            Source::Github => Error::Cleanup {
                message: error.to_string(),
            },
            Source::GithubApps => Error::GithubAppsCleanup {
                message: error.to_string(),
            },
        };
        if let Err(error) = self.save(state) {
            self.revoke(source, jwt, &minted.id, state, cleanup.current_key_id, None)
                .await
                .map_err(|revoke| {
                    if revoke.terminal().is_some() {
                        revoke
                    } else {
                        cleanup_error(&error)
                    }
                })?;
            return Err(error);
        }
        if let Err(error) = self
            .vault()
            .put(&source.vault_id(), &minted.credential, replace)
        {
            self.revoke(source, jwt, &minted.id, state, cleanup.current_key_id, None)
                .await
                .map_err(|revoke| {
                    if revoke.terminal().is_some() {
                        revoke
                    } else {
                        cleanup_error(&error)
                    }
                })?;
            state
                .sources
                .entry(source_name.into())
                .or_default()
                .forget(&minted.id);
            self.save(state)?;
            return Err(error);
        }
        state.sources.entry(source_name.into()).or_default().current = Some(minted.id.clone());
        self.save(state)?;
        // The old bearers stay live until the new one is durably in the vault and its
        // id is recorded. Then every other id this machine journaled is revoked, not
        // only the previous `current`: an id whose revoke failed on an earlier run is
        // still live (a consumer may be connected on it), and a later rotate that
        // revoked only `current` would leave it live for good.
        let stale: Vec<String> = state
            .sources
            .get(source_name)
            .map(|s| {
                s.ids
                    .iter()
                    .filter(|id| *id != &minted.id)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        let mut left_elsewhere = Vec::new();
        for id in stale {
            let removal = self
                .revoke(
                    source,
                    jwt,
                    &id,
                    state,
                    cleanup.current_key_id,
                    Some(cleanup.remote),
                )
                .await?;
            if let Removal::InAnotherAccount = removal {
                left_elsewhere.push(id);
                continue;
            }
            state
                .sources
                .entry(source_name.into())
                .or_default()
                .forget(&id);
            self.save(state)?;
        }
        Ok(left_elsewhere)
    }

    async fn revoke(
        &self,
        source: Source,
        jwt: &Secret,
        id: &str,
        state: &State,
        current_key_id: &str,
        snapshot: Option<&RemoteStatus>,
    ) -> Result<Removal, Error> {
        let listed = snapshot.and_then(|status| status.credentials.iter().find(|c| c.id == id));
        // The journal proves this computer minted a legacy bearer. A different
        // non-null parent instead requires the original machine key to revoke it.
        if listed
            .and_then(|c| c.parent_key_id.as_deref())
            .is_some_and(|parent| parent != current_key_id)
        {
            return Err(unconfirmed_revoke(&[id.into()], None));
        }
        safe_segment(id)?;
        if let wire::Revocation::Revoked =
            wire::revoke(&self.client, jwt, &route(ROUTES.credential, source, id)).await?
        {
            return Ok(Removal::Done);
        }
        // The service doesn't know the credential in this account. That proves that it is gone if
        // this account would show it. Callers pass no snapshot when revoking a credential minted
        // after status was read (the rollback after a failed vault write), because that snapshot
        // cannot list it.
        let parent = state
            .sources
            .get(source.as_str())
            .and_then(|s| s.parent_key_ids.get(id));
        match (parent, snapshot) {
            (Some(parent), _) if parent == current_key_id => Ok(Removal::Done),
            // Older journals don't name the parent.
            (None, Some(_)) => Ok(Removal::Done),
            // This computer made it with an earlier key. In this account a credential ends with its
            // key, and the status lists the ones that are left. But the computer can have changed
            // the account together with the key, and this account knows nothing about another one.
            (Some(parent), Some(_)) => match self.account_had_key(parent, current_key_id).await? {
                Some(true) => Ok(Removal::Done),
                Some(false) => Ok(Removal::InAnotherAccount),
                None => Err(unconfirmed_revoke(&[id.into()], None)),
            },
            (_, None) => Err(unconfirmed_revoke(&[id.into()], None)),
        }
    }

    /// Whether the account that this computer is in has or once had the machine key `key_id`. Its
    /// list keeps the keys of removed computers. `None` means that the list settles nothing.
    async fn account_had_key(
        &self,
        key_id: &str,
        current_key_id: &str,
    ) -> Result<Option<bool>, Error> {
        let read = async {
            let machine = Machine::load(&self.config.session_path).map_err(machine_error)?;
            let client =
                AccountClient::new(&self.config.account_base_url).map_err(|_| Error::UnsafeUrl)?;
            let jwt = self
                .worker_token(&client, &machine, machine::ACCOUNT_AUD)
                .await?;
            crate::status::read_keys(&client, &jwt)
                .await
                .map_err(|error| machine_error(error.into()))
        };
        let keys = match read.await {
            Ok(list) => list.keys,
            Err(error) if error.terminal().is_some() => return Err(error),
            Err(_) => return Ok(None),
        };
        let has = |id: &str| keys.iter().any(|key| key.key_id == id);
        // A list without the key in use is incomplete, or it is another account's because this
        // computer has signed in there meanwhile.
        Ok(has(current_key_id).then(|| has(key_id)))
    }

    /// The sources whose current credential this computer made, as its own journal says.
    pub(crate) fn recorded_sources(&self) -> Vec<Source> {
        let Ok(state) = self.load() else {
            return Vec::new();
        };
        Source::ALL
            .into_iter()
            .filter(|source| {
                state
                    .sources
                    .get(source.as_str())
                    .is_some_and(|record| record.current.is_some())
            })
            .collect()
    }

    /// The sources in this vault whose events have ended now that the computer `removed_key_id` is
    /// gone: no other live credential is left for them. Its own can still be listed for a moment,
    /// because the relay hears a little later that the key is gone. With `true`, it is, so the
    /// events came through that computer. An empty list doesn't tell whose the last one was.
    /// A source that can't be checked is left out.
    pub(crate) async fn sources_ended_with(&self, removed_key_id: &str) -> Vec<(Source, bool)> {
        let look = async {
            let vault = Vault {
                helper: &self.helper,
                deadline: Some(Instant::now() + REMOVAL_LOOK_LIMIT),
            };
            let Ok(entries) = vault.inventory() else {
                return Vec::new();
            };
            let saved: Vec<Source> = Source::ALL
                .into_iter()
                .filter(|source| entries.contains(&source.vault_id()))
                .collect();
            if saved.is_empty() {
                return Vec::new();
            }
            let Ok((jwt, _)) = self.jwt().await else {
                return Vec::new();
            };
            let mut ended = Vec::new();
            for source in saved {
                let Ok(remote) = self.remote(source, &jwt).await else {
                    continue;
                };
                if remote
                    .credentials
                    .iter()
                    .all(|c| c.parent_key_id.as_deref() == Some(removed_key_id))
                {
                    ended.push((source, !remote.credentials.is_empty()));
                }
            }
            ended
        };
        tokio::time::timeout(REMOVAL_LOOK_LIMIT, look)
            .await
            .unwrap_or_default()
    }

    pub async fn disconnect(
        &self,
        source: &str,
        mut progress: impl FnMut(Progress),
    ) -> Result<DisconnectOutcome, Error> {
        let source = self.source(source)?;
        let source_name = source.as_str();
        let (jwt, current_key_id) = self.jwt().await?;
        let _lock = self.lock()?;
        let mut state = self.load()?;
        let remote = self.remote(source, &jwt).await?;
        let cleanup = CleanupContext {
            current_key_id: &current_key_id,
            remote: &remote,
        };
        self.reconcile(source, &jwt, &mut state, &cleanup).await?;
        say(
            &mut progress,
            &format!("Disconnect {}: removing the connection...", source.label()),
        );
        let ids = state
            .sources
            .get(source_name)
            .map(|s| s.ids.clone())
            .unwrap_or_default();
        let mut unconfirmed = Vec::new();
        let mut first_failure = None;
        let mut old_connection = None;
        for id in ids {
            match self
                .revoke(source, &jwt, &id, &state, &current_key_id, Some(&remote))
                .await
            {
                Ok(Removal::Done) => {}
                // It stays recorded until everything else is done and the person hears of it.
                Ok(Removal::InAnotherAccount) => {
                    old_connection = Some(OldConnection::InAnotherAccount);
                    continue;
                }
                Err(Error::Refused { reason, .. }) if reason == "credential_unconfirmed" => {
                    unconfirmed.push(id);
                    continue;
                }
                Err(error) if error.terminal().is_some() => return Err(error),
                Err(error) => {
                    first_failure.get_or_insert(error);
                    continue;
                }
            }
            if let Some(record) = state.sources.get_mut(source_name) {
                record.forget(&id);
            }
            self.save(&state)?;
        }
        if !unconfirmed.is_empty() {
            return Err(unconfirmed_revoke(&unconfirmed, first_failure.as_ref()));
        }
        if let Some(error) = first_failure {
            return Err(error);
        }
        let vault_id = source.vault_id();
        // Only a grant that somebody made can be taken back. Read access that Service
        // Connections declares stays with it, and there is nothing left for it to read.
        if self.vault().granted(&vault_id)? {
            self.vault().grant("revoke-grant", &vault_id)?;
        }
        if self.vault().present(&vault_id)? {
            self.vault().command(&["remove", "--id", &vault_id], None)?;
        }
        state.sources.remove(source_name);
        self.save(&state)?;
        let message = match source {
            Source::Github => "Disconnected. This computer gets no GitHub events any more, and neither do the computers that share their keys with it. The GitHub App is still installed, so GitHub goes on sending its events to CortexKit until you uninstall it in your GitHub settings.",
            Source::GithubApps => "Disconnected GitHub Apps. This computer and the computers that share their keys with it get no events from them any more. GitHub goes on sending their events to CortexKit until you uninstall the apps there.",
        };
        let mut installations = remote.installations.clone();
        for installation in &mut installations {
            installation.account_login = wire::display_text(&installation.account_login);
        }
        Ok(DisconnectOutcome {
            source: source_name.into(),
            message: message.into(),
            state: StatusState::NotConnected,
            installations,
            old_connection,
        })
    }
}

fn connect_outcome(
    source: &str,
    mut installations: Vec<Installation>,
    state: ConnectionState,
) -> Result<ConnectOutcome, Error> {
    for installation in &mut installations {
        installation.account_login = wire::display_text(&installation.account_login);
    }
    let repository_count = installations
        .iter()
        .try_fold(0_u64, |total, i| total.checked_add(i.repository_count))
        .ok_or(Error::InvalidResponse)?;
    // Keep each installation's repository count next to its login.
    let listed = installations
        .iter()
        .map(|i| format!("{} ({} repositories)", i.account_login, i.repository_count))
        .collect::<Vec<_>>()
        .join(", ");
    let verb = match state {
        ConnectionState::AlreadyConnected => "Already connected",
        ConnectionState::Connected => "Connected",
    };
    let message = match Source::parse(source) {
        Some(Source::GithubApps) => format!("{verb} GitHub Apps"),
        _ => format!("{verb} GitHub: {listed}"),
    };
    Ok(ConnectOutcome {
        source: source.into(),
        state,
        message,
        installation_count: installations.len(),
        repository_count,
        installations,
        old_connection: None,
    })
}

fn safe_segment(id: &str) -> Result<(), Error> {
    if (1..=128).contains(&id.len())
        && !crate::display::contains_secret(id, &[])
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        Ok(())
    } else {
        Err(Error::InvalidResponse)
    }
}

fn public_login(login: &str, jwt: &Secret) -> bool {
    (1..=39).contains(&login.len())
        && login
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        && !crate::display::contains_secret(login, &[&jwt.0])
}

/// How long past an attempt's `expires_at` the relay keeps it `pending` so a slow
/// GitHub callback can still finish. Polling stops at the deadline, not at
/// `expires_at`, or an install completed in that window would go unrecorded.
const ATTEMPT_SETTLE_GRACE_MS: u64 = 2 * 60 * 1000;

/// How long `lock` waits for the state lock before reporting another run as busy.
#[cfg(unix)]
const LOCK_WAIT: Duration = Duration::from_secs(2);

/// How long a finished removal waits to learn what it means for GitHub events.
const REMOVAL_LOOK_LIMIT: Duration = Duration::from_secs(10);

/// A pending reason may be echoed into a JSON line only when it is a short,
/// lowercase snake-case token, never free text that could carry a secret or link.
fn is_pending_reason(reason: &str) -> bool {
    (1..=64).contains(&reason.len())
        && reason
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte == b'_')
}

/// Stable `refused` codes for `ck account relay connect <source> --json`, listed in
/// `relay connect --help` and pinned by tests. Codes outside this list are never returned.
pub const CONNECT_REFUSAL_CODES: [&str; 38] = [
    "account_deleted",
    "account_deletion_pending",
    "account_inactive",
    "account_login_required",
    "account_status_unavailable",
    "account_unavailable",
    "add_repositories_unsupported",
    "attempt_not_found",
    "auth_unavailable",
    "binding_pending",
    "busy",
    "cleanup_unconfirmed",
    "consent_unavailable",
    "credential_configuration",
    "credential_limit",
    "credential_unconfirmed",
    "declined",
    "exchange_disabled",
    "expired",
    "github_not_linked",
    "github_unavailable",
    "helper_error",
    "installation_not_authorized",
    "invalid_response",
    "machine_error",
    "mint_unconfirmed",
    "missing_credentials",
    "relay_refused",
    "relay_security_unavailable",
    "resume_login",
    "state_error",
    "timed_out",
    "transport_error",
    "unauthorized",
    "unknown_source",
    "unsafe_url",
    "unsupported_source",
    "vault_error",
];

fn connect_reason_code(reason: &str) -> &'static str {
    match reason {
        "github_not_linked" => "github_not_linked",
        "github_unavailable" => "github_unavailable",
        "binding_pending" => "binding_pending",
        "exchange_disabled" => "exchange_disabled",
        "relay_security_unavailable" => "relay_security_unavailable",
        "unknown_source" => "unknown_source",
        "credential_limit" => "credential_limit",
        "account_inactive" => "account_inactive",
        "account_unavailable" => "account_unavailable",
        "account_status_unavailable" => "account_status_unavailable",
        "consent_unavailable" => "consent_unavailable",
        "credential_configuration" => "credential_configuration",
        "attempt_not_found" => "attempt_not_found",
        "expired" => "expired",
        "declined" => "declined",
        "installation_not_authorized" => "installation_not_authorized",
        "credential_unconfirmed" => "credential_unconfirmed",
        "mint_unconfirmed" => "mint_unconfirmed",
        _ => "relay_refused",
    }
}

/// The stable refusal code for `relay connect <source> --json`. An unrecognized
/// `reason` from a refusal maps to `relay_refused`, never to service-supplied text.
pub fn connect_refusal_code(error: &Error) -> &'static str {
    match error {
        Error::AccountDeleted => "account_deleted",
        Error::AccountDeletionPending => "account_deletion_pending",
        Error::NoSession => "account_login_required",
        Error::Unauthorized => "unauthorized",
        Error::Machine { .. } => "machine_error",
        Error::Refused { reason, .. }
        | Error::Retryable { reason, .. }
        | Error::AttemptEnded { reason, .. } => connect_reason_code(reason),
        Error::Transport => "transport_error",
        Error::InvalidResponse => "invalid_response",
        Error::MissingCredentials => "missing_credentials",
        Error::AddRepositoriesUnsupported => "add_repositories_unsupported",
        Error::State => "state_error",
        #[cfg(windows)]
        Error::LocalAppDataUnavailable => "state_error",
        Error::AuthUnavailable => "auth_unavailable",
        Error::Helper { .. } => "helper_error",
        Error::Vault { .. } | Error::Payload => "vault_error",
        Error::UnsafeUrl => "unsafe_url",
        Error::Cleanup { .. } | Error::GithubAppsCleanup { .. } => "cleanup_unconfirmed",
        Error::Busy | Error::GithubStatusBusy => "busy",
        Error::ResumeLogin => "resume_login",
        Error::TimedOut => "timed_out",
        Error::Unsupported { .. } => "unsupported_source",
    }
}

fn settle_deadline(expires_at_ms: u64) -> u64 {
    expires_at_ms.saturating_add(ATTEMPT_SETTLE_GRACE_MS)
}

fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .try_into()
        .unwrap_or(u64::MAX)
}

#[cfg(test)]
mod plexus_status_tests {
    use super::*;
    use crate::plexus_relay::{Status, UnavailableReason};
    use serde_json::json;

    fn provisioned(consumer_connected: bool) -> StatusOutcome {
        StatusOutcome {
            source: "github".into(),
            state: StatusState::NotConnected,
            message: String::new(),
            credential_recorded: true,
            credential_present: true,
            credential_live: true,
            live_credential_ids: vec!["credential-id".into()],
            this_computer_credential_ids: vec!["credential-id".into()],
            other_computers_credential_ids: vec![],
            legacy_credential_ids: vec![],
            journaled_legacy_credential_ids: vec![],
            pending_mint_message: None,
            plexus_grant: true,
            installation_count: 1,
            repository_count: 3,
            installations: vec![Installation {
                installation_id: 1,
                account_login: "example-org".into(),
                repository_count: 3,
                binding_gen: None,
            }],
            consumer: serde_json::from_value(json!({
                "connected": consumer_connected, "connected_at": null, "last_close": null
            }))
            .unwrap(),
            plexus: None,
            watched_by_other_computer: false,
        }
    }

    #[test]
    fn plexus_report_overrides_the_account_socket_summary() {
        let rejected = provisioned(true).with_plexus(Status::Reported {
            source: "github".into(),
            state: "credential_rejected".into(),
            last_event_at: None,
            message: Some("The relay rejected the credential.".into()),
        });
        assert_eq!(
            rejected.message,
            "GitHub needs attention (The saved connection doesn't work any more, usually because the computer that made it was removed. To connect again, run `ck account relay connect github`.)"
        );
        assert!(matches!(rejected.state, StatusState::NeedsAttention));
        let connected = provisioned(false).with_plexus(Status::Reported {
            source: "github".into(),
            state: "connected".into(),
            last_event_at: Some("2026-10-08T21:00:00Z".into()),
            message: None,
        });
        assert_eq!(connected.message, "GitHub: connected (3 repositories)");
        assert!(matches!(connected.state, StatusState::Connected));
        let value = serde_json::to_value(connected).unwrap();
        assert_eq!(value["plexus"]["state"], "connected");
        assert_eq!(value["plexus"]["last_event_at"], "2026-10-08T21:00:00Z");
    }

    fn reported(state: &str) -> Status {
        Status::Reported {
            source: "github".into(),
            state: state.into(),
            last_event_at: None,
            message: (state != "connected").then(|| "A sentence about the state.".into()),
        }
    }

    fn unavailable() -> Status {
        Status::Unavailable {
            reason: UnavailableReason::BusUnreachable,
            message: "no answer".into(),
        }
    }

    /// The vault brought the connection here from the computer that made it.
    fn second_computer() -> StatusOutcome {
        StatusOutcome {
            credential_recorded: false,
            credential_live: false,
            this_computer_credential_ids: vec![],
            other_computers_credential_ids: vec!["credential-id".into()],
            ..provisioned(true)
        }
    }

    #[test]
    fn a_connection_that_another_computer_made_is_connected() {
        let mut ungranted = second_computer();
        ungranted.plexus_grant = false;
        let status = ungranted.with_plexus(reported("connected"));
        assert_eq!(status.message, "GitHub: connected (3 repositories)");
        let value = serde_json::to_value(&status).unwrap();
        assert!(value.get("watched_by_other_computer").is_none());

        let status = second_computer().with_plexus(reported("not_home"));
        assert!(matches!(status.state, StatusState::Connected));
        assert!(status.watched_by_other_computer);
        assert_eq!(
            status.message,
            "GitHub: connected (3 repositories). Another of your computers watches GitHub right now."
        );

        // Without an answer from Service Connections, a live credential of any computer is
        // enough.
        let status = second_computer().with_plexus(unavailable());
        assert_eq!(status.message, "GitHub: connected (3 repositories)");
    }

    #[test]
    fn a_working_connection_still_needs_the_github_installation() {
        for state in ["connected", "not_home"] {
            let mut uninstalled = second_computer();
            uninstalled.installation_count = 0;
            uninstalled.installations.clear();
            assert_eq!(
                uninstalled.with_plexus(reported(state)).message,
                "GitHub needs attention (GitHub App installation is missing)"
            );
            let mut apps = second_computer();
            apps.source = "github-apps".into();
            apps.installation_count = 0;
            assert!(matches!(
                apps.with_plexus(reported(state)).state,
                StatusState::Connected
            ));
        }
    }

    #[test]
    fn a_saved_connection_without_any_live_credential_names_the_way_back() {
        for (source, command) in [
            ("github", "`ck account relay connect github`."),
            ("github-apps", "`ck account relay connect github-apps`."),
        ] {
            // The computer that made the connection is gone, and its record is still here.
            let mut orphaned = second_computer();
            orphaned.source = source.into();
            orphaned.live_credential_ids.clear();
            orphaned.other_computers_credential_ids.clear();
            let by_service = orphaned.with_plexus(unavailable());
            // Another credential of the account can be live, although the saved one is refused.
            let mut refused = second_computer();
            refused.source = source.into();
            let refused = refused.with_plexus(reported("credential_rejected"));
            for status in [by_service, refused] {
                assert!(matches!(status.state, StatusState::NeedsAttention));
                assert!(
                    status.message.contains("doesn't work any more")
                        && status.message.contains("was removed")
                        && status.message.contains(command),
                    "{}",
                    status.message
                );
            }
        }
    }

    #[test]
    fn an_empty_vault_without_a_live_credential_of_this_computer_is_not_connected() {
        // Another computer disconnected, which also emptied this vault. This computer's journal
        // still names a credential that has ended.
        let mut emptied = second_computer();
        emptied.credential_recorded = true;
        emptied.credential_present = false;
        let status = emptied.with_plexus(reported("not_home"));
        assert_eq!(status.message, "GitHub: not connected");

        // Its own credential is still live, so something is left to remove here.
        let mut leftover = provisioned(true);
        leftover.credential_present = false;
        assert_eq!(
            leftover.with_plexus(reported("not_home")).message,
            "GitHub needs attention (credential missing from the vault)"
        );
    }

    #[test]
    fn unavailable_plexus_keeps_the_account_result_and_adds_json_reason() {
        let status = provisioned(true).with_plexus(Status::Unavailable {
            reason: UnavailableReason::BusUnreachable,
            message: "Plexus status isn't available: the local bus could not be reached".into(),
        });
        assert_eq!(status.message, "GitHub: connected (3 repositories)");
        let value = serde_json::to_value(status).unwrap();
        assert_eq!(value["plexus"]["availability"], "unavailable");
        assert_eq!(value["plexus"]["reason"], "bus_unreachable");
    }
}

#[cfg(test)]
mod connect_refusal_code_tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn refusal_codes_cover_every_error_variant_and_nothing_outside_the_list() {
        assert_eq!(CONNECT_REFUSAL_CODES.len(), 38);
        assert!(CONNECT_REFUSAL_CODES
            .windows(2)
            .all(|pair| pair[0] < pair[1]));
        let listed: BTreeSet<&'static str> = CONNECT_REFUSAL_CODES.into_iter().collect();

        let mut errors = vec![
            Error::AccountDeleted,
            Error::AccountDeletionPending,
            Error::NoSession,
            Error::Unauthorized,
            Error::Machine {
                message: "machine".into(),
                cause: None,
                pause: None,
            },
            Error::Transport,
            Error::InvalidResponse,
            Error::MissingCredentials,
            Error::AddRepositoriesUnsupported,
            Error::State,
            Error::AuthUnavailable,
            Error::Helper {
                message: crate::helper::Error::Layout(PathBuf::from("/tmp/not-bin")),
            },
            Error::Vault {
                message: "vault".into(),
            },
            Error::Payload,
            Error::UnsafeUrl,
            Error::Cleanup {
                message: "cleanup".into(),
            },
            Error::GithubAppsCleanup {
                message: "cleanup".into(),
            },
            Error::Busy,
            Error::ResumeLogin,
            Error::TimedOut,
            Error::Unsupported {
                source_name: "other".into(),
            },
        ];
        #[cfg(windows)]
        errors.push(Error::LocalAppDataUnavailable);

        let reasons = [
            "github_not_linked",
            "github_unavailable",
            "binding_pending",
            "exchange_disabled",
            "relay_security_unavailable",
            "unknown_source",
            "credential_limit",
            "account_inactive",
            "account_unavailable",
            "account_status_unavailable",
            "consent_unavailable",
            "credential_configuration",
            "attempt_not_found",
            "expired",
            "declined",
            "installation_not_authorized",
            "relay_refused",
            "credential_unconfirmed",
            "mint_unconfirmed",
        ];
        for reason in reasons {
            let reason = reason.to_owned();
            errors.push(Error::Refused {
                reason: reason.clone(),
                message: "m".into(),
            });
            errors.push(Error::Retryable {
                reason: reason.clone(),
                message: "m".into(),
            });
            errors.push(Error::AttemptEnded {
                reason,
                message: "m".into(),
            });
        }

        let mut produced = BTreeSet::new();
        for error in &errors {
            let code = connect_refusal_code(error);
            assert!(listed.contains(code), "unlisted code {code} from {error:?}");
            produced.insert(code);
        }
        assert_eq!(
            produced, listed,
            "every listed code is produced by a variant"
        );

        for unknown in ["access_denied", "future_reason", "ckwr_secret", ""] {
            let error = Error::AttemptEnded {
                reason: unknown.into(),
                message: "m".into(),
            };
            assert_eq!(connect_refusal_code(&error), "relay_refused");
        }
    }
}

#[cfg(test)]
mod connect_outcome_tests {
    use super::*;

    /// One connect can link several GitHub installations; the outcome names each one.
    #[test]
    fn connected_message_lists_every_installation() {
        let installations = vec![
            Installation {
                binding_gen: None,
                installation_id: 1,
                account_login: "example-org".into(),
                repository_count: 36,
            },
            Installation {
                binding_gen: None,
                installation_id: 2,
                account_login: "example-user".into(),
                repository_count: 3,
            },
        ];
        let outcome = connect_outcome("github", installations, ConnectionState::Connected).unwrap();
        assert_eq!(
            outcome.message,
            "Connected GitHub: example-org (36 repositories), example-user (3 repositories)"
        );
        assert_eq!(outcome.installation_count, 2);
        assert_eq!(outcome.repository_count, 39);
        assert_eq!(outcome.installations.len(), 2);
    }
}

#[cfg(test)]
mod state_reader_tests {
    use super::*;

    fn relay_at(path: PathBuf) -> Relay {
        Relay::new(Config {
            base_url: "https://hooks.cortexkit.io".into(),
            account_base_url: "https://account.cortexkit.io".into(),
            session_path: path.with_file_name("machine.json"),
            state_path: path,
            #[cfg(feature = "test-seam")]
            auth_bin: None,
            poll_interval: Duration::from_secs(1),
            poll_timeout: Duration::from_secs(1),
            open_browser: Box::new(|_| false),
        })
        .unwrap()
    }

    #[test]
    fn relay_refuses_valid_json_padded_past_the_size_cap() {
        let root = crate::test_support::private_tempdir();
        let path = root.path().canonicalize().unwrap().join("state/relay.json");
        let relay = relay_at(path.clone());
        let mut bytes = serde_json::to_vec(&State::default()).unwrap();
        bytes.resize(MAX_STATE_BYTES - 1, b' ');
        write_secret_atomic(&path, &bytes).unwrap();
        assert!(relay.load().is_ok());
        bytes.push(b' ');
        write_secret_atomic(&path, &bytes).unwrap();
        assert!(matches!(relay.load(), Err(Error::State)));
    }

    #[cfg(unix)]
    #[test]
    fn relay_rejects_state_and_lock_fifos_without_waiting_for_a_peer() {
        use crate::secret_file::test_helpers::{fifo, promptly};
        let root = crate::test_support::private_tempdir();
        let path = root.path().canonicalize().unwrap().join("relay.json");
        fifo(&path);
        fifo(&path.with_extension("lock"));
        let (load, lock) = promptly(move || {
            let relay = relay_at(path);
            (relay.load(), relay.lock())
        });
        assert!(matches!(load, Err(Error::State)));
        assert!(matches!(lock, Err(Error::State)));
    }

    #[cfg(unix)]
    #[test]
    fn relay_rejects_a_symlinked_parent_for_both_state_and_lock() {
        let root = crate::test_support::private_tempdir();
        let root = root.path().canonicalize().unwrap();
        let real = root.join("real/relay.json");
        relay_at(real.clone()).save(&State::default()).unwrap();
        std::os::unix::fs::symlink(real.parent().unwrap(), root.join("alias")).unwrap();
        let relay = relay_at(root.join("alias/relay.json"));
        assert!(matches!(relay.load(), Err(Error::State)));
        assert!(matches!(relay.lock(), Err(Error::State)));
        assert!(!real.with_extension("lock").exists());
    }

    #[cfg(windows)]
    #[test]
    fn journal_and_lock_are_private_and_a_second_operation_is_refused() {
        let root = crate::test_support::private_tempdir();
        let path = root.path().join("state/relay.json");
        let relay = relay_at(path.clone());
        let lock = relay.lock().unwrap();
        assert!(matches!(relay.lock(), Err(Error::Busy)));
        relay.save(&State::default()).unwrap();
        assert!(relay.load().unwrap().sources.is_empty());
        subc_os::windows_acl::test_support::assert_owner_only(&path, false, true);
        subc_os::windows_acl::test_support::assert_owner_only(
            &path.with_extension("lock"),
            false,
            true,
        );
        drop(lock);
        drop(relay.lock().unwrap());
        subc_os::windows_acl::test_support::apply_sddl(&path, "D:P(A;;FA;;;WD)", false).unwrap();
        assert!(matches!(relay.load(), Err(Error::State)));
    }
}
