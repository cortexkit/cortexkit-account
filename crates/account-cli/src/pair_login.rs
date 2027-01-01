//! One sign-in that adds a new computer to the account twice over: its vault machine
//! key on the account service and its Connected Devices keys on rendezvous, approved
//! together with one code in the paired-device sign-in flow.
//!
//! The order matters because the sign-in's authorization lives five minutes and is
//! spent exactly once:
//! 1. Connected Devices stages its keys before the browser opens, waiting briefly if it says
//!    it isn't ready. If it is in an account already and names it, there is no pair to join:
//!    `ck account login` then adds only the vault key, and only to that account.
//! 2. The sign-in runs as for a machine-only login, with `pair: true` on its start. With
//!    `--signed-in`, `first_computer.rs` gets the same credentials without a browser.
//! 3. Connected Devices says which copy of this computer it runs in, if it knows.
//!    Rendezvous issues a challenge, unless another copy has taken this one's place. This
//!    computer checks that its fingerprint and metadata hash match what it sent, signs it
//!    with the vault key, and Connected Devices signs it with its own keys.
//! 4. The registration body is saved owner-only before it is sent, because a lost reply
//!    is recovered only by resending exactly those bytes. When that can no longer
//!    succeed, the saved body is dropped and the person signs in again.
//! 5. The reply is stored as this computer's pending enrollment, including the
//!    Connected Devices half to hand over. The approval wait then hands it over and
//!    collects the vault key once the request is active.

use std::time::{Duration, Instant};

use rand_core::{OsRng, RngCore};
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::{
    client::{AccountClient, ClientError, Pause},
    connected_devices::{ConnectedDevices, JoinSteps, Material, ProofRequest, StepError},
    deletion::TerminalRefusal,
    device_scalar::{validate_ed25519, validate_hex32},
    device_transcript::{
        pair_machine_transcript, PairApprovalFingerprint, PairChallenge, PairKeys, PairMetadata,
    },
    devices::Terminal,
    enrollment_state::{self, PairPending, PairRegistration, Pending},
    first_computer::AppSignIn,
    machine::{self, ConfirmedEnrollment, EnrollmentProgress, Error, Machine, Paths},
    machine_signer::MachineSigner,
    notice::EnrollmentView,
};

pub(crate) const RENDEZVOUS_ORIGIN: &str = "https://rdv.cortexkit.io";

pub struct Rendezvous(AccountClient);

impl Rendezvous {
    /// Helper output and saved registration state can name a destination but cannot
    /// authorize it to receive enrollment credentials.
    pub fn new(origin: &str) -> Result<Self, PairError> {
        let url = reqwest::Url::parse(origin).map_err(|_| PairError::UntrustedRendezvous)?;
        let trusted = url.origin().ascii_serialization() == RENDEZVOUS_ORIGIN;
        #[cfg(feature = "test-seam")]
        let trusted = trusted || crate::client::is_loopback(&url);
        if !trusted || url.path() != "/" {
            return Err(PairError::UntrustedRendezvous);
        }
        Ok(Self(AccountClient::new(origin)?))
    }

    pub(crate) fn into_client(self) -> AccountClient {
        self.0
    }
}

const STARTUP_WAIT: Duration = Duration::from_secs(60);
const STARTUP_POLL_SECONDS: u64 = 3;

/// A plain login can offer to pair only if Connected Devices promptly confirms that
/// it isn't joined and has no request waiting. This doesn't stage keys.
pub fn can_offer_pairing() -> bool {
    use crate::join_enroll::{ask, State};
    let join = ConnectedDevices::until(Instant::now() + Duration::from_secs(3));
    matches!(ask(&join), Ok(State::Nothing | State::Over { .. }))
}

/// One startup wait budget and one notice per login, even if it later needs another key.
pub struct MaterialWait<'a, T> {
    terminal: &'a T,
    deadline: Option<Instant>,
    next_poll: Option<Instant>,
    announced: bool,
}

impl<'a, T: Terminal> MaterialWait<'a, T> {
    pub fn new(terminal: &'a T) -> Self {
        Self {
            terminal,
            deadline: None,
            next_poll: None,
            announced: false,
        }
    }

    async fn material(
        &mut self,
        join: &ConnectedDevices,
        machine_key_id: &str,
        sign_in: Option<&AppSignIn>,
    ) -> Result<Material, PairError> {
        let first = match join.material(machine_key_id) {
            Err(error) if error.still_starting() => error,
            result => return result.map_err(material_refusal),
        };
        // The test terminal skips sleeping, but each requested pause still spends that much
        // of the budget. The real clock also counts time spent in the helper.
        let clock = Instant::now();
        let mut now = clock.max(self.next_poll.unwrap_or(clock));
        let deadline = *self.deadline.get_or_insert(now + STARTUP_WAIT);
        let deadline = sign_in.map_or(deadline, |sign_in| {
            deadline.min(sign_in.deadline_for_another_key())
        });
        loop {
            let left = deadline.saturating_duration_since(now);
            let seconds = left.as_secs().min(STARTUP_POLL_SECONDS);
            if seconds == 0 {
                break;
            }
            if !self.announced {
                self.terminal.enrollment_progress(EnrollmentProgress::Notice(
                    "Connected Devices is still starting on this computer. Waiting for up to a minute.",
                ))?;
                self.announced = true;
            }
            let delay = Duration::from_secs(seconds);
            let next_poll = now + delay;
            self.next_poll = Some(next_poll);
            self.terminal.wait(seconds).await;
            if seconds < STARTUP_POLL_SECONDS || next_poll.max(Instant::now()) >= deadline {
                break;
            }
            // A repeat may itself take time. Don't let a stuck helper extend the wait.
            match ConnectedDevices::until(deadline).material(machine_key_id) {
                Err(error) if error.still_starting() => {}
                Err(StepError::Unavailable {
                    helper_replied: false,
                    ..
                }) if Instant::now() >= deadline => break,
                result => return result.map_err(material_refusal),
            }
            now = next_poll.max(Instant::now());
        }
        Err(PairError::Step(first))
    }
}

/// The keys and descriptive fields Connected Devices staged for this computer, checked
/// before any sign-in starts.
pub struct Staged {
    pub material: Material,
    /// The vault key Connected Devices recorded for this pair, which every later step
    /// must name again.
    pub machine_key_id: String,
}

impl Staged {
    /// Asks Connected Devices for its staged keys and checks them against this
    /// computer: the platform must be the one this build signs in as, and its Ed25519
    /// key must differ from the vault key, because each signs a different statement.
    async fn fetch(
        join: &ConnectedDevices,
        machine_key_id: &str,
        machine_public: &str,
        wait: &mut MaterialWait<'_, impl Terminal>,
        sign_in: Option<&AppSignIn>,
    ) -> Result<Self, PairError> {
        let material = wait.material(join, machine_key_id, sign_in).await?;
        validate_hex32("x25519_pubkey_hex", &material.x25519_pubkey_hex)
            .map_err(|_| PairError::Step(StepError::Invalid))?;
        validate_ed25519("ed25519_pubkey_hex", &material.ed25519_pubkey_hex)
            .map_err(|_| PairError::Step(StepError::Invalid))?;
        if material.platform != machine::build_platform()
            || material.ed25519_pubkey_hex == machine_public
        {
            return Err(PairError::Step(StepError::Invalid));
        }
        Ok(Self {
            material,
            machine_key_id: machine_key_id.into(),
        })
    }

    /// [`Self::fetch`] for a sign-in that starts while this computer has no request of its
    /// own any more. A join that Connected Devices still keeps has then lost its other
    /// half, for example because the request was cancelled in the account. Nobody could
    /// finish it, and it would refuse every new sign-in, so it is dropped once.
    pub async fn fetch_anew(
        join: &ConnectedDevices,
        machine_key_id: &str,
        machine_public: &str,
        wait: &mut MaterialWait<'_, impl Terminal>,
        sign_in: Option<&AppSignIn>,
    ) -> Result<Self, PairError> {
        match Self::fetch(join, machine_key_id, machine_public, wait, sign_in).await {
            Err(PairError::Step(StepError::Refused { code, .. })) if code == "already_waiting" => {
                join.cancel().map_err(PairError::Step)?;
                Self::fetch(join, machine_key_id, machine_public, wait, sign_in).await
            }
            staged => staged,
        }
    }

    /// [`Self::fetch`] while an earlier request of this computer is still saved and nobody knows
    /// whether the account has it. If it has, that request needs the keys that Connected Devices
    /// keeps, so no join is dropped here.
    pub async fn fetch_beside_saved(
        join: &ConnectedDevices,
        machine_key_id: &str,
        machine_public: &str,
        wait: &mut MaterialWait<'_, impl Terminal>,
        sign_in: Option<&AppSignIn>,
    ) -> Result<Self, PairError> {
        Self::fetch(join, machine_key_id, machine_public, wait, sign_in)
            .await
            .map_err(|error| match error {
                PairError::Step(StepError::Refused { code, .. }) if code == "already_waiting" => {
                    PairError::WaitsForAnother
                }
                error => error,
            })
    }

    /// Validate the rendezvous origin before starting the sign-in.
    pub fn rendezvous(&self) -> Result<Rendezvous, PairError> {
        Rendezvous::new(&self.material.rendezvous_url)
    }

    fn keys(&self, machine_public: &str) -> PairKeys {
        PairKeys {
            machine_ed25519_hex: machine_public.into(),
            x25519_hex: self.material.x25519_pubkey_hex.clone(),
            ed25519_hex: self.material.ed25519_pubkey_hex.clone(),
        }
    }

    fn metadata(&self, name: &str) -> PairMetadata {
        PairMetadata {
            capabilities: self.material.capabilities.clone(),
            name: name.into(),
            platform: self.material.platform.clone(),
            push_seal_pubkey_hex: self.material.push_seal_pubkey_hex.clone(),
        }
    }
}

/// Keeps `already_joined` apart from every other refusal, because only then can the vault
/// key be all that is missing. An account id in another form counts as none.
fn material_refusal(error: StepError) -> PairError {
    match error {
        StepError::Refused { code, detail, .. } if code == "already_joined" => {
            PairError::AlreadyJoined {
                account: detail
                    .as_ref()
                    .and_then(|detail| detail.get("account_id"))
                    .and_then(serde_json::Value::as_str)
                    .filter(|account| machine::ulid(account).is_ok())
                    .map(str::to_owned),
            }
        }
        error => PairError::Step(error),
    }
}

/// The longest message that the JSON lines of the login carry in full.
const MAX_MESSAGE_CHARS: usize = 512;

/// How to sign in Connected Devices on a computer that has only its account key. `method` is how
/// this computer joined, because another one can belong to another account of the same person.
///
/// The two files can sign in as the person while they are fresh. So they go into a folder of
/// their own, never into the current one, which can be shared or synchronized. `human-token`
/// makes the folder, open to this person only.
///
/// The options are named in words. A finished command would need the folder four times, which
/// is too long for the message, and each shell takes a placeholder in another way: `cmd.exe`
/// makes a folder with the name `$DIR` in the current one.
pub fn sign_in_the_other_half(method: Option<&str>) -> String {
    let method = method.map_or_else(
        || "the way you sign in after `--method`".to_owned(),
        |method| format!("`--method {method}`"),
    );
    let text = |folder: &str| {
        format!("This computer is in your account, but its Connected Devices isn't. To sign it in, run `ck account human-token` with {method}, and with new files after `--output` and `--signin-context-output`, both in {folder}. Sign in to the same account. Within 5 minutes, run `ck callosum enroll` with the first file after `--account-file` and the second after `--signin-context-file`. Then delete the folder: its files can sign in as you.")
    };
    new_folder()
        .map(|folder| text(&format!("the new folder {folder}")))
        .filter(|text| text.chars().count() <= MAX_MESSAGE_CHARS)
        .unwrap_or_else(|| text("a new private folder in your own temporary folder"))
}

/// A folder that doesn't exist yet, in this person's temporary folder.
fn new_folder() -> Option<String> {
    let temp = std::env::temp_dir();
    // `human-token` refuses a path with a symbolic link in it, and on a Mac the temporary
    // folder is behind one.
    #[cfg(unix)]
    let temp = temp.canonicalize().ok()?;
    let name = format!("ck-{:08x}", OsRng.next_u32());
    let folder = temp.join(name).to_str()?.to_owned();
    // A character that a terminal doesn't show would make the shown path another one.
    (!folder.chars().any(crate::display::unsafe_character)).then_some(folder)
}

/// For a computer whose account key works: whether its Connected Devices is in `account`
/// too. Nothing is left staged afterwards. `method` is how this computer joined, if known.
/// This is the check for a run without a person, whose answers apps rely on. With a person,
/// `join_enroll.rs` looks, too, whether a request waits, and signs in Connected Devices.
pub fn other_half(
    join: &impl JoinSteps,
    machine_key_id: &str,
    account: &str,
    method: Option<&str>,
) -> Result<(), PairError> {
    match join.status() {
        Ok(status) if status.state == "active" && status.account.is_some() => {
            return same_account(status.account.as_deref().unwrap_or_default(), account);
        }
        // This answer is only about a join made together with an account key. A computer
        // that joined in another way says so when it is asked for its keys.
        Ok(_) | Err(StepError::Refused { .. }) => {}
        Err(error) => return Err(PairError::Step(error)),
    }
    if joined_otherwise(join, machine_key_id, account)? {
        Ok(())
    } else {
        Err(PairError::OtherHalfMissing(sign_in_the_other_half(method)))
    }
}

/// `named` is the account that Connected Devices is in, `account` the one of the account key.
pub(crate) fn same_account(named: &str, account: &str) -> Result<(), PairError> {
    if named == account {
        Ok(())
    } else {
        Err(PairError::Machine(Error::ConnectedDevicesElsewhere))
    }
}

/// Whether Connected Devices is in `account` through a join that `join status` doesn't know.
/// It prepares keys for a new join when it is asked, and those are dropped again.
pub(crate) fn joined_otherwise(
    join: &impl JoinSteps,
    machine_key_id: &str,
    account: &str,
) -> Result<bool, PairError> {
    match join.material(machine_key_id).map_err(material_refusal) {
        Ok(_) => {
            let _ = join.cancel();
            Ok(false)
        }
        Err(PairError::AlreadyJoined {
            account: Some(named),
        }) => same_account(&named, account).map(|()| true),
        Err(PairError::AlreadyJoined { account: None }) => Err(PairError::AccountNotNamed),
        Err(PairError::Step(StepError::Refused { code, .. })) if code == "no_machine_key" => {
            Ok(false)
        }
        Err(error) => Err(error),
    }
}

/// Stops the join that Connected Devices keeps for the request `pending`, and no other one. Only
/// a join that names this request counts as its own. If another one may be left, or if this one
/// is finished, the returned line tells the person how to end it.
///
/// The question for the status isn't only a look: if a join was approved, Connected Devices
/// finishes it then and answers `active`. It would do the same by itself a little later, for any
/// request. Without the question, the join of another request could be cancelled. With a Connected
/// Devices whose `join cancel` can't name a request, another one can still take the place between
/// the question and the cancellation.
pub fn stop_join(join: &impl JoinSteps, pending: &Pending) -> Option<&'static str> {
    pending.pair.as_ref()?;
    stop_request(join, &pending.device_id, &pending.account)
}

/// [`stop_join`] for the request `request_id` to join `account`, which can also be one for
/// Connected Devices alone.
pub fn stop_request(
    join: &impl JoinSteps,
    request_id: &str,
    account: &str,
) -> Option<&'static str> {
    let (request, named) = match join.status() {
        Ok(status) if status.state == "active" => {
            return (status.enrollment_id.as_deref() == Some(request_id))
                .then_some("Connected Devices on this computer has finished joining with this request. To sign it out, run `ck callosum devices remove this-computer`.");
        }
        Ok(status) if status.state == "none" && status.enrollment_id.is_none() => return None,
        Ok(status) => (status.enrollment_id, status.account),
        Err(refused @ StepError::Refused { .. }) => {
            let (request, account) = refused.names();
            (request.map(str::to_owned), account.map(str::to_owned))
        }
        Err(_) => return Some("Connected Devices on this computer didn't say whether it still waits to join. If it does, end that with `ck callosum join cancel`."),
    };
    if request.as_deref() != Some(request_id) || named.is_some_and(|named| named != account) {
        return Some(ANOTHER_LEFT_ALONE);
    }
    match join.cancel_request(request_id) {
        Ok(()) => None,
        Err(StepError::Refused { code, .. }) if code == "mismatch" => Some(ANOTHER_LEFT_ALONE),
        Err(_) => Some("Connected Devices on this computer may still wait to join. To end that, run `ck callosum join cancel`."),
    }
}

const ANOTHER_LEFT_ALONE: &str = "Connected Devices on this computer may wait for another request, so that one was left alone. To end it, run `ck callosum join cancel`.";

#[derive(Debug, thiserror::Error)]
pub enum PairError {
    #[error(transparent)]
    Machine(#[from] Error),
    #[error(transparent)]
    Step(StepError),
    /// Connected Devices is in an account already, so it stages nothing. `account` is that
    /// account, if Connected Devices named it; older versions don't.
    #[error("Connected Devices on this computer is already signed in, so only the account key can be missing. Run `ck account login` without --pair to add it.")]
    AlreadyJoined { account: Option<String> },
    /// The account refuses a pair with an account key that it already has, so a pair could
    /// only add this computer a second time, with a second key. The text comes from
    /// `sign_in_the_other_half`.
    #[error("{0}")]
    OtherHalfMissing(String),
    /// Said instead of dropping that join, because this computer's own earlier request can need it.
    #[error("Connected Devices on this computer still waits with another request, so nothing was changed. To give that one up, run `ck callosum join cancel`. Then run `ck account login --pair` again.")]
    WaitsForAnother,
    #[error("This computer is in your account, but Connected Devices doesn't say which account it is in itself. Update CortexKit on this computer, then try again.")]
    AccountNotNamed,
    /// Connected Devices doesn't know the account of this computer's account key, so it can't
    /// refuse this sign-in itself.
    #[error("You signed in to account {signed_in}, but this computer is in account {computer}. So Connected Devices wasn't signed in, and nothing was changed. Run `ck account login --pair` again, and sign in the way you did when you added this computer.")]
    OtherAccountSignedIn { signed_in: String, computer: String },
    #[error("This computer is already asking to join an account. To go on with that, run `ck callosum enroll --resume`. To give it up, run `ck callosum withdraw`, then sign in again.")]
    OwnRequestWaits,
    #[error("The request to sign in Connected Devices is over, so nothing waits any more. Another device can have refused it. This computer is still in your account. To ask again, run `ck account login --pair`.")]
    RequestOver,
    /// The text says why, as far as the account told it.
    #[error("Your account didn't accept the sign-in for Connected Devices. {0} This computer is still in your account. To try again, run `ck account login --pair`.")]
    SignInNotTaken(String),
    #[error("CortexKit can't sign in Connected Devices right now. Nothing was changed. Wait a few minutes, then run `ck account login --pair` again.")]
    ServiceBusy,
    #[error("This computer couldn't check that the answer really came from CortexKit, so nothing was saved. If you're in a company network, run `ck account login --pair` again from another one.")]
    AnswerNotProven,
    /// The answer to the request for a pair challenge, so nothing was registered. The keys that
    /// Connected Devices staged stay, and the next sign-in can use them.
    #[error("Another computer has taken this one's place. CortexKit still runs here. To stop it, run `ck stack stop`.")]
    DeviceReplaced,
    #[error("The account service sent a pair reply that does not match this computer's request; nothing was saved for it.")]
    Mismatch,
    #[error("Refusing to send pair credentials to an untrusted rendezvous URL; expected https://rdv.cortexkit.io.")]
    UntrustedRendezvous,
    #[error("This computer's join request went out, but its reply was lost twice. Run `ck account login --pair` again within 24 hours: it finishes the request, or starts a new sign-in if the request never arrived.")]
    ReplyLost,
    #[error("This computer's join request may have been accepted, but its reply could not be confirmed. Run `ck account login --pair` again to finish it.")]
    ReplyUnconfirmed(#[source] Option<Pause>),
    /// The service says that the account is being deleted before it looks for this request. So
    /// after a send without an answer nobody knows yet whether the account has it.
    #[error("{0}")]
    HeldByDeletion(#[source] TerminalRefusal),
    #[error("This computer is on the account already, or was there before. On another device, look for it with `ck account devices list` and with `ck callosum devices list`. If it is waiting for approval, run `ck account devices cancel <enrollment-id>`. If it is in the first list, run `ck account devices remove <name-or-key-id>`; if it is in the second, `ck callosum devices remove <device>`. Then, or if it is in neither list, sign in here again.")]
    AlreadyOnAccount,
    #[error("This computer is still in another CortexKit account. On a computer of that account, look for it with `ck account devices list` and with `ck callosum devices list`, and remove it from both. Then sign in here again.")]
    EnrolledElsewhere,
    #[error("This account has no place left for another computer. On one of its computers, run `ck account devices list`, then `ck account devices remove <name>` for each computer that you no longer use. `ck callosum devices remove` alone doesn't free a place. Then sign in here again.")]
    TooManyComputers,
    #[error("This account has no place left for another device. On one of its computers, run `ck callosum devices list`, then `ck callosum devices remove <device>` for each computer or phone that you no longer use. Then sign in here again.")]
    TooManyDevices,
    #[error("Too many devices are waiting to join this account, so this computer wasn't added. On one of your computers, run `ck account devices list`, then approve or cancel a waiting request. Then sign in here again.")]
    TooManyWaiting(#[source] Option<Pause>),
    /// `approval_unavailable` doesn't prove that the account has nothing of the request. The service
    /// gives this answer also if a step after the acceptance failed, and to a repeat of a request
    /// that it accepted. So the request stays saved, and a repeat finds out what became of it.
    #[error("CortexKit can't add a computer to this account right now. This can be because two accounts are being linked to one, which can take up to 48 hours. This computer's request is kept. Run `ck account login --pair` again later.")]
    NotReady(#[source] Option<Pause>),
    #[error("CortexKit is getting too many requests right now. This computer's request is kept. Wait a little, then run `ck account login --pair` again.")]
    TooManyRequests(#[source] Option<Pause>),
    /// The refusal came before this computer had anything of that account, so there is nothing
    /// that `ck account forget` could clear.
    #[error("This account no longer exists, so this computer didn't join it. To join another account, run `ck account login --pair`.")]
    AccountGone(#[source] TerminalRefusal),
    #[error("This computer's join request is kept, because the answer to it could not be understood. {0} Run `ck account login --pair` again to retry it.")]
    UnknownConflict(#[source] ClientError),
    #[error("The account service refused this computer's new join request as well, so this computer has not joined [auth_failed]. Nothing is left waiting; run `ck account login --pair` again later to start over.")]
    RefusedAgain,
}

impl PairError {
    /// Once the send may have committed, preserve both its journal and the staged keys.
    pub fn may_be_committed(&self) -> bool {
        matches!(
            self,
            Self::ReplyLost
                | Self::ReplyUnconfirmed(_)
                | Self::HeldByDeletion(_)
                | Self::NotReady(_)
                | Self::TooManyRequests(_)
                | Self::UnknownConflict(_)
        )
    }

    /// The service refused the request's sign-in or its proofs, without saying which.
    pub fn is_auth_failed(&self) -> bool {
        matches!(self, Self::Machine(Error::Client(error)) if auth_failed(error))
    }
}

impl From<ClientError> for PairError {
    fn from(error: ClientError) -> Self {
        Self::Machine(Error::Client(error))
    }
}

/// The credentials of a finished sign-in, in the browser or in the app, plus its flow
/// id, for the steps that run after the sign-in.
pub struct SignedIn<'a> {
    pub flow_id: &'a str,
    pub completed: ConfirmedEnrollment,
}

/// Runs steps 3 and 4 after the sign-in: checks the sign-in result, gets and signs the
/// rendezvous challenge, saves the registration body and sends it. Returns the stored
/// pending enrollment, whose Connected Devices half the approval wait hands over.
#[allow(clippy::too_many_arguments)]
pub async fn register(
    client: &AccountClient,
    rendezvous: &Rendezvous,
    join: &impl JoinSteps,
    signer: &impl MachineSigner,
    public: &str,
    label: &str,
    staged: &Staged,
    signed_in: SignedIn<'_>,
    paths: &Paths,
    registration_path: &std::path::Path,
) -> Result<Pending, PairError> {
    let SignedIn { flow_id, completed } = signed_in;
    let ConfirmedEnrollment {
        account,
        method,
        credentials: completed,
    } = completed;
    let claims = machine::enrollment_claims(&completed.attestation)?;
    if claims.purpose != "machine_enroll"
        || claims.flow != flow_id
        || claims.key_fingerprint != machine::fingerprint(public)?
        || claims.label_hash != machine::label_hash(label)?
        || claims.replaces.is_some()
    {
        return Err(Error::Invalid.into());
    }
    check_authorization(
        &completed.authorization,
        &account,
        flow_id,
        &claims.jti,
        public,
    )?;

    // Only the non-secret metadata is saved now; the key id arrives with the collect.
    // No attestation id is kept, because a pair is recovered by resending its
    // registration, never through the machine-only recovery route.
    let state = Machine {
        account: account.clone(),
        key_id: None,
        public_key_hex: public.into(),
        label: label.into(),
        vault_key_id: Some(signer.credential_id().into()),
        enrollment_jti: None,
        signin_method: method.map(|method| method.as_str().into()),
    };

    let material = &staged.material;
    #[derive(serde::Serialize)]
    struct PairStart<'a> {
        enrollment_authorization: &'a str,
        attestation: &'a str,
        machine_ed25519_pubkey_hex: &'a str,
        x25519_pubkey_hex: &'a str,
        ed25519_pubkey_hex: &'a str,
        platform: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        push_seal_pubkey_hex: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        capabilities: Option<&'a [String]>,
    }
    let body = PairStart {
        enrollment_authorization: &completed.authorization,
        attestation: &completed.attestation,
        machine_ed25519_pubkey_hex: public,
        x25519_pubkey_hex: &material.x25519_pubkey_hex,
        ed25519_pubkey_hex: &material.ed25519_pubkey_hex,
        platform: &material.platform,
        push_seal_pubkey_hex: material.push_seal_pubkey_hex.as_deref(),
        capabilities: material.capabilities.as_deref(),
    };
    let copy = join.device_copy().map_err(material_refusal)?;
    let challenge: PairChallenge = rendezvous
        .0
        .pair_challenge(&body, copy.as_ref())
        .await
        .inspect_err(|error| {
            crate::cooldown::remember_refusal(&paths.machine, Some(&account), error)
        })
        .map_err(|error| match conflict_code(&error) {
            Some("device_replaced") => PairError::DeviceReplaced,
            _ => refusal(error),
        })?;
    if challenge.account != account || challenge.flow_id != flow_id {
        return Err(PairError::Mismatch);
    }
    // The end of the challenge isn't compared with this computer's clock, which can be wrong. The
    // service refuses an old one itself.
    let keys = staged.keys(public);
    let metadata = staged.metadata(label);
    // Refuses a challenge whose fingerprint or metadata hash differs from what this
    // computer sent, before the vault key signs anything.
    let line =
        pair_machine_transcript(&challenge, &keys, &metadata).map_err(|_| PairError::Mismatch)?;
    let machine_sig = signer.sign(&line)?;
    if machine_sig.public_key_hex != public {
        return Err(Error::Vault.into());
    }
    let proofs = join
        .proofs(&ProofRequest {
            account: challenge.account.clone(),
            flow_id: challenge.flow_id.clone(),
            challenge_id: challenge.challenge_id.clone(),
            nonce: challenge.nonce.clone(),
            expires_at_ms: challenge.expires_at_ms.clone(),
            server_eph_x25519_pubkey: challenge.server_eph_x25519_pubkey.clone(),
            pair_approval_fingerprint: challenge.pair_approval_fingerprint.clone(),
            metadata_sha256: challenge.metadata_sha256.clone(),
            machine_key_id: staged.machine_key_id.clone(),
            machine_ed25519_pubkey_hex: public.into(),
            name: label.into(),
        })
        .map_err(PairError::Step)?;
    #[derive(serde::Serialize)]
    struct RegistrationBody<'a> {
        enrollment_authorization: &'a str,
        challenge_id: &'a str,
        machine_sig_hex: &'a str,
        device_ed25519_sig_hex: &'a str,
        device_x25519_proof_hex: &'a str,
    }
    let body = Zeroizing::new(
        serde_json::to_string(&RegistrationBody {
            enrollment_authorization: &completed.authorization,
            challenge_id: &challenge.challenge_id,
            machine_sig_hex: &machine_sig.signature_hex,
            device_ed25519_sig_hex: &proofs.device_ed25519_sig_hex,
            device_x25519_proof_hex: &proofs.device_x25519_proof_hex,
        })
        .map_err(|_| Error::Invalid)?,
    );
    let service_origin = client.url("/")?.origin().ascii_serialization();
    // An earlier request with the same keys that is still saved can have arrived, and an answer
    // to this one doesn't always tell. This one then takes over its age, so that the next run
    // doesn't take the refusal of a repeat as a proof that the account never got the earlier one.
    let unsettled = enrollment_state::load_registration(registration_path)?.filter(|earlier| {
        enrollment_state::registration_belongs_to(earlier, &account, public)
            && earlier.service_origin == service_origin
            && earlier.x25519_pubkey_hex == keys.x25519_hex
            && earlier.ed25519_pubkey_hex == keys.ed25519_hex
    });
    let registration = PairRegistration {
        write_id: String::new(),
        saved_at_ms: unsettled
            .as_ref()
            .map_or_else(machine::now_ms, |earlier| earlier.saved_at_ms),
        rendezvous_origin: rendezvous.0.url("/")?.origin().ascii_serialization(),
        service_origin,
        account,
        challenge_id: challenge.challenge_id,
        machine_ed25519_pubkey_hex: public.into(),
        x25519_pubkey_hex: keys.x25519_hex,
        ed25519_pubkey_hex: keys.ed25519_hex,
        body,
    };
    state.save(&paths.machine)?;
    let registration = crate::enrollment_state::save_registration(registration_path, registration)?;
    let sent = send_journal(
        client,
        rendezvous,
        &registration,
        paths,
        registration_path,
        unsettled.is_some(),
    )
    .await?;
    match sent {
        Sent::Registered(pending) => Ok(*pending),
        // It stays saved together with the keys, as the earlier request did.
        Sent::Refused(error) if unsettled.is_some() && refuses_only_this_try(&error) => {
            Err(refusal(error))
        }
        Sent::Refused(error) => {
            crate::enrollment_state::clear_registration(registration_path, &registration)
                .map_err(|_| PairError::ReplyUnconfirmed(None))?;
            Err(refusal(error))
        }
    }
}

/// What resending a saved registration came to.
pub enum Resent {
    Registered(Box<Pending>),
    /// The request can never finish, so the person has to sign in again. Its saved body is gone,
    /// except for `Ended::Unknown`: a new sign-in replaces that one.
    StartAgain(Ended),
}

/// Why a saved registration can never finish.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ended {
    /// The account never accepted it.
    NotReceived,
    /// It is too old for an answer, so nobody can tell any more whether the account got it. If
    /// it did, a sign-in to the same account with the same keys gets it back.
    Unknown,
    /// It reached the account and was declined, cancelled or removed there.
    Cancelled,
    /// Its vault key was removed from an account, and the service never accepts it again.
    KeyRetired,
    /// Its account was deleted.
    AccountDeleted,
}

/// Sends the body an earlier run saved, resending the same bytes once if the reply is
/// lost, and stores the answer. The saved body is removed only after the pending
/// enrollment that replaces it is on disk, or once the service has refused it for good. If
/// nobody can tell any more whether the account has it, it stays until a new sign-in
/// has replaced it.
pub async fn send_registration(
    client: &AccountClient,
    rendezvous: &Rendezvous,
    join: &impl JoinSteps,
    registration: &PairRegistration,
    paths: &Paths,
    registration_path: &std::path::Path,
) -> Result<Resent, PairError> {
    let sent = send_journal(
        client,
        rendezvous,
        registration,
        paths,
        registration_path,
        true,
    )
    .await?;
    let error = match sent {
        Sent::Registered(pending) => return Ok(Resent::Registered(pending)),
        Sent::Refused(error) => error,
    };
    // These answers prove that nothing was accepted only while the request is young, and a clock
    // that was set back can't tell its age.
    if refuses_only_this_try(&error) && !registration.repeat_is_recognized() {
        return Ok(Resent::StartAgain(Ended::Unknown));
    }
    drop_registration(join, registration, registration_path)?;
    // A name that an older version saved in another form is sent in the accepted form by
    // the new sign-in.
    // An app's sign-in can add only the account's first computer, so a request that lost
    // that place needs a sign-in in the browser, and the same key still works there.
    if refuses_only_this_try(&error) {
        Ok(Resent::StartAgain(Ended::NotReceived))
    } else if conflict_code(&error) == Some("enrollment_cancelled") {
        Ok(Resent::StartAgain(Ended::Cancelled))
    } else if key_retired(&error) {
        Ok(Resent::StartAgain(Ended::KeyRetired))
    } else if matches!(error, ClientError::Terminal(TerminalRefusal::Deleted)) {
        Ok(Resent::StartAgain(Ended::AccountDeleted))
    } else {
        Err(refusal(error))
    }
}

/// A stopped login can leave both the saved registration request and the enrollment
/// created from its reply. Once the service reports the enrollment active, retire its
/// matching registration so the next interactive login cannot resend the old request.
pub(crate) fn retire_registration(
    client: &AccountClient,
    enrollment: &crate::approval::Enrollment,
) -> Result<(), crate::machine::Error> {
    let Some(pair) = &enrollment.state.pair else {
        return Ok(());
    };
    let path = enrollment
        .state_path
        .with_file_name("pair-registration.json");
    let Some(saved) = enrollment_state::load_registration(&path)? else {
        return Ok(());
    };
    Rendezvous::new(&saved.rendezvous_origin).map_err(|_| crate::machine::Error::Invalid)?;
    if pair.registration_id.as_deref() != Some(saved.write_id.as_str())
        || saved.account != enrollment.account
        || saved.service_origin != client.url("/")?.origin().ascii_serialization()
        || saved.machine_ed25519_pubkey_hex != enrollment.state.ed25519_pubkey_hex
        || saved.x25519_pubkey_hex != pair.x25519_pubkey_hex
        || saved.ed25519_pubkey_hex != pair.ed25519_pubkey_hex
    {
        return Err(crate::machine::Error::EnrollmentIdentityMismatch);
    }
    enrollment_state::clear_registration(&path, &saved)
}

/// Connected Devices drops its keys first, so a run stopped in between still finds the
/// saved registration and does both again. Its failure is ignored: a computer whose
/// Connected Devices is stopped or gone must still get rid of the saved registration.
///
/// The account never answered this registration with a request, so Connected Devices has at most
/// the keys for it and no request. If one waits there, it is another one, for example of a program
/// that ran `ck callosum join enroll` meanwhile. It is left alone.
fn drop_registration(
    join: &impl JoinSteps,
    registration: &PairRegistration,
    registration_path: &std::path::Path,
) -> Result<(), PairError> {
    use crate::join_enroll::State;
    if matches!(
        crate::join_enroll::ask(join),
        Ok(State::Nothing | State::Over { .. })
    ) {
        let _ = join.cancel();
    }
    crate::enrollment_state::clear_registration(registration_path, registration)?;
    Ok(())
}

enum Sent {
    Registered(Box<Pending>),
    /// The service refused the request for good. The saved body is still on disk.
    Refused(ClientError),
}

/// `unanswered` says that an earlier send of these bytes, or of another request with the same
/// keys, got no answer.
async fn send_journal(
    client: &AccountClient,
    rendezvous: &Rendezvous,
    registration: &PairRegistration,
    paths: &Paths,
    registration_path: &std::path::Path,
    mut unanswered: bool,
) -> Result<Sent, PairError> {
    if registration.service_origin != client.url("/")?.origin().ascii_serialization() {
        return Err(Error::Invalid.into());
    }
    // Rendezvous already pins the trusted service. Also keep a test registration
    // bound to its original loopback origin when more than one test server is running.
    let saved = reqwest::Url::parse(&registration.rendezvous_origin)
        .map_err(|_| PairError::UntrustedRendezvous)?;
    if saved.origin() != rendezvous.0.url("/")?.origin() {
        return Err(PairError::UntrustedRendezvous);
    }
    let state = Machine::load(&paths.machine)?;
    if state.account != registration.account
        || state.public_key_hex != registration.machine_ed25519_pubkey_hex
    {
        return Err(Error::InvalidIdentity.into());
    }
    for _ in 0..2 {
        match rendezvous
            .0
            .post_saved_json::<Registered>("/v1/device/pair", registration.body.as_bytes())
            .await
            .inspect_err(|error| {
                crate::cooldown::remember_refusal(
                    &paths.machine,
                    Some(&registration.account),
                    error,
                )
            }) {
            Ok(reply) => {
                let pending = store_reply(registration, state, reply, paths)
                    .map_err(|_| PairError::ReplyUnconfirmed(None))?;
                crate::enrollment_state::clear_registration(registration_path, registration)
                    .map_err(|_| PairError::ReplyUnconfirmed(None))?;
                return Ok(Sent::Registered(Box::new(pending)));
            }
            Err(ClientError::Transport(_)) => unanswered = true,
            Err(ClientError::Terminal(held @ TerminalRefusal::Pending)) if unanswered => {
                return Err(PairError::HeldByDeletion(held));
            }
            Err(error) if definitive_refusal(&error) => return Ok(Sent::Refused(error)),
            Err(error) if conflict_code(&error).is_some() => {
                return Err(PairError::UnknownConflict(error))
            }
            Err(error) => return Err(kept(error)),
        }
    }
    Err(PairError::ReplyLost)
}

/// Why an unsettled request stays saved, with the wait that the service asks for.
fn kept(error: ClientError) -> PairError {
    match error {
        ClientError::Api { code, pause, .. } if code == "approval_unavailable" => {
            PairError::NotReady(pause)
        }
        ClientError::Api { code, pause, .. } if code == "rate_limited" => {
            PairError::TooManyRequests(pause)
        }
        ClientError::Api { pause, .. } => PairError::ReplyUnconfirmed(pause),
        _ => PairError::ReplyUnconfirmed(None),
    }
}

/// Whether the refusal settles what became of the request, also when it answers a
/// repeat. For 24 hours the service answers a repeat of an accepted request with the
/// stored registration before it checks the challenge or the authorization, so within
/// that time `auth_failed` and `signin_context_required` prove that no earlier send was
/// accepted. The service also looks for an accepted request before it counts the waiting ones.
/// Only a deletion that waits is told before that, so the callers don't ask here about a repeat
/// that met one.
pub(crate) fn definitive_refusal(error: &ClientError) -> bool {
    matches!(
        error,
        ClientError::Terminal(_) | ClientError::EnrollmentCooldown(_)
    ) || auth_failed(error)
        || sign_in_too_old(error)
        || matches!(
            conflict_code(error),
            Some(
                "enroll_conflict"
                    | "enrollment_cancelled"
                    | "enrolled_elsewhere"
                    | "key_limit"
                    | "enroll_limit"
            )
        )
        || key_retired(error)
        || key_taken(error)
        || label_invalid(error)
        || not_first_computer(error)
        || queue_full(error)
}

/// Whether the refusal can be about the sign-in, the way or the form of this one request alone.
/// Then it proves nothing about an earlier request with the same keys. Every other definitive
/// refusal is about the keys or about the account, and settles both.
fn refuses_only_this_try(error: &ClientError) -> bool {
    auth_failed(error)
        || sign_in_too_old(error)
        || label_invalid(error)
        || not_first_computer(error)
}

/// The account already has as many waiting requests as it accepts.
fn queue_full(error: &ClientError) -> bool {
    matches!(error, ClientError::Api { status, code, .. }
        if *status == reqwest::StatusCode::TOO_MANY_REQUESTS && code == "pending_limit")
}

fn auth_failed(error: &ClientError) -> bool {
    matches!(error, ClientError::Api { status, code, .. }
        if *status == reqwest::StatusCode::UNAUTHORIZED && code == "auth_failed")
}

/// The answer to a request that wasn't accepted within five minutes of its sign-in, for
/// example because the account was full then. Later the service forgets the sign-in and
/// answers `auth_failed`.
fn sign_in_too_old(error: &ClientError) -> bool {
    matches!(error, ClientError::Api { status, code, .. }
        if *status == reqwest::StatusCode::FORBIDDEN && code == "signin_context_required")
}

/// The vault key already belongs to an account. The service keeps the keys of removed
/// computers too, so this doesn't tell whether this computer is still there.
pub fn key_taken(error: &ClientError) -> bool {
    matches!(
        conflict_code(error),
        Some("key_already_enrolled" | "enrollment_conflict")
    )
}

/// The vault key was removed from an account and is active in none.
pub fn key_retired(error: &ClientError) -> bool {
    conflict_code(error) == Some("key_retired")
}

/// The account has or had a computer, so an app's sign-in can't add this one.
pub fn not_first_computer(error: &ClientError) -> bool {
    conflict_code(error) == Some("not_first_computer")
}

fn label_invalid(error: &ClientError) -> bool {
    matches!(error, ClientError::Api { status, code, .. }
        if *status == reqwest::StatusCode::BAD_REQUEST && code == "label_invalid")
}

fn conflict_code(error: &ClientError) -> Option<&str> {
    match error {
        ClientError::Api { status, code, .. } if *status == reqwest::StatusCode::CONFLICT => {
            Some(code)
        }
        _ => None,
    }
}

/// `enroll_conflict` means the account already has, or once had, this vault key.
/// `enrolled_elsewhere` can also be about the Connected Devices key, which stays the same
/// when a person changes accounts, so a new vault key would not help.
fn refusal(error: ClientError) -> PairError {
    match &error {
        ClientError::Terminal(gone @ TerminalRefusal::Deleted) => {
            return PairError::AccountGone(*gone);
        }
        ClientError::Api { pause, .. } if queue_full(&error) => {
            return PairError::TooManyWaiting(*pause);
        }
        _ => {}
    }
    match conflict_code(&error) {
        Some("enroll_conflict") => PairError::AlreadyOnAccount,
        Some("enrolled_elsewhere") => PairError::EnrolledElsewhere,
        // The service counts the keys of computers and the Connected Devices apart, and
        // removing a device from one list doesn't free a place in the other.
        Some("key_limit") => PairError::TooManyComputers,
        Some("enroll_limit") => PairError::TooManyDevices,
        _ => error.into(),
    }
}

/// The registration reply. It has these members in every account mode, whether the
/// request activated at once or waits for approval.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Registered {
    status: String,
    enrollment: EnrollmentView,
    #[serde(deserialize_with = "crate::client::secret")]
    device_enrollment_token: Zeroizing<String>,
    #[serde(deserialize_with = "crate::client::secret")]
    machine_enrollment_token: Zeroizing<String>,
    #[serde(rename = "retry_after_s")]
    _retry_after_s: u64,
}

fn store_reply(
    registration: &PairRegistration,
    mut state: Machine,
    reply: Registered,
    paths: &Paths,
) -> Result<Pending, PairError> {
    let view = &reply.enrollment;
    view.validate().map_err(|_| PairError::Mismatch)?;
    let fingerprint = PairApprovalFingerprint::from_public_keys_hex(
        &registration.machine_ed25519_pubkey_hex,
        &registration.x25519_pubkey_hex,
        &registration.ed25519_pubkey_hex,
    )
    .map_err(|_| PairError::Mismatch)?
    .to_hex();
    if !matches!(reply.status.as_str(), "pending" | "active")
        || reply.status != view.state
        || view.roster != "pair"
        || view.account != registration.account
        || view.fingerprint != fingerprint
        || view.vault_key_hex() != Some(registration.machine_ed25519_pubkey_hex.as_str())
        || view.x25519_pubkey_hex.as_deref() != Some(registration.x25519_pubkey_hex.as_str())
        || view.ed25519_pubkey_hex != registration.ed25519_pubkey_hex
    {
        return Err(PairError::Mismatch);
    }
    // A computer that signs in again after losing its reply gets its first request back,
    // which names the sign-in method used that first time. Later views of this request are
    // compared with the saved method, so it is updated before the request is stored.
    let method = view.signin_method.parse::<crate::flow::LoginMethod>();
    let method = method.ok().map(|method| method.as_str().to_owned());
    if state.signin_method != method {
        state.signin_method = method;
        state.save(&paths.machine)?;
    }
    // Connected Devices gets the reply without the vault's token, plus the challenge
    // it signed proofs for, which it checks before it saves anything.
    #[derive(serde::Serialize)]
    struct Handoff<'a> {
        status: &'a str,
        enrollment: &'a EnrollmentView,
        device_enrollment_token: &'a str,
        challenge_id: &'a str,
    }
    let handoff = Handoff {
        status: &reply.status,
        enrollment: view,
        device_enrollment_token: &reply.device_enrollment_token,
        challenge_id: &registration.challenge_id,
    };
    let pending = Pending {
        service_origin: Some(registration.service_origin.clone()),
        loaded: None,
        write_id: None,
        account: registration.account.clone(),
        device_id: view.enrollment_id.clone(),
        target_machine_key_id: Some(crate::enrollment_state::view_machine_key_id(view).into()),
        ed25519_pubkey_hex: registration.machine_ed25519_pubkey_hex.clone(),
        approval_fingerprint: fingerprint,
        enrollment_token: reply.machine_enrollment_token,
        token_expires_at_ms: Some(
            machine::now_ms().saturating_add(crate::approval::ENROLLMENT_TOKEN_LIFETIME_MS),
        ),
        pair: Some(PairPending {
            x25519_pubkey_hex: registration.x25519_pubkey_hex.clone(),
            ed25519_pubkey_hex: registration.ed25519_pubkey_hex.clone(),
            handoff: Some(Zeroizing::new(
                serde_json::to_string(&handoff).map_err(|_| Error::Invalid)?,
            )),
            vault_collected: false,
            collect_sent: false,
            collected_key_id: None,
            registration_id: Some(registration.write_id.clone()),
        }),
    };
    Ok(crate::enrollment_state::save_loaded(
        &paths.enrollment,
        &pending,
    )?)
}

/// Reads the account-sealed sign-in authorization's payload, without its seal, only to
/// refuse one that was not issued for this pair: the server checks the seal, but this
/// computer should not sign for a flow, key or account it did not start.
fn check_authorization(
    authorization: &str,
    account: &str,
    flow_id: &str,
    jti: &str,
    public: &str,
) -> Result<(), Error> {
    let mut parts = authorization.split('.');
    let (Some("ckma1"), Some(payload), Some(seal), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(Error::Invalid);
    };
    if seal.is_empty() {
        return Err(Error::Invalid);
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Authorization {
        pair: bool,
        /// Marks an authorization that an app's sign-in got for the account's first
        /// computer. The service checks that rule again at the registration.
        #[serde(rename = "first")]
        _first: Option<bool>,
        /// `add` for a computer that a device allowed after it scanned its code.
        #[serde(rename = "kind")]
        _kind: Option<String>,
        account: String,
        flow_id: String,
        jti: String,
        key_fingerprint: String,
        #[serde(rename = "v")]
        _version: Option<u64>,
        #[serde(rename = "kid")]
        _kid: Option<String>,
        #[serde(rename = "purpose")]
        _purpose: Option<String>,
        #[serde(rename = "expires_at_ms")]
        _expires_at_ms: Option<u64>,
    }
    let payload: Authorization = machine::decode_json(payload)?;
    if !payload.pair
        || payload.account != account
        || payload.flow_id != flow_id
        || payload.jti != jti
        || payload.key_fingerprint != machine::fingerprint(public)?
    {
        return Err(Error::Invalid);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_authorization_for_the_first_computer_is_bound_like_any_other() {
        let public = "11".repeat(32);
        let mut payload = serde_json::json!({"account": "a", "flow_id": "f", "jti": "j",
            "key_fingerprint": machine::fingerprint(&public).unwrap(), "pair": true});
        for (member, value) in [("first", true), ("later", true)] {
            payload[member] = value.into();
            let token = format!(
                "ckma1.{}.seal",
                base64::Engine::encode(
                    &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                    payload.to_string()
                )
            );
            let checked = |account| check_authorization(&token, account, "f", "j", &public);
            assert_eq!(checked("a").is_ok(), member == "first");
            assert!(checked("b").is_err());
        }
    }

    #[test]
    fn pair_registration_rejects_duplicate_nested_members_before_binding() {
        let vectors: serde_json::Value = serde_json::from_str(include_str!(
            "../tests/fixtures/device-approval-pair/pair-flow.json"
        ))
        .unwrap();
        let recorded = vectors["cases"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|case| case["reply"]["body"].as_str())
            .find(|body| body.contains("machine_enrollment_token"))
            .unwrap();
        assert!(serde_json::from_str::<Registered>(recorded).is_ok());
        let duplicate = recorded.replacen(
            r#""enrollment":{"enrollment_id":"#,
            r#""enrollment":{"enrollment_id":"shadow","enrollment_id":"#,
            1,
        );
        assert_ne!(recorded, duplicate);
        assert!(serde_json::from_str::<Registered>(&duplicate).is_err());
    }
}
