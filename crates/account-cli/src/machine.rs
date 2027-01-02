//! Persistent machine metadata and purpose-bound account proofs.
use crate::{
    approval::{ActiveKeyReply, ApprovalError, KeyResult},
    client::{AccountClient, ClientError},
    device_scalar::RETRY_SECONDS,
    devices::Terminal,
    enrollment_state::Pending,
    machine_identity::{Confirmation, Confirmer, Identity},
    machine_listener::{Loopback, OneTimeAddress, OpenedOnce, SignInPages},
    machine_signer::MachineSigner,
    notice::EnrollmentView,
    relay::Source,
    secret_file::{default_jwt_path, state_json, write_secret_atomic, MAX_STATE_BYTES},
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use rand_core::{OsRng, RngCore};
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    cell::Cell,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use thiserror::Error;
use zeroize::Zeroizing;

/// How long the page of a sign-in can be used. The account service says so as a time of day, too,
/// but this computer's clock can be wrong, so it is never compared with that.
const LONGEST_SIGN_IN: Duration = Duration::from_secs(15 * 60);

fn longest_sign_in() -> Duration {
    // A test in which nobody finishes the sign-in doesn't wait for a quarter of an hour.
    #[cfg(feature = "test-seam")]
    if let Some(ms) = std::env::var("CK_ACCOUNT_TEST_SIGN_IN_MS")
        .ok()
        .and_then(|ms| ms.parse().ok())
    {
        return Duration::from_millis(ms);
    }
    LONGEST_SIGN_IN
}
/// How long the account service adds a computer with a finished sign-in.
const SIGN_IN_ADDS_COMPUTERS: Duration = Duration::from_secs(5 * 60);

pub const ACCOUNT_AUD: &str = "cortexkit-account";
pub const RELAY_AUD: &str = "cortexkit-webhook-relay";
const REMOVAL_OPERATION: &str = "machine_revoke_other";
const REMOVAL_AUD: &str = "cortexkit-account:step-up:machine_revoke_other";

#[derive(Debug, Error)]
pub enum Error {
    #[error("Machine enrollment is missing. Run `ck account login` once on this machine.")]
    NotEnrolled,
    #[error(
        "This computer's request has ended without a yes. It can ask again 24 hours after that."
    )]
    EnrollmentCancelled,
    #[error("This computer was declined, on another device or through the warning email. It can ask again in 24 hours.")]
    EnrollmentDeclined,
    /// The account doesn't find the request. That can have other reasons than a cancellation, and
    /// only after a cancellation the next request has to wait.
    #[error("Your account doesn't have this computer's request any more, so nothing waits for approval. Run `ck account login` to start a new request.")]
    EnrollmentMissing,
    #[error("Invalid machine proof or server response.")]
    Invalid,
    #[error(
        "Invalid or missing signed_in_as identity in the completion challenge; refusing to sign."
    )]
    InvalidIdentity,
    #[error(
        "The enrollment does not match the confirmed account or method; refusing to continue."
    )]
    EnrollmentIdentityMismatch,
    /// Two browsers asked for the one-time address, so another user of this computer may have it.
    #[error("Somebody else on this computer opened this sign-in, too, so it was stopped. Nothing was changed. Try again.")]
    SignInStopped,
    #[error("The sign-in was ended in the browser. Nothing was changed.")]
    SignInCancelled,
    /// Only for an app that opens the browser itself and asks the person nothing.
    #[error("The sign-in page wasn't opened from the app, so this computer wasn't added. Nothing was changed. Try again, and open the page from the app.")]
    JoinNotConfirmed,
    /// Only for an app, in place of `ConnectedDevicesElsewhere`.
    #[error("This computer is in another account now. Take it out of that account first.")]
    InOtherAccount { account: String },
    #[error("No computer was joined. If you did not expect this account, someone else may have opened the link. Run `ck account login` again.")]
    JoinDeclined,
    #[error(transparent)]
    SharedPermissions(#[from] crate::connected_devices::SharedPermissionsError),
    #[error("This computer was not joined, because nobody can confirm the account here. Run `ck account login` in a terminal, or add `--account` with your GitHub name, your email address or your account ID.")]
    NeedsAccount,
    #[error(
        "Account mismatch: expected {}, but the sign-in used {}; refusing to sign.", crate::display::text(.expected, 254), crate::display::text(.actual, 254)
    )]
    AccountMismatch { expected: String, actual: String },
    #[error("Connected Devices on this computer is still in another account. Sign it out first with `ck callosum devices remove this-computer`, then sign in here again.")]
    ConnectedDevicesElsewhere,
    #[error("Saved enrollment cannot verify that --account names this account. Use the account ID with --account to resume or confirm the existing enrollment.")]
    UnprovenAccount,
    #[error("Another command is still working on this computer's sign-in, so this one changed nothing. Let it finish. If that sign-in ended in the browser with an error, its command still waits: press Ctrl-C in its terminal, or cancel it in the app that started it. Then try again.")]
    EnrollmentBusy,
    #[error(
        "This computer isn't on your account yet. Run `ck account login --pair` to see its code and how long it takes, or to finish if it was approved."
    )]
    ResumePair,
    #[error("The Credential Vault didn't sign for this computer. Check that it is running: ck auth status")]
    Vault,
    #[error("{}", crate::helper_io::VAULT_LOCKED_MESSAGE)]
    VaultLocked,
    /// It answered, and the reason is only on its own error output, which isn't passed on.
    #[error(
        "The Credential Vault refused what this needs from it. See what it says: ck auth status"
    )]
    VaultRefused,
    #[error("You didn't confirm that it's you, so nothing was changed in the Credential Vault. Run the command again to be asked again.")]
    VaultDeclined,
    #[error("This computer couldn't ask you to verify it's you, so nothing was changed in the Credential Vault. Sign in at this computer's screen with CortexKit running, then try again.")]
    VaultCannotAsk,
    #[error("You didn't confirm that it's you, so nothing was approved.")]
    ApprovalVerificationDeclined,
    #[error("This computer couldn't ask you to verify it's you, so nothing was approved. You can approve on another of your devices.")]
    ApprovalVerificationUnavailable,
    /// The vault answers and doesn't have the key. This command's own files stay when the vault is
    /// moved away, for example at a fresh start of CortexKit, and then still name the old key.
    #[error("This computer's account key isn't in the Credential Vault any more, for example after a fresh start of CortexKit or with a restored vault. To sign in with a new key, run `ck account login --pair`.")]
    VaultKeyGone,
    #[error(transparent)]
    Helper(#[from] crate::helper::Error),
    #[error("The vault helper could not complete machine signing.")]
    VaultProcess(#[source] crate::helper_io::RunError),
    #[error("The sign-in wasn't finished in the browser in time. Start it again.")]
    Timeout,
    #[error("The server does not report the installation binding generation; unbind refused.")]
    MissingGeneration,
    #[error("The installation changed. Run unbind again to read its current generation and approve a fresh step-up.")]
    InstallationChanged,
    /// The request is still saved, like for `JoinUnreadable` and `JoinEnded`: the next login goes
    /// on with it. So none of them may tell the person to start over.
    #[error("Connected Devices on this computer didn't take over its half of this join. The request stays saved here, so you don't need to start over. Run `ck account login --pair` again in a few minutes. The reason was ({code}): {message}")]
    JoinRefused { code: String, message: String },
    #[error("Connected Devices could not take this computer's half of the join. The request stays pending here; run `ck account login --pair` to retry.")]
    JoinUnreadable,
    /// Without the message of Connected Devices, which knows only its own half. The account
    /// service was asked too, and didn't say that the request is over. A request can be withdrawn
    /// only while it waits for approval, so the text says so.
    #[error("Connected Devices on this computer says that this join is over ({code}). Your account hasn't confirmed that, so the request stays saved here, and you don't need to start over. Run `ck account login --pair` again in a few minutes. If `ck account status` says then that this computer still waits for approval, you can withdraw the request with `ck account devices cancel`.")]
    JoinEnded { code: String, message: String },
    /// The refusal came before this computer had anything of that account, so there is nothing
    /// that `ck account forget` could clear.
    #[error("This account no longer exists, so this computer didn't join it. To join another account, run `ck account login`.")]
    AccountGone(#[source] crate::deletion::TerminalRefusal),
    /// The account service said that the account of this computer's own request is deleted. Nobody
    /// could ever finish that request, so it isn't kept.
    #[error("The account that this computer asked to join was deleted, so its request is over and nothing waits any more. To join another account, run `ck account login`.")]
    RequestAccountGone(#[source] crate::deletion::TerminalRefusal),
    /// Both halves of a pair can leave the account by themselves. The working account key is
    /// saved as this computer's own before this error is returned.
    #[error("This computer is in your account, but its Connected Devices isn't any more. Run `ck account login --pair` to see how to sign it in.")]
    OtherHalfEnded,
    #[error(transparent)]
    Client(#[from] ClientError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    State(#[from] crate::secret_file::SecretFileError),
    #[error(transparent)]
    Flow(#[from] crate::flow::FlowError),
}

impl Error {
    /// Whether a step in the Credential Vault failed, for the commands that give only that much
    /// as their code.
    pub(crate) fn is_from_vault(&self) -> bool {
        matches!(
            self,
            Self::Vault
                | Self::VaultLocked
                | Self::VaultRefused
                | Self::VaultDeclined
                | Self::VaultCannotAsk
                | Self::VaultKeyGone
                | Self::Helper(_)
                | Self::VaultProcess(_)
        )
    }
}

pub enum EnrollmentProgress<'a> {
    Pending(&'a crate::notice::EnrollmentView),
    Waiting,
    Notice(&'a str),
    /// The account service gave no answer about the request, which says nothing about the
    /// request itself. Shown once for each reason, until there is an answer again.
    NoAnswer(&'a ClientError),
    Approved {
        pair: bool,
    },
}

pub(crate) enum JoinOutcome {
    Finished,
    Waiting(Option<u64>),
    Cancelled,
    /// The next try would come after a quiet run has to be over. Everything is saved.
    Unfinished,
}

/// A run without a person at it, which has to be over at `deadline`.
pub(crate) struct Quiet {
    pub deadline: Instant,
    /// Set once the account service says that the request is approved.
    pub approved: Cell<bool>,
}

/// How long to wait for the rest of a join that the account has approved. Connected Devices
/// usually needs only seconds then, and a person sits in front of it, so the first waits are short.
#[derive(Default)]
struct Settling {
    waits: usize,
}

impl Settling {
    fn seconds(&mut self, quiet: Option<&Quiet>) -> u64 {
        const SHORT: [u64; 9] = [5, 5, 5, 10, 10, 15, 30, 60, 120];
        // A quiet run has no time for that. It is called again soon enough.
        let seconds = match quiet {
            Some(_) => None,
            None => SHORT.get(self.waits).copied(),
        };
        self.waits += 1;
        seconds.unwrap_or(crate::devices::ERROR_POLL_SECONDS)
    }
}

/// Waits before the next try and returns true. A quiet run that has less time left than
/// that doesn't wait at all.
async fn pause(quiet: Option<&Quiet>, terminal: &impl Terminal, seconds: u64) -> bool {
    let next = Instant::now() + Duration::from_secs(seconds);
    if quiet.is_some_and(|quiet| next >= quiet.deadline) {
        return false;
    }
    terminal.wait(seconds).await;
    true
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Machine {
    pub account: String,
    pub key_id: Option<String>,
    pub public_key_hex: String,
    pub label: String,
    #[serde(default)]
    pub vault_key_id: Option<String>,
    /// Retain the enrollment attestation JTI with account, public key and label so
    /// possession can recover a committed enrollment whose response was lost.
    pub enrollment_jti: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signin_method: Option<String>,
}

impl Machine {
    pub fn load(path: &Path) -> Result<Self, Error> {
        crate::secret_file::with_state_file(path, Self::load_opened).map_err(|e| match e {
            Error::Io(ref io) | Error::State(crate::secret_file::SecretFileError::Io(ref io))
                if io.kind() == std::io::ErrorKind::NotFound =>
            {
                Error::NotEnrolled
            }
            other => other,
        })
    }

    pub(crate) fn load_opened(file: std::fs::File) -> Result<Self, Error> {
        let bytes = crate::secret_file::read_state(&file, MAX_STATE_BYTES).map_err(|e| {
            if e.kind() == std::io::ErrorKind::InvalidData {
                Error::Invalid
            } else {
                Error::Io(e)
            }
        })?;
        let state: Self = serde_json::from_slice(&bytes).map_err(|_| Error::Invalid)?;
        ulid(&state.account)?;
        if let Some(id) = &state.key_id {
            ulid(id)?;
        }
        unhex(&state.public_key_hex, 32)?;
        label_hash(&state.label)?;
        if let Some(id) = &state.vault_key_id {
            crate::machine_signer::machine_key_number(id)?;
        }
        if let Some(jti) = &state.enrollment_jti {
            ulid(jti)?;
        }
        if state.signin_method.as_deref().is_some_and(|method| {
            !matches!(method, "github" | "passkey" | "email" | "apple" | "google")
        }) {
            return Err(Error::Invalid);
        }
        Ok(state)
    }

    pub fn save(&self, path: &Path) -> Result<(), Error> {
        write_secret_atomic(path, &state_json(self).map_err(|_| Error::Invalid)?)?;
        Ok(())
    }

    fn signature(&self, signer: &impl MachineSigner, transcript: &str) -> Result<String, Error> {
        let result = signer.sign(transcript.as_bytes())?;
        if result.public_key_hex != self.public_key_hex {
            // A restored vault can have another key under the same id.
            return Err(Error::VaultKeyGone);
        }
        Ok(result.signature_hex)
    }

    pub async fn exchange(
        &self,
        client: &AccountClient,
        signer: &impl MachineSigner,
        aud: &str,
    ) -> Result<Zeroizing<String>, Error> {
        self.exchange_for_login(client, signer, aud, None).await
    }

    pub async fn exchange_for_login(
        &self,
        client: &AccountClient,
        signer: &impl MachineSigner,
        aud: &str,
        expected_account: Option<&str>,
    ) -> Result<Zeroizing<String>, Error> {
        let id = self.key_id.as_deref().ok_or(Error::NotEnrolled)?;
        let body = json!({"key_id":id,"aud":aud});
        let challenge: Challenge = post(client, "/v1/machine/token/challenge", &body, None).await?;
        // An unsigned challenge request can still identify a retired key without
        // making the account selector into permission to sign with a different key.
        crate::machine_identity::require_saved_account(expected_account, &self.account)?;
        let transcript = worker_transcript(&self.account, id, &challenge.challenge, aud)?;
        let sig = self.signature(signer, &transcript)?;
        let reply: Token = post(
            client,
            "/v1/machine/token",
            &json!({"key_id":id,"aud":aud,"challenge":challenge.challenge.as_str(),"sig_hex":sig}),
            None,
        )
        .await?;
        Ok(reply.jwt)
    }

    pub async fn permit(
        &self,
        client: &AccountClient,
        signer: &impl MachineSigner,
        request_id: &str,
    ) -> Result<Zeroizing<String>, Error> {
        self.permit_for_source(client, signer, Source::Github, request_id)
            .await
    }

    pub(crate) async fn permit_for_source(
        &self,
        client: &AccountClient,
        signer: &impl MachineSigner,
        source: Source,
        request_id: &str,
    ) -> Result<Zeroizing<String>, Error> {
        let jwt = self.exchange(client, signer, ACCOUNT_AUD).await?;
        let id = self.key_id.as_deref().ok_or(Error::NotEnrolled)?;
        let source = source.as_str();
        let mut body = json!({"key_id":id,"source":source,"request_id":request_id});
        let challenge: Challenge = post(
            client,
            "/v1/machine/relay-credential/challenge",
            &body,
            Some(&jwt),
        )
        .await?;
        let transcript =
            permit_transcript(&self.account, id, source, request_id, &challenge.challenge)?;
        body["challenge"] = json!(challenge.challenge.as_str());
        body["sig_hex"] = json!(self.signature(signer, &transcript)?);
        let reply: Permit = post(
            client,
            "/v1/machine/relay-credential/authorize",
            &body,
            Some(&jwt),
        )
        .await?;
        Ok(reply.permit)
    }

    /// Waits for approval in the foreground: prints the locally computed code and the
    /// time automatic activation happens, then polls the enrollment every minute with
    /// jitter, backing off on transport errors and honouring the server's hint.
    pub async fn wait_for_approval(
        &mut self,
        client: &AccountClient,
        signer: &impl MachineSigner,
        enrollment_path: &Path,
        terminal: &impl Terminal,
    ) -> Result<(), Error> {
        if crate::enrollment_state::load(enrollment_path)?
            .is_some_and(|pending| pending.pair.is_some())
        {
            return Err(Error::ResumePair);
        }
        self.wait_for_join(
            client,
            signer,
            enrollment_path,
            terminal,
            &crate::connected_devices::NoJoinSteps,
        )
        .await
    }

    /// `wait_for_approval` for a request that may be a computer pair. A pair's
    /// Connected Devices half is handed over first and retried on every poll until
    /// Connected Devices confirms it saved it. After that each poll also asks Connected
    /// Devices for its half once, which is what makes it collect and install its
    /// credential after the approval. The computer is reported as added only when the
    /// vault key is collected and Connected Devices reports its half active.
    pub async fn wait_for_join(
        &mut self,
        client: &AccountClient,
        signer: &impl MachineSigner,
        enrollment_path: &Path,
        terminal: &impl Terminal,
        join: &impl crate::connected_devices::JoinSteps,
    ) -> Result<(), Error> {
        self.wait_for_join_with(client, signer, enrollment_path, terminal, join, None)
            .await
            .map(|_| ())
    }

    pub(crate) async fn wait_for_join_with(
        &mut self,
        client: &AccountClient,
        signer: &impl MachineSigner,
        enrollment_path: &Path,
        terminal: &impl Terminal,
        join: &impl crate::connected_devices::JoinSteps,
        quiet: Option<&Quiet>,
    ) -> Result<JoinOutcome, Error> {
        let pending = crate::enrollment_state::load(enrollment_path)?.ok_or(Error::NotEnrolled)?;
        pending.check_origin(client)?;
        if !crate::enrollment_state::belongs_to(&pending, self) {
            return Err(Error::EnrollmentIdentityMismatch);
        }
        if self
            .vault_key_id
            .as_deref()
            .is_some_and(|id| id != signer.credential_id())
        {
            return Err(Error::Vault);
        }
        let mut enrollment =
            crate::approval::Enrollment::from_stored(pending, enrollment_path.to_path_buf())
                .for_machine(self);
        let pair = enrollment.state.pair.is_some();
        let mut told_no_answer = None;
        let mut told_unavailable = false;
        // Set once Connected Devices says that it has no such join, although the account approved
        // the request. Only the account key is left to collect then.
        let mut join_lost = false;
        // An account key can be removed while Connected Devices still has to finish. A key that
        // was just collected works. After every pause, and for a key that an earlier run
        // collected, the account service is asked before the key is dropped or called a success.
        let mut key_is_fresh = false;
        // The person reads the request once, and again only when something in it changes.
        let mut shown = None;
        let mut settling = Settling::default();
        // `login --finish` must see approval before handing over the Connected Devices
        // credential or collecting the vault key. Keep that view for collection retries.
        let quiet_view = if let Some(quiet) = quiet {
            let view = match read_request(&mut enrollment, client, signer, terminal.now_ms()).await
            {
                Ok(status) => status.enrollment,
                Err(error) if request_is_over(&error, pair) => return Ok(JoinOutcome::Cancelled),
                Err(error) if account_is_paused(&error) => return Ok(JoinOutcome::Waiting(None)),
                Err(error) => return Err(error),
            };
            match view.state.as_str() {
                "active" => {
                    quiet.approved.set(true);
                    crate::pair_login::retire_registration(client, &enrollment)?;
                    Some(view)
                }
                "cancelled" => return Ok(JoinOutcome::Cancelled),
                _ => {
                    return Ok(JoinOutcome::Waiting(crate::notice::by_itself_at_ms(
                        &view,
                        terminal.now_ms(),
                    )))
                }
            }
        } else {
            None
        };
        loop {
            let halves = if join_lost {
                Ok((true, false))
            } else {
                hand_over(&mut enrollment, join, terminal, &mut told_unavailable).and_then(
                    |handed_over| {
                        let connected = !pair
                            || (quiet_view.is_none()
                                && handed_over
                                && join_active(
                                    &enrollment,
                                    join,
                                    terminal,
                                    &mut told_unavailable,
                                )?);
                        Ok((handed_over, connected))
                    },
                )
            };
            let (handed_over, connected) = match halves {
                Ok(halves) => halves,
                Err(error) if quiet.is_none() && ends_the_join(&error) => {
                    self.ended_by_connected_devices(
                        client,
                        signer,
                        enrollment_path,
                        &mut enrollment,
                        terminal,
                        key_is_fresh,
                        error,
                    )
                    .await
                    .map_err(|error| request_end_during_wait(error, shown.is_some()))?;
                    join_lost = true;
                    (true, false)
                }
                Err(error) => return Err(error),
            };
            if let Some(key_id) = collected_key(&enrollment, self) {
                if join_lost {
                    self.keep_key(key_id, enrollment_path, &enrollment)?;
                    return Err(Error::OtherHalfEnded);
                }
                let connected = connected
                    || (quiet_view.is_some()
                        && handed_over
                        && join_active(&enrollment, join, terminal, &mut told_unavailable)?);
                // A login in the foreground can wait for Connected Devices without an end, and
                // it keeps every other command from this computer's sign-in meanwhile. So it
                // also notices then that the key was removed or that the account is gone.
                if connected || quiet.is_none() {
                    let works = if key_is_fresh {
                        Ok(())
                    } else {
                        self.try_key(client, signer, &key_id).await
                    };
                    match works {
                        Ok(()) if connected => {
                            return self.finish_join(key_id, enrollment_path, &enrollment, terminal)
                        }
                        Ok(()) => told_no_answer = None,
                        Err(error) if account_was_deleted(&error) => {
                            if quiet.is_some() {
                                return Ok(JoinOutcome::Cancelled);
                            }
                            self.save_joined_key(key_id, enrollment_path)?;
                            return Err(error);
                        }
                        Err(error) if key_was_removed(&error) => {
                            if quiet.is_some() {
                                return Ok(JoinOutcome::Cancelled);
                            }
                            // From here on this is a removed computer like any other.
                            self.keep_key(key_id, enrollment_path, &enrollment)?;
                            return Err(error);
                        }
                        Err(error) => {
                            let cause = if quiet.is_some() {
                                no_answer(&error)
                            } else {
                                read_no_answer(&error)
                            };
                            let Some(cause) = cause else {
                                return Err(error);
                            };
                            if quiet.is_some() {
                                return Ok(JoinOutcome::Unfinished);
                            }
                            wait_for_an_answer(terminal, &mut told_no_answer, cause, false).await?;
                            continue;
                        }
                    }
                }
                key_is_fresh = false;
                terminal.enrollment_progress(EnrollmentProgress::Waiting)?;
                if !pause(quiet, terminal, settling.seconds(quiet)).await {
                    return Ok(JoinOutcome::Unfinished);
                }
                continue;
            }
            let (view, retry_after_s) = if let Some(view) = &quiet_view {
                (view.clone(), 0)
            } else {
                // A failed refresh can have changed the saved token on the service.
                // Only a failed status read is safe to repeat automatically.
                let (read, status) =
                    match refresh_join_token(&mut enrollment, client, signer, terminal.now_ms())
                        .await
                    {
                        Ok(()) => (
                            true,
                            enrollment.status(client).await.map_err(approval_error),
                        ),
                        Err(error) => (false, Err(error)),
                    };
                match status {
                    Ok(status) => {
                        // A collection that still gets no answer isn't told again after this.
                        told_no_answer = told_no_answer.filter(|told: &NoAnswerTold| !told.reading);
                        (status.enrollment, status.retry_after_s)
                    }
                    Err(error) => {
                        if let Some(ended) = end_of_request(&error, pair) {
                            let ended = request_end_during_wait(ended, shown.is_some());
                            return self
                                .cancelled_enrollment(
                                    client,
                                    signer,
                                    enrollment_path,
                                    &enrollment,
                                    ended,
                                )
                                .await;
                        }
                        let Some(cause) = read.then(|| read_no_answer(&error)).flatten() else {
                            return Err(error);
                        };
                        wait_for_an_answer(terminal, &mut told_no_answer, cause, true).await?;
                        continue;
                    }
                }
            };
            match view.state.as_str() {
                // The vault key waits for the hand-over rather than finishing alone, so
                // the computer never ends up on the account without Connected Devices.
                "active" if !handed_over => {
                    terminal.enrollment_progress(EnrollmentProgress::Waiting)?;
                    if !pause(quiet, terminal, settling.seconds(quiet)).await {
                        return Ok(JoinOutcome::Unfinished);
                    }
                }
                "active" => {
                    let had_target = enrollment.state.target_machine_key_id.is_some();
                    enrollment.remember_target(&view);
                    let key_id = match enrollment.collect(client, signer).await {
                        Ok(id) => id,
                        Err(ApprovalError::ActivationPending(seconds)) => {
                            terminal.enrollment_progress(EnrollmentProgress::Waiting)?;
                            let seconds = seconds.clamp(
                                crate::devices::MIN_POLL_SECONDS,
                                crate::devices::MAX_POLL_SECONDS,
                            );
                            if !pause(quiet, terminal, seconds).await {
                                return Ok(JoinOutcome::Unfinished);
                            }
                            continue;
                        }
                        Err(ApprovalError::Client(ClientError::Api {
                            status: reqwest::StatusCode::CONFLICT,
                            code,
                            ..
                        })) if code == "challenge_expired" || code == "challenge_spent" => {
                            terminal.enrollment_progress(EnrollmentProgress::Waiting)?;
                            if !pause(quiet, terminal, settling.seconds(quiet)).await {
                                return Ok(JoinOutcome::Unfinished);
                            }
                            continue;
                        }
                        Err(error) => {
                            let error = approval_error(error);
                            if let Some(ended) = end_of_request(&error, pair) {
                                if quiet.is_some() {
                                    return Ok(JoinOutcome::Cancelled);
                                }
                                return self
                                    .cancelled_enrollment(
                                        client,
                                        signer,
                                        enrollment_path,
                                        &enrollment,
                                        ended,
                                    )
                                    .await;
                            }
                            // A lost reply ends the run instead: the key may be installed now,
                            // and the next run gets the same answer with a fresh proof.
                            match no_answer(&error) {
                                Some(cause) if account_is_paused(&error) => {
                                    if quiet.is_some() {
                                        return Ok(JoinOutcome::Unfinished);
                                    }
                                    wait_for_an_answer(terminal, &mut told_no_answer, cause, false)
                                        .await?;
                                    continue;
                                }
                                _ => return Err(error),
                            }
                        }
                    };
                    key_is_fresh = true;
                    told_no_answer = None;
                    if let Some(pair) = enrollment.state.pair.as_mut() {
                        // Collect is idempotent for this enrollment. If the reply is lost
                        // before this write, a fresh proof returns the same installed key.
                        pair.collected_key_id = Some(key_id.clone());
                        enrollment.state = crate::enrollment_state::save_loaded(
                            &enrollment.state_path,
                            &enrollment.state,
                        )?;
                        if !connected {
                            continue;
                        }
                    } else if !had_target
                        && enrollment.state.target_machine_key_id.as_deref()
                            != Some(enrollment.state.device_id.as_str())
                    {
                        // Legacy machine-only records can lack the assigned key ID. The
                        // next run must still match the request after machine.json is saved.
                        enrollment.state = crate::enrollment_state::save_loaded(
                            &enrollment.state_path,
                            &enrollment.state,
                        )?;
                    }
                    return self.finish_join(key_id, enrollment_path, &enrollment, terminal);
                }
                "cancelled" => {
                    let ended =
                        request_end_during_wait(Error::EnrollmentCancelled, shown.is_some());
                    return self
                        .cancelled_enrollment(client, signer, enrollment_path, &enrollment, ended)
                        .await;
                }
                _ => {
                    let text = crate::devices::pending_text(&view, terminal.now_ms());
                    if shown.as_ref() != Some(&text) {
                        terminal.enrollment_progress(EnrollmentProgress::Pending(&view))?;
                        shown = Some(text);
                    }
                    let delay = crate::devices::next_poll_seconds(
                        crate::devices::LOGIN_POLL_SECONDS,
                        retry_after_s,
                        0,
                        terminal.now_ms(),
                    );
                    let floor = crate::devices::ERROR_POLL_SECONDS;
                    terminal.enrollment_progress(EnrollmentProgress::Waiting)?;
                    terminal.wait(delay.min(floor.max(retry_after_s))).await;
                }
            }
        }
    }

    fn finish_join(
        &mut self,
        key_id: String,
        enrollment_path: &Path,
        enrollment: &crate::approval::Enrollment,
        terminal: &impl Terminal,
    ) -> Result<JoinOutcome, Error> {
        self.keep_key(key_id, enrollment_path, enrollment)?;
        crate::cooldown::signed_in(enrollment_path, &self.account);
        terminal.enrollment_progress(EnrollmentProgress::Approved {
            pair: enrollment.state.pair.is_some(),
        })?;
        Ok(JoinOutcome::Finished)
    }

    /// Saves the account key that a request brought as this computer's own, and only then drops
    /// the request, which until then is the only place that names the key.
    pub(crate) fn keep_key(
        &mut self,
        key_id: String,
        enrollment_path: &Path,
        enrollment: &crate::approval::Enrollment,
    ) -> Result<(), Error> {
        self.save_joined_key(key_id, enrollment_path)?;
        crate::enrollment_state::clear(enrollment_path, &enrollment.state)
    }

    /// Save a collected key without erasing the identity of the Connected Devices request.
    /// Deletion cleanup needs that identity to cancel only the join that belongs to it.
    fn save_joined_key(&mut self, key_id: String, enrollment_path: &Path) -> Result<(), Error> {
        self.key_id = Some(key_id);
        self.enrollment_jti = None;
        self.save(&enrollment_path.with_file_name("machine.json"))
    }

    /// Connected Devices has no join that this request can finish with. It can learn of a
    /// cancellation before this computer's own status read does, and then says so on every
    /// run. Only the account service knows what became of the request, so the saved request
    /// is dropped on its word alone, and otherwise the run ends with `error`.
    ///
    /// An account key that works stands for itself, whatever became of the request. The saved
    /// request is of no use any more once Connected Devices says that it has no such join, so the
    /// key is kept as this computer's own. So is one that was removed or whose account is deleted,
    /// because the next login then goes on as for every such computer.
    ///
    /// Returns only if Connected Devices says that and the account has approved the request. The
    /// caller then collects the key.
    #[allow(clippy::too_many_arguments)]
    async fn ended_by_connected_devices(
        &mut self,
        client: &AccountClient,
        signer: &impl MachineSigner,
        enrollment_path: &Path,
        enrollment: &mut crate::approval::Enrollment,
        terminal: &impl Terminal,
        key_is_fresh: bool,
        error: Error,
    ) -> Result<(), Error> {
        let mut collected = collected_key(enrollment, self);
        if let Some(key_id) = collected.as_ref().filter(|_| !key_is_fresh) {
            match self.try_key(client, signer, key_id).await {
                Ok(()) => {}
                Err(over) if account_was_deleted(&over) => {
                    self.save_joined_key(key_id.clone(), enrollment_path)?;
                    return Err(over);
                }
                Err(over) if key_was_removed(&over) => {
                    self.keep_key(key_id.clone(), enrollment_path, enrollment)?;
                    return Err(over);
                }
                Err(ended @ Error::Client(ClientError::Terminal(_))) => return Err(ended),
                Err(_) => return Err(error),
            }
        }
        if collected.is_none() {
            match self.key_of_lost_collect(client, signer, enrollment).await {
                Ok(installed) => collected = installed,
                Err(ended @ Error::Client(ClientError::Terminal(_))) => return Err(ended),
                Err(_) => return Err(error),
            }
        }
        // The other errors say only that the answer can't be used.
        let has_no_join = matches!(error, Error::JoinEnded { .. });
        let mut over = None;
        if collected.is_none() || !has_no_join {
            over = match read_request(enrollment, client, signer, terminal.now_ms()).await {
                Ok(status) => match status.enrollment.state.as_str() {
                    "cancelled" => Some(Error::EnrollmentCancelled),
                    "active" if has_no_join => return Ok(()),
                    _ => return Err(error),
                },
                Err(asked) => match end_of_request(&asked, true) {
                    Some(ended @ Error::RequestAccountGone(_)) => return Err(ended),
                    Some(ended) => Some(ended),
                    // The account waits for its deletion.
                    None if matches!(asked, Error::Client(ClientError::Terminal(_))) => {
                        return Err(asked)
                    }
                    None => return Err(error),
                },
            };
        }
        match collected {
            Some(key_id) => {
                self.keep_key(key_id, enrollment_path, enrollment)?;
                Err(Error::OtherHalfEnded)
            }
            None => {
                self.drop_request(enrollment_path, enrollment)?;
                Err(over.unwrap_or(error))
            }
        }
    }

    /// Ends the run for a request that the account service calls over, with `ended`. The account
    /// can have installed the key and lost only its answer; the key then outlives the request.
    async fn cancelled_enrollment(
        &mut self,
        client: &AccountClient,
        signer: &impl MachineSigner,
        path: &Path,
        enrollment: &crate::approval::Enrollment,
        ended: Error,
    ) -> Result<JoinOutcome, Error> {
        // The pair is over, but login or forget still needs its saved join ID to clear it.
        if enrollment.state.pair.is_some() && matches!(ended, Error::RequestAccountGone(_)) {
            return Err(ended);
        }
        if let Some(key_id) = self.key_of_lost_collect(client, signer, enrollment).await? {
            self.keep_key(key_id, path, enrollment)?;
            return Err(Error::OtherHalfEnded);
        }
        self.drop_request(path, enrollment)?;
        Err(ended)
    }

    /// The account key that was asked for without an answer, if it works. An error means that
    /// nobody knows yet, so the request has to stay.
    pub(crate) async fn key_of_lost_collect(
        &self,
        client: &AccountClient,
        signer: &impl MachineSigner,
        enrollment: &crate::approval::Enrollment,
    ) -> Result<Option<String>, Error> {
        let Some(key_id) = enrollment.state.key_asked_for() else {
            return Ok(None);
        };
        match self.try_key(client, signer, key_id).await {
            Ok(()) => Ok(Some(key_id.to_owned())),
            Err(missing) if key_was_removed(&missing) || account_was_deleted(&missing) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Forgets a request that is over for good, and that never brought an account key. A key ID
    /// that was saved while the request still waited never worked, so it goes, too.
    pub(crate) fn drop_request(
        &mut self,
        path: &Path,
        enrollment: &crate::approval::Enrollment,
    ) -> Result<(), Error> {
        self.key_id = None;
        self.enrollment_jti = None;
        self.save(&path.with_file_name("machine.json"))?;
        crate::enrollment_state::clear(path, &enrollment.state)
    }

    pub async fn recover(
        &mut self,
        client: &AccountClient,
        signer: &impl MachineSigner,
        path: &Path,
        enrollment_path: &Path,
    ) -> Result<EnrollmentOutcome, Error> {
        self.recover_for_login(client, signer, path, enrollment_path, None)
            .await
    }

    pub async fn recover_for_login(
        &mut self,
        client: &AccountClient,
        signer: &impl MachineSigner,
        path: &Path,
        enrollment_path: &Path,
        expected_account: Option<&str>,
    ) -> Result<EnrollmentOutcome, Error> {
        let loaded_pending = crate::enrollment_state::load(enrollment_path)?;
        if loaded_pending
            .as_ref()
            .is_some_and(|pending| pending.pair.is_some())
        {
            return Err(Error::ResumePair);
        }
        let result = self
            .ask_for_recovery(client, signer, expected_account)
            .await
            .inspect_err(|error| remember_enrollment_refusal(path, Some(&self.account), error))?;
        let outcome = finish_or_store(
            client,
            self.clone(),
            result,
            path,
            enrollment_path,
            loaded_pending.as_ref(),
        )?;
        if let EnrollmentOutcome::Active(machine) = &outcome {
            *self = machine.clone();
        }
        Ok(outcome)
    }

    /// Asks the service what became of the enrollment whose reply was lost. Nothing is saved.
    async fn ask_for_recovery(
        &self,
        client: &AccountClient,
        signer: &impl MachineSigner,
        expected_account: Option<&str>,
    ) -> Result<UniqueJson, Error> {
        let jti = self.enrollment_jti.as_deref().ok_or(Error::NotEnrolled)?;
        let mut body = json!({"account":self.account,"key_fingerprint":fingerprint(&self.public_key_hex)?,"jti":jti,"replaces":null,"label_hash":label_hash(&self.label)?});
        let challenge: Challenge =
            post(client, "/v1/machine/keys/recover/challenge", &body, None).await?;
        crate::machine_identity::require_saved_account(expected_account, &self.account)?;
        let transcript = recover_transcript(&body, &challenge.challenge)?;
        body["ed25519_pubkey_hex"] = json!(self.public_key_hex);
        body["challenge"] = json!(challenge.challenge.as_str());
        body["sig_hex"] = json!(self.signature(signer, &transcript)?);
        Ok(client
            .machine_request(
                Method::POST,
                "/v1/machine/keys/recover",
                Some(&body),
                None,
                None,
            )
            .await?)
    }

    /// Whether the account of this computer's saved request was deleted. This only reads, and signs
    /// nothing, so it can also be asked while the person wants to join another account. Any other
    /// answer, and none, says no.
    pub async fn asked_to_join_a_deleted_account(
        &self,
        client: &AccountClient,
        enrollment_path: &Path,
    ) -> Result<bool, Error> {
        let Some(pending) = crate::enrollment_state::load(enrollment_path)?
            .filter(|pending| crate::enrollment_state::belongs_to(pending, self))
        else {
            return Ok(false);
        };
        let enrollment =
            crate::approval::Enrollment::from_stored(pending, enrollment_path.to_path_buf())
                .for_machine(self);
        let answer = enrollment.status(client).await.map_err(approval_error);
        Ok(answer.is_err_and(|error| account_was_deleted(&error)))
    }

    /// Whether the service says that the account of this computer's unfinished request was
    /// deleted. Without such a request, and with any other answer, there is no proof. A pair
    /// that has its account key already, or that asked for it without getting an answer, can
    /// also prove it with that key.
    pub async fn unfinished_request_was_deleted(
        &self,
        client: &AccountClient,
        signer: &impl MachineSigner,
        enrollment_path: &Path,
    ) -> Result<bool, Error> {
        let pending = crate::enrollment_state::load(enrollment_path)?
            .filter(|pending| crate::enrollment_state::belongs_to(pending, self));
        let key_id = pending
            .as_ref()
            .and_then(|pending| pending.key_asked_for().map(str::to_owned));
        let mut answer = if let Some(pending) = pending {
            let mut enrollment =
                crate::approval::Enrollment::from_stored(pending, enrollment_path.to_path_buf())
                    .for_machine(self);
            read_request(&mut enrollment, client, signer, now_ms())
                .await
                .map(|_| ())
        } else {
            self.ask_for_recovery(client, signer, None)
                .await
                .map(|_| ())
        };
        let deleted =
            |answer: &Result<(), Error>| matches!(answer, Err(error) if account_was_deleted(error));
        if let Some(key_id) = key_id.filter(|_| !deleted(&answer)) {
            answer = self.try_key(client, signer, &key_id).await;
        }
        Ok(deleted(&answer))
    }

    /// After a clear refusal of a new key nothing is left that a later login could finish, so
    /// the saved recovery ID goes. It stays if the account may have the key. A limit on requests
    /// and a deletion that waits can hit any of them, so after an earlier try (`repeated`) they say
    /// nothing about that one.
    fn end_refused(&mut self, path: &Path, error: Error, repeated: bool) -> Error {
        let Error::Client(refusal) = &error else {
            return error;
        };
        crate::cooldown::remember_refusal(path, Some(&self.account), refusal);
        let settled = match refusal {
            ClientError::Terminal(crate::deletion::TerminalRefusal::Pending) => !repeated,
            ClientError::Api { code, .. } if code == "rate_limited" => !repeated,
            refusal => crate::pair_login::definitive_refusal(refusal),
        };
        if settled {
            self.enrollment_jti = None;
            if let Err(error) = self.save(path) {
                return error;
            }
        }
        match error {
            Error::Client(ClientError::Terminal(
                gone @ crate::deletion::TerminalRefusal::Deleted,
            )) => Error::AccountGone(gone),
            error => error,
        }
    }

    /// Asks the account service for a token with the account key `key_id`, which this computer
    /// has collected but may not have saved as its own yet. The token itself isn't needed.
    async fn try_key(
        &self,
        client: &AccountClient,
        signer: &impl MachineSigner,
        key_id: &str,
    ) -> Result<(), Error> {
        let mut machine = self.clone();
        machine.key_id = Some(key_id.to_owned());
        machine
            .exchange(client, signer, ACCOUNT_AUD)
            .await
            .map(|_| ())
    }
}

#[cfg(test)]
mod state_reader_tests {
    use super::*;

    fn fixture() -> Machine {
        Machine {
            account: "01ARZ3NDEKTSV4RRFFQ69G5FAV".into(),
            key_id: None,
            public_key_hex: "00".repeat(32),
            label: "test machine".into(),
            vault_key_id: None,
            enrollment_jti: None,
            signin_method: None,
        }
    }

    #[test]
    fn machine_refuses_valid_json_padded_past_the_size_cap() {
        let root = crate::test_support::private_tempdir();
        let path = root
            .path()
            .canonicalize()
            .unwrap()
            .join("state/machine.json");
        let machine = fixture();
        let mut bytes = serde_json::to_vec(&machine).unwrap();
        bytes.resize(MAX_STATE_BYTES - 1, b' ');
        write_secret_atomic(&path, &bytes).unwrap();
        assert_eq!(Machine::load(&path).unwrap(), machine);
        bytes.push(b' ');
        write_secret_atomic(&path, &bytes).unwrap();
        assert!(matches!(Machine::load(&path), Err(Error::Invalid)));
    }

    #[cfg(unix)]
    #[test]
    fn machine_rejects_a_fifo_without_waiting_for_a_writer() {
        use crate::secret_file::test_helpers::{fifo, promptly};
        let root = crate::test_support::private_tempdir();
        let path = root.path().canonicalize().unwrap().join("machine.json");
        fifo(&path);
        assert!(matches!(
            promptly(move || Machine::load(&path)),
            Err(Error::Invalid)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn machine_rejects_a_symlinked_parent() {
        let root = crate::test_support::private_tempdir();
        let root = root.path().canonicalize().unwrap();
        let path = root.join("real/machine.json");
        fixture().save(&path).unwrap();
        std::os::unix::fs::symlink(path.parent().unwrap(), root.join("alias")).unwrap();
        assert!(matches!(
            Machine::load(&root.join("alias/machine.json")),
            Err(Error::State(
                crate::secret_file::SecretFileError::UnsafeParent
            ))
        ));
    }
}

/// What `ck account login` ended with: an enrolled machine, or a request waiting for
/// another device to approve it.
pub enum EnrollmentOutcome {
    Active(Machine),
    Pending(Pending),
}

/// The platform this build runs on, which `POST /v1/machine/enroll/start` always sends.
pub fn build_platform() -> &'static str {
    if cfg!(target_os = "macos") {
        "macos"
    } else if cfg!(target_os = "windows") {
        "windows"
    } else {
        "linux"
    }
}

/// The computer's own name as its owner sees it in system settings: the macOS computer
/// name, the Windows device name, or the Linux pretty hostname, falling back to the
/// hostname without its domain. The account and Connected Devices both show this one name, so nothing
/// asks the person to type another.
pub fn system_name() -> Option<String> {
    // Tests pin the name the recorded server replies expect; release builds have no
    // such override.
    #[cfg(feature = "test-seam")]
    if let Some(name) = std::env::var_os("CK_ACCOUNT_TEST_SYSTEM_NAME") {
        return usable_name(&name.into_string().ok()?);
    }
    usable_name(&friendly_name().or_else(|| os_hostname().map(without_domain))?)
}

/// A server can report its whole address, such as `web.zone.internal`. Nobody calls it that, and
/// it can be longer than a name may be. A first part of digits only is an IP address.
fn without_domain(hostname: String) -> String {
    match hostname.split_once('.') {
        Some((host, _)) if host.bytes().any(|byte| !byte.is_ascii_digit()) => host.to_owned(),
        _ => hostname,
    }
}

fn usable_name(reported: &str) -> Option<String> {
    let name = nfc_name(reported).trim().to_owned();
    (!name.is_empty()).then_some(name)
}

/// The name in Unicode's Normalization Form C, the only form the account service accepts.
/// The same visible name can be typed as different characters, for example an accented
/// letter as one character or as a letter and an accent. Every name must pass through
/// here before it is measured, signed, saved or compared.
pub fn nfc_name(name: &str) -> String {
    use unicode_normalization::UnicodeNormalization;
    name.nfc().collect()
}

#[cfg(target_os = "macos")]
fn friendly_name() -> Option<String> {
    let output = std::process::Command::new("/usr/sbin/scutil")
        .args(["--get", "ComputerName"])
        .output()
        .ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8(output.stdout).ok())
        .flatten()
}

#[cfg(all(unix, not(target_os = "macos")))]
fn friendly_name() -> Option<String> {
    pretty_hostname(&std::fs::read_to_string("/etc/machine-info").ok()?)
}

#[cfg(windows)]
fn friendly_name() -> Option<String> {
    // The device name Settings shows is the physical DNS host name, case preserved.
    use windows_sys::Win32::System::SystemInformation::{
        ComputerNamePhysicalDnsHostname, GetComputerNameExW,
    };
    let mut size = 0u32;
    // SAFETY: a null buffer with size 0 only asks for the required length.
    unsafe {
        GetComputerNameExW(
            ComputerNamePhysicalDnsHostname,
            std::ptr::null_mut(),
            &mut size,
        )
    };
    if size == 0 {
        return None;
    }
    let mut buffer = vec![0u16; size as usize];
    // SAFETY: `buffer` holds `size` UTF-16 units, which is the length just reported.
    let ok = unsafe {
        GetComputerNameExW(
            ComputerNamePhysicalDnsHostname,
            buffer.as_mut_ptr(),
            &mut size,
        )
    };
    (ok != 0)
        .then(|| String::from_utf16(&buffer[..size as usize]).ok())
        .flatten()
}

#[cfg(unix)]
fn os_hostname() -> Option<String> {
    let mut buffer = [0u8; 256];
    // SAFETY: the buffer is valid for its full length; the result is NUL-terminated
    // within it on success, and we read only up to the first NUL.
    let rc = unsafe { libc::gethostname(buffer.as_mut_ptr().cast(), buffer.len()) };
    if rc != 0 {
        return None;
    }
    let end = buffer.iter().position(|&b| b == 0)?;
    String::from_utf8(buffer[..end].to_vec()).ok()
}

#[cfg(windows)]
fn os_hostname() -> Option<String> {
    std::env::var("COMPUTERNAME").ok()
}

/// `PRETTY_HOSTNAME` from `/etc/machine-info`, which systemd writes as a shell
/// assignment: optionally quoted, with backslash escapes inside double quotes.
#[cfg_attr(not(all(unix, not(target_os = "macos"))), allow(dead_code))]
fn pretty_hostname(machine_info: &str) -> Option<String> {
    let raw = machine_info
        .lines()
        .find_map(|line| line.trim().strip_prefix("PRETTY_HOSTNAME="))?;
    let value = if let Some(inner) = raw.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        let mut out = String::new();
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                out.extend(chars.next());
            } else {
                out.push(c);
            }
        }
        out
    } else if let Some(inner) = raw.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
        inner.to_owned()
    } else {
        raw.to_owned()
    };
    (!value.trim().is_empty()).then_some(value)
}

pub fn state_path() -> Result<PathBuf, Error> {
    Ok(default_jwt_path()?.with_file_name("machine.json"))
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SavedComputerName {
    name: String,
}

/// The file beside `machine.json` that remembers the name given with `ck account rename`.
/// It lives outside `machine.json` because `machine.json`'s label is signed in one
/// enrollment, while a name given on this computer carries over to new sign-ins.
pub fn computer_name_path() -> Result<PathBuf, Error> {
    Ok(default_jwt_path()?.with_file_name("computer-name.json"))
}

/// Saves this computer's chosen name owner-only by atomic replacement.
pub fn save_computer_name(name: &str) -> Result<(), Error> {
    save_computer_name_to(&computer_name_path()?, name)
}

/// The name saved on this computer, or `None` when no usable one is saved. A missing,
/// unreadable, non-owner-only, oversized or malformed file, or a name the account
/// cannot store, counts as none and is never reported or echoed.
pub fn saved_computer_name() -> Option<String> {
    load_computer_name_from(&computer_name_path().ok()?)
}

fn save_computer_name_to(path: &Path, name: &str) -> Result<(), Error> {
    label_hash(name)?;
    let body = state_json(&SavedComputerName {
        name: name.to_owned(),
    })
    .map_err(|_| Error::Invalid)?;
    write_secret_atomic(path, &body)?;
    Ok(())
}

fn load_computer_name_from(path: &Path) -> Option<String> {
    let saved: SavedComputerName =
        crate::secret_file::with_state_file(path, |file| -> Result<SavedComputerName, Error> {
            let bytes = crate::secret_file::read_state(&file, MAX_STATE_BYTES).map_err(|e| {
                if e.kind() == std::io::ErrorKind::InvalidData {
                    Error::Invalid
                } else {
                    Error::Io(e)
                }
            })?;
            // Serde's struct visitor also accepts a positional array; only an object is this file.
            if bytes.iter().find(|b| !b.is_ascii_whitespace()).copied() != Some(b'{') {
                return Err(Error::Invalid);
            }
            serde_json::from_slice(&bytes).map_err(|_| Error::Invalid)
        })
        .ok()?;
    label_hash(&saved.name).ok()?;
    Some(saved.name)
}

fn approval_error(error: ApprovalError) -> Error {
    match error {
        ApprovalError::Machine(error) => error,
        ApprovalError::Client(error) => Error::Client(error),
        ApprovalError::Transcript(_)
        | ApprovalError::Invalid
        | ApprovalError::ActivationPending(_) => Error::Invalid,
    }
}

pub(crate) async fn refresh_join_token(
    enrollment: &mut crate::approval::Enrollment,
    client: &AccountClient,
    signer: &impl MachineSigner,
    now_ms: u64,
) -> Result<(), Error> {
    if enrollment
        .state
        .token_nears_expiry(crate::approval::ENROLLMENT_TOKEN_LIFETIME_MS, now_ms)
    {
        enrollment
            .refresh(client, signer)
            .await
            .map_err(approval_error)?;
    }
    Ok(())
}

/// Reads where the request stands, with a token that is renewed first if it is about to expire.
pub(crate) async fn read_request(
    enrollment: &mut crate::approval::Enrollment,
    client: &AccountClient,
    signer: &impl MachineSigner,
    now_ms: u64,
) -> Result<crate::approval::EnrollmentStatus, Error> {
    refresh_join_token(enrollment, client, signer, now_ms).await?;
    enrollment.status(client).await.map_err(approval_error)
}

/// Whether the refusal says that the request is over for good. Reading its state reports a
/// cancellation as a state, but renewing the token refuses it. An account that doesn't use device
/// approval doesn't find a request for the account key alone, so only a pair is over when it
/// isn't found. A deleted account refuses all its requests for good. One that only waits for its
/// deletion can still be kept.
pub(crate) fn refusal_ends_request(refusal: &ClientError, pair: bool) -> bool {
    let ClientError::Api { status, code, .. } = refusal else {
        return is_deletion(refusal);
    };
    match code.as_str() {
        "enrollment_cancelled" => *status == reqwest::StatusCode::CONFLICT,
        "enrollment_not_found" => pair && *status == reqwest::StatusCode::NOT_FOUND,
        _ => false,
    }
}

pub(crate) fn request_is_over(error: &Error, pair: bool) -> bool {
    end_of_request(error, pair).is_some()
}

/// A pending answer from this run means it ended while we held the enrollment lock.
/// A pre-existing end tells us nothing about who stopped the request.
fn request_end_during_wait(error: Error, saw_pending: bool) -> Error {
    match error {
        Error::EnrollmentCancelled if saw_pending => Error::EnrollmentDeclined,
        other => other,
    }
}

/// What the person is told if the refusal says that the request has ended.
fn end_of_request(error: &Error, pair: bool) -> Option<Error> {
    match error {
        Error::Client(refusal) if refusal_ends_request(refusal, pair) => {
            Some(what_ended_request(refusal))
        }
        _ => None,
    }
}

/// The same, for a refusal that is known to end the request.
pub(crate) fn what_ended_request(refusal: &ClientError) -> Error {
    match refusal {
        ClientError::Terminal(gone) => Error::RequestAccountGone(*gone),
        ClientError::Api { code, .. } if code == "enrollment_not_found" => Error::EnrollmentMissing,
        _ => Error::EnrollmentCancelled,
    }
}

fn is_deletion(refusal: &ClientError) -> bool {
    matches!(
        refusal,
        ClientError::Terminal(crate::deletion::TerminalRefusal::Deleted)
    )
}

/// Whether the account service refused an account key or a request because its account was
/// deleted, which is final. A deletion that only waits doesn't count.
pub fn account_was_deleted(error: &Error) -> bool {
    matches!(error, Error::Client(refusal) if is_deletion(refusal))
}

/// The account isn't usable at the moment, but can be again. The service says so in another
/// way when the account was deleted.
fn account_is_paused(error: &Error) -> bool {
    matches!(error, Error::Client(ClientError::Api { status, code, .. })
        if *status == reqwest::StatusCode::FORBIDDEN && code == "account_not_active")
}

/// The failure, if it says nothing about the request and can pass by itself.
fn no_answer(error: &Error) -> Option<&ClientError> {
    match error {
        Error::Client(cause @ ClientError::Transport(_)) => Some(cause),
        Error::Client(cause) if account_is_paused(error) => Some(cause),
        _ => None,
    }
}

fn read_no_answer(error: &Error) -> Option<&ClientError> {
    match error {
        Error::Client(cause) if cause.retry_read_after(0).is_some() => Some(cause),
        _ => no_answer(error),
    }
}

/// What the person was told last about an answer that didn't come.
struct NoAnswerTold {
    /// There was no connection. Otherwise the account can't be used for a while.
    no_connection: bool,
    /// It was the state of the request that couldn't be read.
    reading: bool,
}

/// Keeps the request and waits before asking again. The person is told once why, and again if
/// the reason changes.
async fn wait_for_an_answer(
    terminal: &impl Terminal,
    told: &mut Option<NoAnswerTold>,
    cause: &ClientError,
    reading: bool,
) -> Result<(), Error> {
    let no_connection = matches!(cause, ClientError::Transport(_));
    if told
        .as_ref()
        .is_none_or(|told| told.no_connection != no_connection)
    {
        terminal.enrollment_progress(EnrollmentProgress::NoAnswer(cause))?;
        *told = Some(NoAnswerTold {
            no_connection,
            reading,
        });
    }
    terminal.enrollment_progress(EnrollmentProgress::Waiting)?;
    let fallback = crate::devices::ERROR_POLL_SECONDS;
    let seconds = cause
        .retry_read_after(fallback)
        .unwrap_or(fallback)
        .clamp(1, crate::devices::MAX_POLL_SECONDS);
    terminal.wait(seconds).await;
    Ok(())
}

/// Whether the account service refused an account key only because the computer still waits for
/// its approval.
pub fn key_waits(error: &Error) -> bool {
    matches!(error, Error::Client(ClientError::Api { status, code, .. })
        if *status == reqwest::StatusCode::FORBIDDEN && code == "device_pending")
}

/// Whether the account service refused an account key because the computer was removed.
pub fn key_was_removed(error: &Error) -> bool {
    matches!(error, Error::Client(ClientError::Api { status, code, .. })
        if refusal_ends_key(*status, code))
}

/// Whether a refusal proves that an account key is over. The code alone doesn't: with another
/// status, for example of a failure in the service, the key can still work.
pub(crate) fn refusal_ends_key(status: reqwest::StatusCode, code: &str) -> bool {
    status == reqwest::StatusCode::UNAUTHORIZED
        && matches!(code, "machine_revoked" | "machine_not_found")
}

/// The account key that a pair collected while its Connected Devices half wasn't done yet.
fn collected_key(enrollment: &crate::approval::Enrollment, machine: &Machine) -> Option<String> {
    let pair = enrollment.state.pair.as_ref()?;
    let saved_before = || {
        pair.vault_collected
            .then(|| machine.key_id.clone())
            .flatten()
    };
    pair.collected_key_id.clone().or_else(saved_before)
}

/// Whether the error says that Connected Devices can't finish the join it was asked about. It can
/// also hear of the account's deletion first.
fn ends_the_join(error: &Error) -> bool {
    matches!(
        error,
        Error::JoinEnded { .. } | Error::JoinRefused { .. } | Error::JoinUnreadable
    ) || account_was_deleted(error)
}

/// Hands a pair's Connected Devices half over while it is still held here, and returns
/// whether nothing is left to hand over. Connected Devices saves it before it answers
/// and treats a repeat for the same enrollment as already done, so a lost answer is
/// safely retried on the next poll.
fn hand_over(
    enrollment: &mut crate::approval::Enrollment,
    join: &impl crate::connected_devices::JoinSteps,
    terminal: &impl Terminal,
    told_unavailable: &mut bool,
) -> Result<bool, Error> {
    use crate::connected_devices::StepError;
    let Some(handoff) = enrollment
        .state
        .pair
        .as_ref()
        .and_then(|pair| pair.handoff.as_ref())
    else {
        return Ok(true);
    };
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct HandoffReply<'a> {
        status: &'a str,
        enrollment: EnrollmentView,
        device_enrollment_token: &'a str,
        challenge_id: &'a str,
    }
    let reply: HandoffReply = serde_json::from_str(handoff).map_err(|_| Error::JoinUnreadable)?;
    if !matches!(reply.status, "pending" | "active")
        || reply.status != reply.enrollment.state
        || reply.device_enrollment_token.is_empty()
        || ulid(reply.challenge_id).is_err()
        || !enrollment.matches_view(&reply.enrollment)
    {
        return Err(Error::JoinUnreadable);
    }
    let bytes = Zeroizing::new(handoff.as_bytes().to_vec());
    enrollment.remember_target(&reply.enrollment);
    match join.adopt(&bytes) {
        Ok(adopted) => {
            if adopted.enrollment_id != enrollment.enrollment_id {
                return Err(Error::JoinUnreadable);
            }
            if let Some(pair) = enrollment.state.pair.as_mut() {
                pair.handoff = None;
            }
            enrollment.state =
                crate::enrollment_state::save_loaded(&enrollment.state_path, &enrollment.state)?;
            Ok(true)
        }
        Err(StepError::Unavailable { code, message, .. }) => {
            if !*told_unavailable {
                terminal.enrollment_progress(EnrollmentProgress::Notice(&format!("Connected Devices isn't available right now ({code}: {message}). Its half of the request is kept here and handed over as soon as it answers.")))?;
                *told_unavailable = true;
            }
            Ok(false)
        }
        Err(StepError::Refused { code, message, .. }) => Err(Error::JoinRefused { code, message }),
        Err(StepError::Terminal(terminal)) => Err(ClientError::Terminal(terminal).into()),
        Err(StepError::Invalid | StepError::Failed { .. }) => Err(Error::JoinUnreadable),
    }
}

/// Asks Connected Devices once where its half stands. Each call is one status round on
/// its side, which collects and installs its credential once the pair is approved.
/// Returns whether its half is active.
fn join_active(
    enrollment: &crate::approval::Enrollment,
    join: &impl crate::connected_devices::JoinSteps,
    terminal: &impl Terminal,
    told_unavailable: &mut bool,
) -> Result<bool, Error> {
    use crate::connected_devices::StepError;
    let status = join.status();
    if let Err(refused) = &status {
        let (request, account) = refused.names();
        if request.is_some_and(|id| id != enrollment.enrollment_id)
            || account.is_some_and(|account| account != enrollment.account)
        {
            return Err(Error::JoinUnreadable);
        }
    }
    match status {
        Ok(status) => {
            // A status for another join or account is not this pair's, whatever it says.
            if status
                .enrollment_id
                .as_deref()
                .is_some_and(|id| id != enrollment.enrollment_id)
                || status
                    .account
                    .as_deref()
                    .is_some_and(|account| account != enrollment.account)
            {
                return Err(Error::JoinUnreadable);
            }
            match status.state.as_str() {
                // Finishing needs positive proof: an active status that doesn't name this
                // enrollment and account can't be told apart from another join's.
                "active"
                    if status.enrollment_id.as_deref()
                        == Some(enrollment.enrollment_id.as_str())
                        && status.account.as_deref() == Some(enrollment.account.as_str()) =>
                {
                    Ok(true)
                }
                "active" => Err(Error::JoinUnreadable),
                "pending" => Ok(false),
                // It confirmed saving this half, so holding none means it lost it.
                "none" | "cancelled" | "ended" => Err(Error::JoinEnded {
                    code: status.state.clone(),
                    message: String::new(),
                }),
                _ => Err(Error::JoinUnreadable),
            }
        }
        Err(StepError::Unavailable { code, message, .. }) => {
            if !*told_unavailable {
                terminal.enrollment_progress(EnrollmentProgress::Notice(&format!("Connected Devices isn't available right now ({code}: {message}). Its half is checked again on the next poll.")))?;
                *told_unavailable = true;
            }
            Ok(false)
        }
        // Only these reasons say that this join is over. Any other one, also one that a newer
        // Connected Devices has, says only that it couldn't answer.
        Err(StepError::Refused { code, message, .. })
            if matches!(code.as_str(), "ended" | "join_cancelled" | "device_removed") =>
        {
            Err(Error::JoinEnded { code, message })
        }
        Err(StepError::Refused { code, message, .. }) => Err(Error::JoinRefused { code, message }),
        Err(StepError::Terminal(terminal)) => Err(ClientError::Terminal(terminal).into()),
        Err(StepError::Invalid | StepError::Failed { .. }) => Err(Error::JoinUnreadable),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Start {
    pub flow_id: String,
    #[serde(deserialize_with = "crate::client::secret")]
    pub open_token: Zeroizing<String>,
    #[serde(deserialize_with = "crate::client::secret")]
    pub approval_url: Zeroizing<String>,
    #[serde(deserialize_with = "crate::client::secret")]
    pub comparison_phrase: Zeroizing<String>,
    #[serde(default, deserialize_with = "crate::client::optional_secret")]
    pub paste_user_code: Option<Zeroizing<String>>,
    pub expires_at_ms: u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Challenge {
    #[serde(deserialize_with = "crate::client::secret")]
    challenge: Zeroizing<String>,
    #[serde(rename = "expires_at_ms")]
    _expires_at_ms: u64,
}
/// Completion credentials for the browser ceremony. Enrollment authorization is
/// scoped to `POST /v1/machine/keys`; step-up retains its separate human JWT reply.
pub struct Completed {
    pub authorization: Zeroizing<String>,
    pub attestation: Zeroizing<String>,
}

impl std::fmt::Debug for Completed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Completed([redacted])")
    }
}

/// The completion credentials are usable for enrollment only after their attestation
/// agrees with the account the person confirmed, or with the account of the app's
/// sign-in that asked for them.
pub struct ConfirmedEnrollment {
    pub(crate) account: String,
    /// Unknown for an app's sign-in. The registration reply names it later.
    pub(crate) method: Option<crate::flow::LoginMethod>,
    pub(crate) credentials: Completed,
}

impl ConfirmedEnrollment {
    /// The account bound to the finished sign-in and its enrollment credentials.
    pub fn account(&self) -> &str {
        &self.account
    }

    fn bind(
        identity: crate::machine_identity::Identity,
        credentials: Completed,
    ) -> Result<Self, Error> {
        let method = identity.method();
        let mut confirmed = Self::for_account(identity.account, credentials)?;
        confirmed.method = Some(method);
        Ok(confirmed)
    }

    /// For credentials that a sign-in in another app asked for, so there is no
    /// completion challenge that names the identity.
    pub(crate) fn for_account(account: String, credentials: Completed) -> Result<Self, Error> {
        if enrollment_claims(&credentials.attestation)?.account != account {
            return Err(Error::EnrollmentIdentityMismatch);
        }
        Ok(Self {
            account,
            method: None,
            credentials,
        })
    }

    /// The sign-in flow the service names in the attestation.
    pub fn flow_id(&self) -> Result<String, Error> {
        let flow = enrollment_claims(&self.credentials.attestation)?.flow;
        ulid(&flow)?;
        Ok(flow)
    }

    #[cfg(feature = "test-seam")]
    pub fn from_recording(identity: &Value, credentials: Completed) -> Result<Self, Error> {
        Self::bind(
            crate::machine_identity::Identity::decode(identity)?,
            credentials,
        )
    }
}

impl<'de> Deserialize<'de> for Completed {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        // An alias accepts either ceremony's token name without accepting both,
        // unknown members, or duplicate members in the same reply.
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Reply {
            #[serde(alias = "jwt", deserialize_with = "crate::client::secret")]
            enrollment_authorization: Zeroizing<String>,
            #[serde(deserialize_with = "crate::client::secret")]
            attestation: Zeroizing<String>,
        }
        let reply = Reply::deserialize(deserializer)?;
        Ok(Self {
            authorization: reply.enrollment_authorization,
            attestation: reply.attestation,
        })
    }
}

/// A machine-bearer removal returns no human authorization token.
pub struct RemovalCompletion(Zeroizing<String>);

impl<'de> Deserialize<'de> for RemovalCompletion {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Object;
        impl<'de> serde::de::Visitor<'de> for Object {
            type Value = RemovalCompletion;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("an object with one removal attestation")
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                map: A,
            ) -> Result<Self::Value, A::Error> {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Reply {
                    #[serde(deserialize_with = "crate::client::secret")]
                    attestation: Zeroizing<String>,
                }

                let reply = Reply::deserialize(serde::de::value::MapAccessDeserializer::new(map))?;
                Ok(RemovalCompletion(reply.attestation))
            }
        }

        // A derived struct alone would accept a JSON array containing the attestation.
        deserializer
            .deserialize_map(Object)
            .map_err(|_| serde::de::Error::custom("invalid removal completion"))
    }
}

/// A removal attestation whose claims agree with the requested removal. The
/// service still verifies its signature, request hash and single use.
pub struct RemovalAttestation(Zeroizing<String>);

impl RemovalAttestation {
    pub fn header_value(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Error)]
pub enum RemovalCompletionError {
    #[error("{0} Nothing was removed.")]
    Failed(#[from] Error),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Token {
    #[serde(deserialize_with = "crate::client::secret")]
    jwt: Zeroizing<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Permit {
    #[serde(deserialize_with = "crate::client::secret")]
    permit: Zeroizing<String>,
}

async fn post<T: serde::de::DeserializeOwned>(
    client: &AccountClient,
    path: &str,
    body: &impl serde::Serialize,
    bearer: Option<&str>,
) -> Result<T, Error> {
    Ok(client
        .machine_json(Method::POST, path, Some(body), bearer, None)
        .await?)
}

#[derive(serde::Serialize)]
struct CompleteRequest<'a> {
    flow_id: &'a str,
    completion_code: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    challenge: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sig_hex: Option<&'a str>,
}

fn completion_request<'a>(flow_id: &'a str, completion_code: &'a str) -> CompleteRequest<'a> {
    CompleteRequest {
        flow_id,
        completion_code,
        challenge: None,
        sig_hex: None,
    }
}

pub async fn complete(
    client: &AccountClient,
    signer: &impl MachineSigner,
    public: &str,
    flow: &str,
    code: &str,
    expected_account: &str,
) -> Result<Completed, Error> {
    complete_for_account(client, signer, public, flow, code, expected_account).await
}

#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum CatalogCompletion {
    Key {
        #[serde(deserialize_with = "crate::client::secret")]
        attestation: Zeroizing<String>,
    },
    Claim {
        #[serde(deserialize_with = "crate::client::secret")]
        attestation: Zeroizing<String>,
        #[serde(deserialize_with = "crate::client::secret")]
        account_jwt: Zeroizing<String>,
    },
    ClaimWithKey {
        #[serde(deserialize_with = "crate::client::secret")]
        attestation: Zeroizing<String>,
        #[serde(deserialize_with = "crate::client::secret")]
        account_jwt: Zeroizing<String>,
        #[serde(deserialize_with = "crate::client::secret")]
        followup_attestation: Zeroizing<String>,
    },
}

/// A Catalog step-up issues its own credentials, but uses the same account and
/// handoff-key checks as other machine completions.
pub async fn complete_catalog_step_up(
    client: &AccountClient,
    signer: &impl MachineSigner,
    public: &str,
    start: &Start,
    handback: &HandBack,
    account: &str,
) -> Result<CatalogCompletion, Error> {
    complete_for_account(
        client,
        signer,
        public,
        &start.flow_id,
        &handback.code,
        account,
    )
    .await
}

/// Finishes the sign-in received for this removal and returns only a bound attestation.
pub async fn complete_removal(
    client: &AccountClient,
    signer: &impl MachineSigner,
    handback: RemovalHandback<'_>,
    account: &str,
    key_id: &str,
) -> Result<RemovalAttestation, RemovalCompletionError> {
    ulid(key_id)?;
    let public = signer.public_key()?;
    let reply: RemovalCompletion = complete_for_account(
        client,
        signer,
        &public,
        &handback.start.flow_id,
        &handback.code,
        account,
    )
    .await?;
    let claims = jwt_claims(&reply.0)?;
    if claims["account"].as_str() != Some(account)
        || claims["purpose"].as_str() != Some("step_up")
        || claims["operation"].as_str() != Some(REMOVAL_OPERATION)
        || claims["aud"].as_str() != Some(REMOVAL_AUD)
        || claims["target"] != json!({"account": account, "key_id": key_id})
    {
        return Err(Error::Invalid.into());
    }
    claims["exp"].as_u64().ok_or(Error::Invalid)?;
    Ok(RemovalAttestation(reply.0))
}

async fn complete_for_account<T: serde::de::DeserializeOwned>(
    client: &AccountClient,
    signer: &impl MachineSigner,
    public: &str,
    flow: &str,
    code: &str,
    expected_account: &str,
) -> Result<T, Error> {
    let body = completion_request(flow, code);
    let challenge: Challenge = post(client, "/v1/machine/complete/challenge", &body, None).await?;
    let identity = completion_identity(&challenge.challenge)?;
    ulid(expected_account)?;
    if identity.account != expected_account {
        return Err(Error::AccountMismatch {
            expected: expected_account.into(),
            actual: identity.account,
        });
    }
    complete_challenged(client, signer, public, flow, code, &challenge.challenge).await
}

async fn complete_challenged<T: serde::de::DeserializeOwned>(
    client: &AccountClient,
    signer: &impl MachineSigner,
    public: &str,
    flow: &str,
    code: &str,
    challenge: &str,
) -> Result<T, Error> {
    let mut body = completion_request(flow, code);
    let transcript = complete_transcript(flow, public, code, challenge)?;
    let sig = signer.sign(transcript.as_bytes())?;
    if sig.public_key_hex != public {
        return Err(Error::Vault);
    }
    body.challenge = Some(challenge);
    body.sig_hex = Some(&sig.signature_hex);
    post(client, "/v1/machine/complete", &body, None).await
}

pub async fn complete_enrollment(
    client: &AccountClient,
    signer: &impl MachineSigner,
    public: &str,
    flow: &str,
    hand_back: &HandBack,
    state_path: &Path,
    confirmation: &Confirmation<'_, impl Confirmer>,
) -> Result<ConfirmedEnrollment, Error> {
    let code = hand_back.code.as_str();
    let body = completion_request(flow, code);
    let challenge: Challenge = post(client, "/v1/machine/complete/challenge", &body, None)
        .await
        .inspect_err(|error| {
            remember_enrollment_refusal(
                state_path,
                confirmation
                    .connected_devices_account
                    .or(confirmation.expected_account),
                error,
            )
        })?;
    // Validate every binding before asking the person, then sign the exact challenge
    // whose sealed identity they saw. Never fetch a replacement after confirmation.
    complete_transcript(flow, public, code, &challenge.challenge)?;
    let identity = completion_identity(&challenge.challenge)?;
    confirmation
        .confirm(&identity, hand_back.opened_once())
        .await?;
    let credentials = complete_challenged(client, signer, public, flow, code, &challenge.challenge)
        .await
        .inspect_err(|error| {
            remember_enrollment_refusal(state_path, Some(&identity.account), error)
        })?;
    ConfirmedEnrollment::bind(identity, credentials)
}

fn remember_enrollment_refusal(path: &Path, account: Option<&str>, error: &Error) {
    if let Error::Client(refusal) = error {
        crate::cooldown::remember_refusal(path, account, refusal);
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn enroll(
    client: &AccountClient,
    signer: &impl MachineSigner,
    public: &str,
    label: &str,
    start: &Start,
    hand_back: &HandBack,
    paths: &Paths,
    confirmation: &Confirmation<'_, impl Confirmer>,
) -> Result<EnrollmentOutcome, Error> {
    enroll_waiting(
        client,
        signer,
        public,
        label,
        start,
        hand_back,
        paths,
        confirmation,
        tokio::time::sleep,
    )
    .await
}

/// `enroll` with the wait before its one retry supplied by the caller, so a test can
/// drive the real enrollment against a stand-in server without sleeping for a minute.
#[cfg(feature = "test-seam")]
#[allow(clippy::too_many_arguments)]
pub async fn enroll_with_wait<W, F>(
    client: &AccountClient,
    signer: &impl MachineSigner,
    public: &str,
    label: &str,
    start: &Start,
    hand_back: &HandBack,
    paths: &Paths,
    confirmation: &Confirmation<'_, impl Confirmer>,
    wait: W,
) -> Result<EnrollmentOutcome, Error>
where
    W: FnOnce(Duration) -> F,
    F: std::future::Future<Output = ()>,
{
    enroll_waiting(
        client,
        signer,
        public,
        label,
        start,
        hand_back,
        paths,
        confirmation,
        wait,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn enroll_waiting<W, F>(
    client: &AccountClient,
    signer: &impl MachineSigner,
    public: &str,
    label: &str,
    start: &Start,
    hand_back: &HandBack,
    paths: &Paths,
    confirmation: &Confirmation<'_, impl Confirmer>,
    wait: W,
) -> Result<EnrollmentOutcome, Error>
where
    W: FnOnce(Duration) -> F,
    F: std::future::Future<Output = ()>,
{
    let loaded_pending = crate::enrollment_state::load(&paths.enrollment)?;
    let ConfirmedEnrollment {
        account,
        method,
        credentials: completed,
    } = complete_enrollment(
        client,
        signer,
        public,
        &start.flow_id,
        hand_back,
        &paths.machine,
        confirmation,
    )
    .await?;
    let signed_in_at = Instant::now();
    let claims = enrollment_claims(&completed.attestation)?;
    let signin_method = method.map(|method| method.as_str().into());
    let jti = claims.jti;
    let transcript = enroll_transcript(&account, public, &jti, None, label)?;
    if claims.purpose != "machine_enroll"
        || claims.flow != start.flow_id
        || claims.key_fingerprint != fingerprint(public)?
        || claims.label_hash != label_hash(label)?
        || claims.replaces.is_some()
    {
        return Err(Error::Invalid);
    }
    let mut state = Machine {
        account,
        key_id: None,
        public_key_hex: public.into(),
        label: label.into(),
        vault_key_id: Some(signer.credential_id().into()),
        enrollment_jti: Some(jti),
        signin_method,
    };
    // The signature comes first: without it no request goes out, and a saved recovery ID would
    // call this computer unfinished for nothing.
    let sig = state.signature(signer, &transcript)?;
    // Save only the non-secret recovery bindings before the request that may commit
    // remotely, so a lost reply can still find the committed result.
    state.save(&paths.machine)?;
    #[derive(serde::Serialize)]
    struct EnrollRequest<'a> {
        attestation: &'a str,
        ed25519_pubkey_hex: &'a str,
        label: &'a str,
        replaces: Option<&'a str>,
        sig_hex: &'a str,
    }
    let body = EnrollRequest {
        attestation: &completed.attestation,
        ed25519_pubkey_hex: public,
        label,
        replaces: None,
        sig_hex: &sig,
    };
    let result = match post_keys(client, &body, Some(&completed.authorization)).await {
        Ok(result) => result,
        // A preparing account refuses registration temporarily. Waiting once for the
        // delay it reports and asking again with the same signed body is safe: the
        // request either committed the key or did not, and the reply says which.
        Err(Error::Client(ClientError::Api {
            status: reqwest::StatusCode::SERVICE_UNAVAILABLE,
            code,
            pause,
        })) if code == "approval_unavailable" => {
            let seconds = pause.map_or(RETRY_SECONDS, |pause| pause.0).max(1);
            let delay = Duration::from_secs(seconds);
            // After a longer wait the service wouldn't accept this sign-in any more.
            if delay >= SIGN_IN_ADDS_COMPUTERS.saturating_sub(signed_in_at.elapsed()) {
                return Err(Error::Client(ClientError::Api {
                    status: reqwest::StatusCode::SERVICE_UNAVAILABLE,
                    code,
                    pause,
                }));
            }
            confirmation.confirmer.show(&format!(
                "The account service is still preparing device approval. Retrying the same request in {seconds} second{}.",
                if seconds == 1 { "" } else { "s" }
            ))?;
            wait(delay).await;
            match post_keys(client, &body, Some(&completed.authorization)).await {
                Ok(result) => result,
                Err(error) => return Err(state.end_refused(&paths.machine, error, true)),
            }
        }
        Err(Error::Client(ClientError::Transport(_))) => {
            // The reply may have been lost after a commit; the stored tuple recovers
            // it, and the recovered result carries the same pending/active union.
            state.save(&paths.machine)?;
            let _ = &paths.enrollment;
            return state
                .recover(client, signer, &paths.machine, &paths.enrollment)
                .await;
        }
        Err(error) => return Err(state.end_refused(&paths.machine, error, false)),
    };
    finish_or_store(
        client,
        state,
        result,
        &paths.machine,
        &paths.enrollment,
        loaded_pending.as_ref(),
    )
}

/// Where this computer keeps its enrollment: the non-secret machine metadata and the
/// owner-only pending enrollment token.
pub struct Paths {
    pub machine: PathBuf,
    pub enrollment: PathBuf,
}

/// Decodes the `POST /v1/machine/keys` union: an active key finishes the enrollment, a
/// pending result stores the enrollment token for later collection, and a cancelled
/// replay says the request is final.
fn finish_or_store(
    client: &AccountClient,
    state: Machine,
    result: UniqueJson,
    path: &Path,
    enrollment_path: &Path,
    loaded_pending: Option<&Pending>,
) -> Result<EnrollmentOutcome, Error> {
    match KeyResult::decode(result.0).map_err(|_| Error::Invalid)? {
        KeyResult::Active(active) => {
            let mut state = state;
            if loaded_pending
                .filter(|p| crate::enrollment_state::belongs_to(p, &state))
                .is_some_and(|p| {
                    active
                        .enrollment_id
                        .as_ref()
                        .is_some_and(|id| id != &p.device_id)
                        || p.target_machine_key_id
                            .as_ref()
                            .is_some_and(|id| id != &active.key_id)
                })
            {
                return Err(Error::Invalid);
            }
            active_result(active, &mut state)?;
            state.save(path)?;
            if let Some(pending) =
                loaded_pending.filter(|p| crate::enrollment_state::belongs_to(p, &state))
            {
                crate::enrollment_state::clear(enrollment_path, pending)?;
            }
            Ok(EnrollmentOutcome::Active(state))
        }
        KeyResult::Pending(pending) => {
            if !matches_machine_view(&state, &pending.enrollment, "pending", loaded_pending) {
                return Err(Error::EnrollmentIdentityMismatch);
            }
            let pending = store_pending(
                client,
                state,
                pending.enrollment,
                pending.token,
                enrollment_path,
            )?;
            Ok(EnrollmentOutcome::Pending(pending))
        }
        KeyResult::Cancelled(cancelled) => {
            if !matches_machine_view(&state, &cancelled.enrollment, "cancelled", loaded_pending) {
                return Err(Error::EnrollmentIdentityMismatch);
            }
            crate::cooldown::cancelled(path, &state.account);
            if let Some(pending) =
                loaded_pending.filter(|p| crate::enrollment_state::belongs_to(p, &state))
            {
                crate::enrollment_state::clear(enrollment_path, pending)?;
            }
            let mut state = state;
            state.enrollment_jti = None;
            state.save(path)?;
            Err(Error::EnrollmentCancelled)
        }
    }
}

fn active_result(active: ActiveKeyReply, state: &mut Machine) -> Result<(), Error> {
    // The enrollment id is only reported while device approval is enforced, and this
    // client has no field that stores it, so a reply that omits it is simply complete.
    state.key_id = Some(active.key_id);
    state.enrollment_jti = None;
    Ok(())
}

fn matches_machine_view(
    state: &Machine,
    view: &EnrollmentView,
    status: &str,
    previous: Option<&Pending>,
) -> bool {
    view.state == status
        && view.account == state.account
        && view.roster == "machine"
        && view.vault_key_hex() == Some(state.public_key_hex.as_str())
        && state
            .signin_method
            .as_deref()
            .is_none_or(|method| method == view.signin_method)
        && previous
            .filter(|p| crate::enrollment_state::belongs_to(p, state))
            .is_none_or(|p| p.matches_view(view))
}

fn store_pending(
    client: &AccountClient,
    state: Machine,
    view: EnrollmentView,
    token: Zeroizing<String>,
    enrollment_path: &Path,
) -> Result<Pending, Error> {
    // The stored tuple names the exact request: a restarted command collects this one
    // and never starts a second ceremony.
    let pending = Pending {
        service_origin: Some(client.url("/")?.origin().ascii_serialization()),
        loaded: None,
        write_id: None,
        account: state.account.clone(),
        device_id: view.enrollment_id.clone(),
        target_machine_key_id: Some(view.device_id.clone()),
        ed25519_pubkey_hex: state.public_key_hex.clone(),
        approval_fingerprint: view
            .target()
            .map_err(|_| Error::Invalid)?
            .approval_fingerprint,
        enrollment_token: token,
        token_expires_at_ms: Some(
            now_ms().saturating_add(crate::approval::ENROLLMENT_TOKEN_LIFETIME_MS),
        ),
        pair: None,
    };
    crate::enrollment_state::save_loaded(enrollment_path, &pending)
}

async fn post_keys(
    client: &AccountClient,
    body: &impl serde::Serialize,
    authorization: Option<&str>,
) -> Result<UniqueJson, Error> {
    Ok(client
        .machine_json(
            Method::POST,
            "/v1/machine/keys",
            Some(body),
            authorization,
            None,
        )
        .await?)
}

/// Preserve duplicate-member rejection before dispatching the success union. Parsing
/// into Value first would erase duplicates, including escaped spellings and members
/// inside an enrollment view.
struct UniqueJson(Value);

impl<'de> Deserialize<'de> for UniqueJson {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = UniqueJson;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("JSON without duplicate members")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                let mut object = serde_json::Map::new();
                while let Some(key) = map.next_key::<String>()? {
                    if object.contains_key(&key) {
                        return Err(serde::de::Error::custom("duplicate member"));
                    }
                    object.insert(key, map.next_value::<UniqueJson>()?.0);
                }
                Ok(UniqueJson(Value::Object(object)))
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                let mut array = Vec::new();
                while let Some(value) = seq.next_element::<UniqueJson>()? {
                    array.push(value.0);
                }
                Ok(UniqueJson(Value::Array(array)))
            }
            fn visit_bool<E: serde::de::Error>(self, value: bool) -> Result<Self::Value, E> {
                Ok(UniqueJson(json!(value)))
            }
            fn visit_i64<E: serde::de::Error>(self, value: i64) -> Result<Self::Value, E> {
                Ok(UniqueJson(json!(value)))
            }
            fn visit_u64<E: serde::de::Error>(self, value: u64) -> Result<Self::Value, E> {
                Ok(UniqueJson(json!(value)))
            }
            fn visit_f64<E: serde::de::Error>(self, value: f64) -> Result<Self::Value, E> {
                Ok(UniqueJson(json!(value)))
            }
            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
                Ok(UniqueJson(json!(value)))
            }
            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(UniqueJson(Value::Null))
            }
        }
        d.deserialize_any(Visitor)
    }
}

pub struct Handoff {
    pub listener: Option<Loopback>,
}

/// The result of a sign-in, and whether it can only come from the one browser that this process
/// gave the page to. `Confirmation` asks the person unless it can. The proof can't be made
/// anywhere but in the listener, so no other way of a code into this program skips the question.
pub struct HandBack {
    code: Zeroizing<String>,
    opened_once: Option<OpenedOnce>,
}

impl HandBack {
    /// A code that anybody may have brought, for example a pasted one.
    pub fn unproven(code: Zeroizing<String>) -> Self {
        Self {
            code,
            opened_once: None,
        }
    }

    pub fn opened_once(&self) -> Option<&OpenedOnce> {
        self.opened_once.as_ref()
    }
}

/// A code received for the accompanying validated start. Keep the two together
/// so completion cannot accidentally use another sign-in's flow.
pub struct RemovalHandback<'a> {
    start: &'a Start,
    code: Zeroizing<String>,
}

#[derive(Debug, Error)]
pub enum RemovalHandoffError {
    #[error("The output could not be written: {0}")]
    Output(#[source] std::io::Error),
    #[error("The sign-in was cancelled in the browser. Nothing was removed.")]
    Declined,
    #[error("{0} Nothing was removed.")]
    Stopped(#[source] Error),
}

impl From<Error> for RemovalHandoffError {
    fn from(error: Error) -> Self {
        match error {
            Error::Flow(crate::flow::FlowError::Io(error)) => Self::Output(error),
            other => Self::Stopped(other),
        }
    }
}

const MATCH_BROWSER_CODE: &str = "Approve in the browser only if the page shows this same code.";
const OPEN_BROWSER_PROMPT: &str = "Press Enter to open your browser...";
const LOOPBACK_LINK_HINT: &str =
    "Open it on this computer. On another device, press Ctrl-C and add `--paste`.";
const PASTE_HINT: &str = "If the page shows an error instead of a completion code, this command still waits: press Ctrl-C here to stop it, then run it again.";
const PASTE_PROMPT: &str = "Paste the completion code from the confirmed browser page: ";

struct BrowserHandoff {
    no_browser: bool,
    ask_before_opening: bool,
    explain_loopback: bool,
    /// The sign-in adds this computer to the account, and doesn't only confirm a change.
    joins: bool,
}

impl Handoff {
    pub fn new(paste: bool) -> Result<Self, Error> {
        if paste || headless() {
            Ok(Self { listener: None })
        } else {
            Self::loopback()
        }
    }

    pub fn loopback() -> Result<Self, Error> {
        Ok(Self {
            listener: Some(Loopback::bind()?),
        })
    }
    pub fn fields(&self, body: &mut Value) {
        body["handoff_mode"] = json!(if self.listener.is_some() {
            "loopback"
        } else {
            "paste"
        });
        if let Some(l) = &self.listener {
            body["loopback_port"] = json!(l.port);
            body["handoff_secret"] = json!(l.secret);
        }
    }

    /// The fields for a sign-in that adds this computer. Its listener understands that the
    /// person ended the sign-in in the browser. An account service that doesn't know the last
    /// member refuses the start.
    pub fn sign_in_fields(&self, body: &mut Value) {
        self.fields(body);
        if self.listener.is_some() {
            body["accepts_decline"] = json!(true);
        }
    }

    pub async fn receive(
        self,
        client: &AccountClient,
        start: &Start,
        no_browser: bool,
    ) -> Result<Zeroizing<String>, Error> {
        self.receive_with(
            client,
            start,
            BrowserHandoff {
                no_browser,
                ask_before_opening: true,
                explain_loopback: false,
                joins: false,
            },
            Instant::now,
            |label, _| Ok(crate::flow::prompt_secret(label)?),
        )
        .await
        .map(|hand_back| hand_back.code)
    }

    /// Login treats a blank completion code as stopping this sign-in. `receive` serves the
    /// confirmation of a relay disconnect, and of a removal at an account service that
    /// doesn't offer the one-step removal yet.
    /// `ask_before_opening` is false when the person has just chosen
    /// to open the browser on this computer, so they are not asked to press Enter for
    /// the same decision a second time; the codes are still printed first.
    pub async fn receive_login(
        self,
        client: &AccountClient,
        start: &Start,
        no_browser: bool,
        ask_before_opening: bool,
    ) -> Result<HandBack, Error> {
        self.receive_with(
            client,
            start,
            BrowserHandoff {
                no_browser,
                ask_before_opening,
                explain_loopback: crate::login_choice::interactive(false),
                joins: true,
            },
            Instant::now,
            |label, deadline| {
                read_completion_code(
                    deadline,
                    Instant::now,
                    || crate::flow::prompt_secret(label),
                    |hint| {
                        println!("{hint}");
                        Ok(())
                    },
                )
            },
        )
        .await
    }

    /// Receives the answer to an attestation-only removal sign-in.
    pub async fn receive_removal<'a>(
        self,
        client: &AccountClient,
        start: &'a Start,
        no_browser: bool,
    ) -> Result<RemovalHandback<'a>, RemovalHandoffError> {
        let url = validate_start(client, start, self.listener.is_none())?;
        let deadline = Instant::now() + longest_sign_in();
        removal_output(format_args!(
            "\n  Your code: {}\n",
            start.comparison_phrase.as_str()
        ))?;
        if let Some(code) = &start.paste_user_code {
            removal_output(format_args!("  Terminal user code: {}\n", code.as_str()))?;
        }
        removal_output(format_args!("\n{MATCH_BROWSER_CODE}\n"))?;
        if !no_browser && crate::login_choice::interactive(false) {
            crate::flow::prompt(OPEN_BROWSER_PROMPT).map_err(Error::from)?;
        }
        still_open(deadline, Instant::now())?;
        if no_browser || !crate::flow::start_browser(&url).opened() {
            removal_output(format_args!("Open this page in a browser: {url}\n"))?;
        }

        let code = if let Some(listener) = self.listener {
            removal_output(format_args!("Waiting for you to approve in the browser.\n"))?;
            let left = still_open(deadline, Instant::now())?;
            let code = listener
                .wait_removal(&start.flow_id, left)
                .await?
                .ok_or(RemovalHandoffError::Declined)?;
            Zeroizing::new(code)
        } else {
            removal_output(format_args!("{PASTE_HINT}\n"))?;
            let code = read_completion_code(
                deadline,
                Instant::now,
                || crate::flow::prompt_secret(PASTE_PROMPT),
                |hint| removal_output(format_args!("{hint}\n")),
            )?;
            still_open(deadline, Instant::now())?;
            code
        };
        Ok(RemovalHandback { start, code })
    }

    /// `receive` with its clock and the reading of the pasted code supplied by the caller,
    /// so a test can let the time pass without waiting for it.
    async fn receive_with(
        self,
        client: &AccountClient,
        start: &Start,
        browser: BrowserHandoff,
        now: impl Fn() -> Instant,
        read_code: impl FnOnce(&str, Instant) -> Result<Zeroizing<String>, Error>,
    ) -> Result<HandBack, Error> {
        let url = validate_start(client, start, self.listener.is_none())?;
        let deadline = now() + longest_sign_in();
        // The approval page asks the person to confirm only if it shows the same code
        // as this terminal, so the code must be on screen BEFORE the browser takes the
        // focus. Opening the browser at once hid it behind the new window.
        println!();
        println!("  Your code: {}", start.comparison_phrase.as_str());
        if let Some(code) = &start.paste_user_code {
            println!("  Terminal user code: {}", code.as_str());
        }
        println!();
        println!("{MATCH_BROWSER_CODE}");
        // A question that goes to a file would take whatever the person types next.
        if !browser.no_browser
            && browser.ask_before_opening
            && crate::login_choice::interactive(false)
        {
            crate::flow::prompt(OPEN_BROWSER_PROMPT)?;
        }
        // The person can take any time to press Enter. A page that has ended isn't opened.
        still_open(deadline, now())?;
        // The browser gets only the one-time address of the listener as an argument.
        let mut address = None;
        let opening = if browser.no_browser {
            crate::browser::Opening::settled(false)
        } else {
            let page = match &self.listener {
                Some(listener) if browser.joins => address
                    .insert(OneTimeAddress::new(url.clone(), now())?)
                    .url(listener.port)?,
                _ => url.clone(),
            };
            crate::flow::start_browser(&page)
        };
        let show_link = || println!("Open this page in a browser: {url}");
        if let Some(listener) = self.listener {
            let left = still_open(deadline, now())?;
            if !browser.joins {
                return opening
                    .during(show_link, async {
                        println!("Waiting for you to approve in the browser. If the page says that the sign-in failed or was cancelled, this command still waits: press Ctrl-C here to stop it, then run it again.");
                        listener
                            .wait(&start.flow_id, left)
                            .await
                            .map(|code| HandBack::unproven(Zeroizing::new(code)))
                    })
                    .await;
            }
            // Once the real address is shown, the person can open it himself. Then nobody knows
            // which way the result came, so it needs a question.
            let link_shown = Cell::new(false);
            let hand_back = opening
                .during(|| {
                    link_shown.set(true);
                    show_link();
                    if browser.explain_loopback {
                        println!("{LOOPBACK_LINK_HINT}");
                    }
                }, async {
                    println!("Waiting for you to approve in the browser. If the page says that the sign-in failed, this command still waits: press Ctrl-C here to stop it, then run it again.");
                    Self::wait_for_sign_in(client, listener, start, left, address).await
                })
                .await?;
            Ok(if link_shown.get() {
                HandBack::unproven(hand_back.code)
            } else {
                hand_back
            })
        } else {
            if !opening.opened() {
                show_link();
            }
            println!("{PASTE_HINT}");
            let code = read_code(PASTE_PROMPT, deadline)?;
            raw_secret(&code)?;
            still_open(deadline, now())?;
            Ok(HandBack::unproven(code))
        }
    }

    /// Hands the validated browser URL and comparison phrase to a noninteractive
    /// caller. This path can only take the loopback redirect, never pasted input.
    /// `show_link` also gets the one-time address if the caller opens the browser with it.
    pub async fn receive_loopback(
        self,
        client: &AccountClient,
        start: &Start,
        one_time: bool,
        show_link: impl FnOnce(&reqwest::Url, Option<&reqwest::Url>, &str) -> Result<(), Error>,
    ) -> Result<HandBack, Error> {
        self.receive_loopback_with(client, start, one_time, show_link, Instant::now)
            .await
    }

    async fn receive_loopback_with(
        self,
        client: &AccountClient,
        start: &Start,
        one_time: bool,
        show_link: impl FnOnce(&reqwest::Url, Option<&reqwest::Url>, &str) -> Result<(), Error>,
        now: impl Fn() -> Instant,
    ) -> Result<HandBack, Error> {
        let listener = self.listener.ok_or(Error::Invalid)?;
        let url = validate_start(client, start, false)?;
        let deadline = now() + longest_sign_in();
        let mut address = one_time
            .then(|| OneTimeAddress::new(url.clone(), now()))
            .transpose()?;
        let open = address
            .as_ref()
            .map(|address| address.url(listener.port))
            .transpose()?;
        show_link(&url, open.as_ref(), &start.comparison_phrase)?;
        if let Some(address) = &mut address {
            address.handed_out(now());
        }
        // A reader that takes its time to accept the link uses up the time of the sign-in.
        let left = still_open(deadline, now())?;
        Self::wait_for_sign_in(client, listener, start, left, address).await
    }

    async fn wait_for_sign_in(
        client: &AccountClient,
        listener: Loopback,
        start: &Start,
        limit: Duration,
        address: Option<OneTimeAddress>,
    ) -> Result<HandBack, Error> {
        let pages = SignInPages {
            address,
            signed_in: client.url("/signed-in")?,
            stopped: client.url("/sign-in-stopped")?,
        };
        let (code, opened_once) = listener.wait_sign_in(&start.flow_id, limit, pages).await?;
        Ok(HandBack { code, opened_once })
    }
}

fn removal_output(args: std::fmt::Arguments<'_>) -> Result<(), RemovalHandoffError> {
    let text = Zeroizing::new(args.to_string());
    cortexkit_cli_output::write_all(text.as_bytes()).map_err(RemovalHandoffError::Output)
}

fn read_completion_code<E: From<Error>>(
    deadline: Instant,
    now: impl Fn() -> Instant,
    mut read: impl FnMut() -> Result<Zeroizing<String>, crate::flow::FlowError>,
    mut retry: impl FnMut(&str) -> Result<(), E>,
) -> Result<Zeroizing<String>, E> {
    use crate::flow::FlowError;
    loop {
        match read() {
            Ok(code) if code.is_empty() => {
                return Err(Error::from(FlowError::NoCompletionCode).into())
            }
            Ok(code) if raw_secret(&code).is_ok() => return Ok(code),
            Ok(_) | Err(FlowError::InvalidInputEncoding) => {}
            Err(error) => return Err(Error::from(error).into()),
        }
        still_open(deadline, now())?;
        retry("Paste the full completion code, or press Enter to stop.")?;
    }
}

/// What is left of a sign-in that ends at `deadline`. A change of this computer's clock while
/// the person signs in doesn't matter here.
fn still_open(deadline: Instant, now: Instant) -> Result<Duration, Error> {
    match deadline.saturating_duration_since(now) {
        Duration::ZERO => Err(Error::Timeout),
        left => Ok(left),
    }
}

pub fn validate_start(
    client: &AccountClient,
    start: &Start,
    paste: bool,
) -> Result<reqwest::Url, Error> {
    ulid(&start.flow_id)?;
    raw_secret(&start.open_token)?;
    let url = reqwest::Url::parse(&start.approval_url).map_err(|_| Error::Invalid)?;
    let pairs = url.query_pairs().collect::<Vec<_>>();
    if !client.shares_origin(&url)
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || url.path() != "/v1/machine/enroll"
        || pairs.len() != 2
        || pairs
            .iter()
            .filter(|(k, v)| k == "flow_id" && v == &start.flow_id)
            .count()
            != 1
        || pairs
            .iter()
            .filter(|(k, v)| k == "open_token" && v == start.open_token.as_str())
            .count()
            != 1
    {
        return Err(Error::Invalid);
    }
    if start.comparison_phrase.len() != 14
        || !start.comparison_phrase.bytes().enumerate().all(|(i, b)| {
            if i == 4 || i == 9 {
                b == b'-'
            } else {
                b.is_ascii_hexdigit() && !b.is_ascii_uppercase()
            }
        })
    {
        return Err(Error::Invalid);
    }
    if paste != start.paste_user_code.is_some() {
        return Err(Error::Invalid);
    }
    if let Some(code) = &start.paste_user_code {
        if code.len() != 9
            || !code.bytes().enumerate().all(|(i, b)| {
                if i == 4 {
                    b == b'-'
                } else {
                    b"0123456789ABCDEFGHJKMNPQRSTVWXYZ".contains(&b)
                }
            })
        {
            return Err(Error::Invalid);
        }
    }
    Ok(url)
}

pub fn headless() -> bool {
    cfg!(target_os = "linux")
        && std::env::var_os("DISPLAY")
            .filter(|s| !s.is_empty())
            .is_none()
        && std::env::var_os("WAYLAND_DISPLAY")
            .filter(|s| !s.is_empty())
            .is_none()
}
pub fn now_ms() -> u64 {
    // A test that compares with a fixed date sets the clock of the program that it runs.
    #[cfg(feature = "test-seam")]
    if let Some(ms) = std::env::var("CK_ACCOUNT_TEST_NOW_MS")
        .ok()
        .and_then(|ms| ms.parse().ok())
    {
        return ms;
    }
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

pub fn random_secret() -> String {
    let mut b = [0; 32];
    OsRng.fill_bytes(&mut b);
    URL_SAFE_NO_PAD.encode(b)
}
pub fn request_id() -> String {
    let mut b = [0; 16];
    OsRng.fill_bytes(&mut b);
    b[..6].copy_from_slice(&now_ms().to_be_bytes()[2..]);
    let mut n = u128::from_be_bytes(b);
    let mut out = [b'0'; 26];
    for c in out.iter_mut().rev() {
        *c = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ"[(n & 31) as usize];
        n >>= 5;
    }
    String::from_utf8(out.to_vec()).expect("ASCII ULID")
}
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
pub fn unhex(text: &str, len: usize) -> Result<Vec<u8>, Error> {
    if text.len() != len * 2
        || !text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(Error::Invalid);
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).map_err(|_| Error::Invalid))
        .collect()
}
pub fn hash(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}
pub fn fingerprint(public: &str) -> Result<String, Error> {
    Ok(hash(&unhex(public, 32)?))
}
pub fn raw_secret(text: &str) -> Result<[u8; 32], Error> {
    let bytes = URL_SAFE_NO_PAD.decode(text).map_err(|_| Error::Invalid)?;
    if URL_SAFE_NO_PAD.encode(&bytes) != text {
        return Err(Error::Invalid);
    }
    bytes.try_into().map_err(|_| Error::Invalid)
}
pub fn ulid(text: &str) -> Result<(), Error> {
    if text.len() != 26
        || !(b'0'..=b'7').contains(&text.as_bytes()[0])
        || !text
            .bytes()
            .all(|b| b"0123456789ABCDEFGHJKMNPQRSTVWXYZ".contains(&b))
    {
        return Err(Error::Invalid);
    }
    Ok(())
}
pub fn label_hash(label: &str) -> Result<String, Error> {
    if label.is_empty()
        || label.len() > 64
        || label
            .chars()
            .any(|c| crate::display::unsafe_character(c) || c == '|')
    {
        return Err(Error::Invalid);
    }
    Ok(hash(label.as_bytes()))
}
pub(crate) fn text<'a>(v: &'a Value, key: &str) -> Result<&'a str, Error> {
    v[key].as_str().ok_or(Error::Invalid)
}
pub fn jwt_claims(jwt: &str) -> Result<Value, Error> {
    decode_jwt::<UniqueJson>(jwt).map(|claims| claims.0)
}

fn decode_jwt<T: serde::de::DeserializeOwned>(jwt: &str) -> Result<T, Error> {
    let mut parts = jwt.split('.');
    let (Some(header), Some(payload), Some(signature), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(Error::Invalid);
    };
    if header.is_empty() || signature.is_empty() {
        return Err(Error::Invalid);
    }
    decode_json(payload)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EnrollmentClaims {
    pub account: String,
    pub jti: String,
    pub purpose: String,
    pub flow: String,
    pub key_fingerprint: String,
    pub label_hash: String,
    pub replaces: Option<String>,
    #[serde(rename = "iss")]
    _issuer: Option<String>,
    #[serde(rename = "aud")]
    _audience: Option<String>,
    #[serde(rename = "iat")]
    _issued_at: Option<u64>,
    #[serde(rename = "exp")]
    _expires_at: Option<u64>,
}

pub(crate) fn enrollment_claims(jwt: &str) -> Result<EnrollmentClaims, Error> {
    decode_jwt(jwt)
}

pub(crate) fn decode_json<T: serde::de::DeserializeOwned>(s: &str) -> Result<T, Error> {
    if s.len() > 16384 {
        return Err(Error::Invalid);
    }
    let bytes = Zeroizing::new(URL_SAFE_NO_PAD.decode(s).map_err(|_| Error::Invalid)?);
    serde_json::from_slice(&bytes).map_err(|_| Error::Invalid)
}

pub(crate) fn decode_unique_payload<T: serde::de::DeserializeOwned>(s: &str) -> Result<T, Error> {
    let unique: UniqueJson = decode_json(s)?;
    serde_json::from_value(unique.0).map_err(|_| Error::Invalid)
}
fn challenge_payload<T: serde::de::DeserializeOwned>(challenge: &str) -> Result<T, Error> {
    let (payload, mac) = challenge.split_once('.').ok_or(Error::Invalid)?;
    raw_secret(mac)?;
    decode_json(payload)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CompletionPayload {
    account: String,
    purpose: String,
    flow_id: String,
    key_fingerprint: String,
    completion_code_hash: String,
    signed_in_as: crate::machine_identity::IdentityFields,
    // The issuer checks its seal, nonce and times. The CLI only uses the fields
    // reconstructed into the locally signed transcript and shown for confirmation.
    #[serde(rename = "v")]
    _version: Option<u64>,
    #[serde(rename = "kid")]
    _kid: Option<String>,
    #[serde(rename = "nonce")]
    _nonce: Option<String>,
    #[serde(rename = "issued_at_ms")]
    _issued_at_ms: Option<u64>,
    #[serde(rename = "expires_at_ms")]
    _expires_at_ms: Option<u64>,
}
fn transcript(domain: &str, fields: &[&str]) -> Result<String, Error> {
    Ok(format!(
        "{domain}|v1|account.cortexkit.io|{}",
        fields.join("|")
    ))
}
pub fn complete_transcript(
    flow: &str,
    public: &str,
    code: &str,
    challenge: &str,
) -> Result<String, Error> {
    ulid(flow)?;
    let p: CompletionPayload = challenge_payload(challenge).map_err(|_| Error::InvalidIdentity)?;
    let identity = Identity::from_fields(p.account, p.signed_in_as)?;
    let fp = fingerprint(public)?;
    let code_hash = hash(&raw_secret(code)?);
    if p.purpose != "machine_complete"
        || p.flow_id != flow
        || p.key_fingerprint != fp
        || p.completion_code_hash != code_hash
    {
        return Err(Error::Invalid);
    }
    transcript(
        "cortexkit-machine-complete",
        &[&identity.account, flow, &fp, &code_hash, challenge],
    )
}
pub fn completion_identity(challenge: &str) -> Result<Identity, Error> {
    let p: CompletionPayload = challenge_payload(challenge).map_err(|_| Error::InvalidIdentity)?;
    Identity::from_fields(p.account, p.signed_in_as)
}
pub fn enroll_transcript(
    account: &str,
    public: &str,
    jti: &str,
    replaces: Option<&str>,
    label: &str,
) -> Result<String, Error> {
    ulid(account)?;
    ulid(jti)?;
    unhex(public, 32)?;
    if let Some(id) = replaces {
        ulid(id)?;
    }
    transcript(
        "cortexkit-machine-enroll",
        &[
            account,
            public,
            jti,
            replaces.unwrap_or("-"),
            &label_hash(label)?,
        ],
    )
}
pub fn recover_transcript(tuple: &Value, challenge: &str) -> Result<String, Error> {
    let account = text(tuple, "account")?;
    ulid(account)?;
    let fp = text(tuple, "key_fingerprint")?;
    unhex(fp, 32)?;
    let jti = text(tuple, "jti")?;
    ulid(jti)?;
    let label = text(tuple, "label_hash")?;
    unhex(label, 32)?;
    let replaces = if tuple["replaces"].is_null() {
        "-"
    } else {
        let r = text(tuple, "replaces")?;
        ulid(r)?;
        r
    };
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct RecoveryPayload {
        purpose: String,
        account: String,
        key_fingerprint: String,
        jti: String,
        replaces: Option<String>,
        label_hash: String,
        #[serde(rename = "v")]
        _version: Option<u64>,
        #[serde(rename = "kid")]
        _kid: Option<String>,
        #[serde(rename = "nonce")]
        _nonce: Option<String>,
        #[serde(rename = "issued_at_ms")]
        _issued_at_ms: Option<u64>,
        #[serde(rename = "expires_at_ms")]
        _expires_at_ms: Option<u64>,
    }
    let p: RecoveryPayload = challenge_payload(challenge)?;
    if p.purpose != "machine_recover"
        || p.account != account
        || p.key_fingerprint != fp
        || p.jti != jti
        || p.replaces.as_deref() != tuple["replaces"].as_str()
        || p.label_hash != label
    {
        return Err(Error::Invalid);
    }
    transcript(
        "cortexkit-machine-recover",
        &[account, fp, jti, replaces, label, challenge],
    )
}

#[derive(Deserialize)]
// The service owns the sealed metadata besides the transcript bindings. Its
// documented extensions may grow, but even ignored members must be unique.
struct WorkerPayload {
    purpose: String,
    account: String,
    key_id: String,
    aud: Option<String>,
    source: Option<String>,
    request_id: Option<String>,
}

fn worker_payload(challenge: &str) -> Result<WorkerPayload, Error> {
    let unique: UniqueJson = challenge_payload(challenge)?;
    serde_json::from_value(unique.0).map_err(|_| Error::Invalid)
}
pub fn worker_transcript(
    account: &str,
    id: &str,
    challenge: &str,
    aud: &str,
) -> Result<String, Error> {
    ulid(account)?;
    ulid(id)?;
    if ![ACCOUNT_AUD, RELAY_AUD].contains(&aud) {
        return Err(Error::Invalid);
    }
    // Only the challenge identifier and the fields this client itself signs over are
    // read here; the sealed payload's other members are the issuer's business, so this
    // check does not move when the server adds one beside them.
    let p = worker_payload(challenge)?;
    if p.purpose != "worker_token"
        || p.account != account
        || p.key_id != id
        || p.aud.as_deref() != Some(aud)
    {
        return Err(Error::Invalid);
    }
    transcript("cortexkit-device-auth", &[account, id, challenge, aud])
}
pub fn permit_transcript(
    account: &str,
    id: &str,
    source: &str,
    request: &str,
    challenge: &str,
) -> Result<String, Error> {
    ulid(account)?;
    ulid(id)?;
    ulid(request)?;
    let source = Source::parse(source).ok_or(Error::Invalid)?.as_str();
    let p = worker_payload(challenge)?;
    if p.purpose != "relay_credential_mint"
        || p.account != account
        || p.key_id != id
        || p.source.as_deref() != Some(source)
        || p.request_id.as_deref() != Some(request)
    {
        return Err(Error::Invalid);
    }
    transcript(
        "cortexkit-relay-credential-mint",
        &[account, id, source, request, challenge],
    )
}

pub async fn start_step_up(
    client: &AccountClient,
    human: &str,
    public: &str,
    target: &Value,
    handoff: &Handoff,
    method: crate::flow::LoginMethod,
) -> Result<Start, Error> {
    unhex(public, 32)?;
    ulid(text(target, "account")?)?;
    if target["source"] != Source::Github.as_str()
        || target["installation_id"]
            .as_u64()
            .filter(|n| *n > 0 && *n <= 9_007_199_254_740_991)
            .is_none()
        || target["binding_gen"]
            .as_u64()
            .filter(|n| *n > 0 && *n <= 9_007_199_254_740_991)
            .is_none()
    {
        return Err(Error::Invalid);
    }
    let mut body = json!({"method":method.as_str(),"ed25519_pubkey_hex":public,"operation":"relay_installation_unbind","target":target,"mutation_body":{}});
    handoff.fields(&mut body);
    post(client, "/v1/machine/step-up/start", &body, Some(human)).await
}

pub async fn redeem_unbind(
    client: &AccountClient,
    installation_id: u64,
    human: &str,
    completed: &Completed,
) -> Result<(), Error> {
    let result = client
        .machine_request::<Value>(
            Method::DELETE,
            &format!("/v1/relay/github/installations/{installation_id}"),
            None,
            Some(human),
            Some(&completed.attestation),
        )
        .await;
    match result {
        Ok(_) => Ok(()),
        Err(ClientError::Api {
            status: reqwest::StatusCode::CONFLICT,
            code,
            ..
        }) if code == "revocation_fence" => Err(Error::InstallationChanged),
        Err(e) => Err(e.into()),
    }
}

#[cfg(test)]
mod settling_tests {
    use super::*;

    #[test]
    fn a_person_waits_seconds_at_first_and_a_long_wait_asks_seldom() {
        let mut settling = Settling::default();
        let waits: Vec<_> = (0..12).map(|_| settling.seconds(None)).collect();
        assert_eq!(waits[0], 5);
        assert!(waits.is_sorted());
        assert!(waits[..5].iter().sum::<u64>() <= 60);
        assert_eq!(waits[9..], [crate::devices::ERROR_POLL_SECONDS; 3]);

        let quiet = Quiet {
            deadline: Instant::now(),
            approved: Cell::new(true),
        };
        let first = Settling::default().seconds(Some(&quiet));
        assert_eq!(first, crate::devices::ERROR_POLL_SECONDS);
    }
}

#[cfg(test)]
mod system_name_tests {
    use super::*;

    #[test]
    fn pretty_hostname_reads_systemd_quoting() {
        assert_eq!(
            pretty_hostname("PRETTY_HOSTNAME=\"Example's \\\"Work\\\" laptop\"\nCHASSIS=laptop\n")
                .as_deref(),
            Some("Example's \"Work\" laptop")
        );
        assert_eq!(
            pretty_hostname("PRETTY_HOSTNAME='Studio'").as_deref(),
            Some("Studio")
        );
        assert_eq!(
            pretty_hostname("PRETTY_HOSTNAME=Bare\n").as_deref(),
            Some("Bare")
        );
        assert_eq!(pretty_hostname("PRETTY_HOSTNAME=\"\"\n"), None);
        assert_eq!(pretty_hostname("CHASSIS=laptop\n"), None);
    }

    #[test]
    fn a_hostname_loses_its_domain_but_an_address_stays_whole() {
        for (hostname, name) in [
            ("web-1.us-central1-a.example.internal", "web-1"),
            ("studio.local", "studio"),
            ("7studio.local", "7studio"),
            ("studio", "studio"),
            ("192.0.2.7", "192.0.2.7"),
            (".local", ".local"),
        ] {
            assert_eq!(without_domain(hostname.into()), name);
        }
    }

    #[test]
    fn names_are_normalized_before_they_are_trimmed_and_measured() {
        for (reported, name) in [
            ("  Rene\u{301} Mac ", "Ren\u{e9} Mac"),
            // These Hindi and Bengali letters have a single character each, but Form C
            // always writes them as a letter and a dot.
            ("\u{958}\u{932}\u{92e}", "\u{915}\u{93c}\u{932}\u{92e}"),
            (
                "\u{9ac}\u{9be}\u{9dc}\u{9bf}",
                "\u{9ac}\u{9be}\u{9a1}\u{9bc}\u{9bf}",
            ),
        ] {
            assert_eq!(usable_name(reported).as_deref(), Some(name));
            assert_eq!(nfc_name(name), name);
        }
        let reported = "e\u{301}".repeat(30);
        assert!(label_hash(&reported).is_err(), "90 bytes as reported");
        let name = usable_name(&reported).unwrap();
        assert_eq!(name.len(), 60);
        assert!(label_hash(&name).is_ok());
        assert_eq!(usable_name("  "), None);
    }

    #[test]
    fn this_computer_reports_a_usable_name() {
        let name = system_name().expect("every supported system names itself");
        assert_eq!(name, name.trim());
        assert!(!name.is_empty());
    }
}

#[cfg(test)]
mod computer_name_tests {
    use super::*;
    use std::fs;
    #[cfg(unix)]
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    fn fixture_machine() -> Machine {
        Machine {
            account: "01ARZ3NDEKTSV4RRFFQ69G5FAV".into(),
            key_id: None,
            public_key_hex: "00".repeat(32),
            label: "enrollment label".into(),
            vault_key_id: None,
            enrollment_jti: None,
            signin_method: None,
        }
    }

    fn write_raw(path: &Path, bytes: &[u8]) {
        write_secret_atomic(path, bytes).unwrap();
    }

    #[test]
    fn saved_name_roundtrips_owner_only_without_touching_machine_json() {
        let root = crate::test_support::private_tempdir();
        let root = root.path().canonicalize().unwrap();
        let dir = root.join("state");
        fs::create_dir(&dir).unwrap();
        let machine_path = dir.join("machine.json");
        let name_path = dir.join("computer-name.json");
        fixture_machine().save(&machine_path).unwrap();
        let machine_before = fs::read(&machine_path).unwrap();

        assert_eq!(load_computer_name_from(&name_path), None);
        save_computer_name_to(&name_path, "Büro Mac").unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&fs::read(&name_path).unwrap()).unwrap(),
            serde_json::json!({"name": "Büro Mac"})
        );
        #[cfg(unix)]
        assert_eq!(fs::metadata(&name_path).unwrap().mode() & 0o777, 0o600);
        #[cfg(windows)]
        subc_os::windows_acl::test_support::assert_owner_only(&name_path, false, true);

        // Replacing a wider-permission leftover still ends owner-only.
        #[cfg(unix)]
        fs::set_permissions(&name_path, fs::Permissions::from_mode(0o644)).unwrap();
        save_computer_name_to(&name_path, "Studio PC").unwrap();
        assert_eq!(
            load_computer_name_from(&name_path).as_deref(),
            Some("Studio PC")
        );
        #[cfg(unix)]
        assert_eq!(fs::metadata(&name_path).unwrap().mode() & 0o777, 0o600);
        assert_eq!(fs::read(&machine_path).unwrap(), machine_before);
    }

    #[test]
    fn save_refuses_names_the_account_refuses() {
        let root = crate::test_support::private_tempdir();
        let name_path = root
            .path()
            .canonicalize()
            .unwrap()
            .join("computer-name.json");
        let long_ascii = "x".repeat(65);
        let long_multi = "é".repeat(33);
        for bad in ["", "has|pipe", "line\nbreak", &long_ascii, &long_multi] {
            assert!(save_computer_name_to(&name_path, bad).is_err(), "{bad:?}");
            assert!(!name_path.exists());
        }
    }

    #[test]
    fn malformed_overlong_and_oversized_files_count_as_none() {
        let root = crate::test_support::private_tempdir();
        let name_path = root
            .path()
            .canonicalize()
            .unwrap()
            .join("computer-name.json");
        // write_secret_atomic appends a newline, so MAX_STATE_BYTES - 1 bytes lands on the cap.
        let mut padded = serde_json::to_vec(&serde_json::json!({"name": "Studio"})).unwrap();
        padded.resize(MAX_STATE_BYTES - 1, b' ');
        write_raw(&name_path, &padded);
        assert_eq!(
            load_computer_name_from(&name_path).as_deref(),
            Some("Studio")
        );

        let mut over_cap = padded.clone();
        over_cap.push(b' ');
        let many_cases: Vec<Vec<u8>> = vec![
            b"".to_vec(),
            b"{not json".to_vec(),
            b"null".to_vec(),
            b"[\"Studio\"]".to_vec(),
            br#"{"label":"Studio"}"#.to_vec(),
            br#"{"name":"Studio","extra":1}"#.to_vec(),
            br#"{"name":7}"#.to_vec(),
            br#"{"name":"A","name":"B"}"#.to_vec(),
            br#"{"name":""}"#.to_vec(),
            br#"{"name":"a|b"}"#.to_vec(),
            b"{\"name\":\"\xff\"}".to_vec(),
            serde_json::to_vec(&serde_json::json!({"name": "x".repeat(65)})).unwrap(),
            serde_json::to_vec(&serde_json::json!({"name": "é".repeat(33)})).unwrap(),
            over_cap,
        ];
        for bytes in many_cases {
            write_raw(&name_path, &bytes);
            assert_eq!(
                load_computer_name_from(&name_path),
                None,
                "case len {}",
                bytes.len()
            );
        }

        // A directory in place of the file counts as none too.
        fs::remove_file(&name_path).unwrap();
        fs::create_dir(&name_path).unwrap();
        assert_eq!(load_computer_name_from(&name_path), None);
    }

    #[cfg(unix)]
    #[test]
    fn files_readable_by_others_symlinks_and_fifos_count_as_none() {
        use std::os::unix::fs::symlink;

        let root = crate::test_support::private_tempdir();
        let root = root.path().canonicalize().unwrap();
        let name_path = root.join("computer-name.json");
        write_raw(&name_path, br#"{"name":"Studio"}"#);
        for mode in [0o640, 0o604, 0o644, 0o666] {
            fs::set_permissions(&name_path, fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(load_computer_name_from(&name_path), None, "mode {mode:o}");
        }
        fs::set_permissions(&name_path, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            load_computer_name_from(&name_path).as_deref(),
            Some("Studio")
        );

        let target = root.join("target.json");
        write_raw(&target, br#"{"name":"Studio"}"#);
        fs::remove_file(&name_path).unwrap();
        symlink(&target, &name_path).unwrap();
        assert_eq!(load_computer_name_from(&name_path), None);

        fs::remove_file(&name_path).unwrap();
        crate::secret_file::test_helpers::fifo(&name_path);
        let loaded = crate::secret_file::test_helpers::promptly({
            let name_path = name_path.clone();
            move || load_computer_name_from(&name_path)
        });
        assert_eq!(loaded, None);
    }

    #[cfg(windows)]
    #[test]
    fn files_with_a_broad_dacl_count_as_none() {
        let root = crate::test_support::private_tempdir();
        let name_path = root
            .path()
            .canonicalize()
            .unwrap()
            .join("computer-name.json");
        save_computer_name_to(&name_path, "Studio").unwrap();
        subc_os::windows_acl::test_support::apply_sddl(&name_path, "D:P(A;;FA;;;WD)", false)
            .unwrap();
        assert_eq!(load_computer_name_from(&name_path), None);
    }

    const FLOW: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";

    /// A sign-in that ends in ten minutes, on a clock that the test moves.
    fn started(paste: bool) -> (AccountClient, Start, Handoff) {
        let token = URL_SAFE_NO_PAD.encode([1; 32]);
        let client = AccountClient::new("https://account.example").unwrap();
        let start = Start {
            flow_id: FLOW.into(),
            approval_url: Zeroizing::new(format!(
                "https://account.example/v1/machine/enroll?flow_id={FLOW}&open_token={token}"
            )),
            open_token: Zeroizing::new(token),
            comparison_phrase: Zeroizing::new("0123-4567-89ab".into()),
            paste_user_code: paste.then(|| Zeroizing::new("ABCD-EFGH".into())),
            expires_at_ms: now_ms() + 600_000,
        };
        let handoff = Handoff {
            listener: (!paste).then(|| Loopback::bind().unwrap()),
        };
        (client, start, handoff)
    }

    /// What `work` gives without any waiting, or `None` if it begins to wait.
    fn at_once<T>(work: impl std::future::Future<Output = T>) -> Option<T> {
        let mut context = std::task::Context::from_waker(std::task::Waker::noop());
        match std::future::Future::poll(std::pin::pin!(work), &mut context) {
            std::task::Poll::Ready(result) => Some(result),
            std::task::Poll::Pending => None,
        }
    }

    #[test]
    fn a_sign_in_that_ended_before_the_link_was_taken_is_not_waited_for() {
        let start_time = Instant::now();
        for (minutes, waits) in [(14, true), (16, false)] {
            let (client, start, handoff) = started(false);
            let passed = Cell::new(Duration::ZERO);
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let _inside = runtime.enter();
            let result = at_once(handoff.receive_loopback_with(
                &client,
                &start,
                false,
                |_, _, _| {
                    passed.set(Duration::from_secs(minutes * 60));
                    Ok(())
                },
                || start_time + passed.get(),
            ));
            assert_eq!(result.is_none(), waits, "{minutes} minutes");
            assert!(waits || matches!(result, Some(Err(Error::Timeout))));
        }
    }

    const MANUAL_BROWSER: BrowserHandoff = BrowserHandoff {
        no_browser: true,
        ask_before_opening: false,
        explain_loopback: false,
        joins: true,
    };

    /// The first look at the clock is when the sign-in starts, the second when the person has
    /// pressed Enter.
    #[test]
    fn a_page_that_ended_before_the_person_was_ready_is_not_opened() {
        let start_time = Instant::now();
        let looks = Cell::new(0);
        let (client, start, handoff) = started(false);
        let result = at_once(handoff.receive_with(
            &client,
            &start,
            MANUAL_BROWSER,
            || start_time + Duration::from_secs(960 * looks.replace(looks.get() + 1)),
            |_, _| panic!("nothing is pasted here"),
        ));
        assert!(matches!(result, Some(Err(Error::Timeout))));
        assert_eq!(looks.get(), 2, "it ended before the browser step");
    }

    /// By a clock that is ahead, the sign-in ends soon or ended long ago. The redirect of the
    /// browser is waited for all the same, for as long as the page can be used.
    #[test]
    fn a_clock_that_is_ahead_still_waits_for_the_browser() {
        let start_time = Instant::now();
        for (minutes, waits) in [(14, true), (16, false)] {
            for (json, ends_at_ms) in [
                (true, now_ms() - 3_600_000),
                (false, now_ms() - 3_600_000),
                (true, now_ms() + 60_000),
                (false, now_ms() + 60_000),
            ] {
                let (client, mut start, handoff) = started(false);
                start.expires_at_ms = ends_at_ms;
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                let _inside = runtime.enter();
                // The first look at the clock is when the sign-in starts.
                let looks = Cell::new(0);
                let now = || {
                    let passed = if looks.replace(looks.get() + 1) == 0 {
                        0
                    } else {
                        minutes * 60
                    };
                    start_time + Duration::from_secs(passed)
                };
                let result = if json {
                    at_once(handoff.receive_loopback_with(
                        &client,
                        &start,
                        false,
                        |_, _, _| Ok(()),
                        now,
                    ))
                } else {
                    at_once(
                        handoff.receive_with(&client, &start, MANUAL_BROWSER, now, |_, _| {
                            panic!("nothing is pasted here")
                        }),
                    )
                };
                assert_eq!(result.is_none(), waits, "{minutes} minutes, json {json}");
                assert!(waits || matches!(result, Some(Err(Error::Timeout))));
            }
        }
    }

    #[test]
    fn a_pasted_code_is_used_only_while_the_sign_in_is_open() {
        let start_time = Instant::now();
        let secret = URL_SAFE_NO_PAD.encode([2; 32]);
        // By a clock that is far ahead the sign-in is over at once. The code still works then.
        for (minutes, clock_ahead, used) in [
            (14, false, true),
            (16, false, false),
            (14, true, true),
            (16, true, false),
        ] {
            let (client, mut start, handoff) = started(true);
            if clock_ahead {
                start.expires_at_ms = now_ms() - 3_600_000;
            }
            let passed = Cell::new(Duration::ZERO);
            let result = at_once(handoff.receive_with(
                &client,
                &start,
                MANUAL_BROWSER,
                || start_time + passed.get(),
                |_, _| {
                    passed.set(Duration::from_secs(minutes * 60));
                    Ok(Zeroizing::new(secret.clone()))
                },
            ));
            match result.expect("nothing to wait for") {
                Ok(hand_back) => assert!(used && *hand_back.code == secret, "{minutes} minutes"),
                Err(error) => assert!(!used && matches!(error, Error::Timeout), "{error}"),
            }
        }
    }

    #[test]
    fn only_the_rest_of_the_sign_in_is_waited_for() {
        let now = Instant::now();
        let left = |passed| still_open(now + Duration::from_secs(900), now + passed);
        assert_eq!(
            left(Duration::from_secs(840)).unwrap(),
            Duration::from_secs(60)
        );
        assert!(matches!(
            left(Duration::from_secs(900)),
            Err(Error::Timeout)
        ));
    }
}
