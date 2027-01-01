//! The local Connected Devices steps a computer-pair sign-in needs: its public keys and
//! descriptive material, its two possession proofs for a challenge, taking over its
//! half of the registered request, checking that half until it is installed, and
//! dropping a join that was never handed over. On a computer whose account key works already,
//! `enroll` signs in Connected Devices alone. Renaming this computer uses the same
//! runner, but passes the name as an argument to `ck callosum rename`.
//!
//! Connected Devices keeps its keys in its own running service, so these run
//! `ck callosum join <step>` with JSON on stdin and stdout. Exit code 0 is success,
//! 3 is a refusal that saved nothing (retrying the same input cannot help), and 4 is
//! "not available right now" (not running, not ready, or the vault unavailable).
//! Other failures count as unavailable for joins and as command errors for rename.

use std::{
    cell::RefCell,
    collections::{hash_map::Entry, HashMap},
    future::Future,
    io::{IsTerminal, Write},
    process::{Command, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

use serde::{
    de::{Error as _, MapAccess, Visitor},
    Deserialize, Deserializer, Serialize,
};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::{
    client::{is_printable_code, UNKNOWN_REASON},
    deletion::{TerminalRefusal, ACCOUNT_DELETED, DELETION_PENDING},
    device_scalar::{decimal_value, validate_hex32},
    helper::Helper,
    helper_io::{run_bounded, run_checking_diagnostic, CheckedReply, RunError},
    machine::ulid,
    terminal_echo,
};

#[derive(Default)]
pub(crate) struct DeviceNames(HashMap<String, Option<String>>);

impl DeviceNames {
    /// Ask only if the account listed a link. The local list is optional and its errors stay quiet.
    pub(crate) fn read(has_links: bool) -> Self {
        if !has_links {
            return Self::default();
        }
        let timeout = Duration::from_secs(2);
        let deadline = Instant::now() + timeout;
        let read = || {
            let mut command = Helper::Ck.command().ok()?;
            command.args(["callosum", "devices", "list", "--json"]);
            let (status, stdout) = run_bounded(command, None, timeout, Some(deadline)).ok()?;
            status.success().then(|| Self::decode(&stdout)).flatten()
        };
        read().unwrap_or_default()
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        #[derive(Deserialize)]
        struct Reply {
            devices: Vec<Device>,
        }
        #[derive(Deserialize)]
        struct Device {
            public_key: Option<String>,
            name: Option<String>,
        }
        if bytes.trim_ascii_start().first() != Some(&b'{') {
            return None;
        }
        let reply: Reply = serde_json::from_slice(bytes).ok()?;
        let mut names = HashMap::new();
        for Device { public_key, name } in reply.devices {
            let Some(key) = public_key.filter(|key| validate_hex32("public_key", key).is_ok())
            else {
                continue;
            };
            match names.entry(key) {
                Entry::Vacant(slot) => {
                    slot.insert(name);
                }
                // Never choose between conflicting rows, even if a later row repeats a name.
                Entry::Occupied(mut slot) if slot.get() != &name => {
                    slot.insert(None);
                }
                Entry::Occupied(_) => {}
            }
        }
        Some(Self(names))
    }

    pub(crate) fn get(&self, device_id: &str) -> Option<&str> {
        self.0.get(device_id)?.as_deref()
    }
}

/// Why a Connected Devices step did not produce its result.
#[derive(Debug, thiserror::Error)]
pub enum StepError {
    #[error("{0}")]
    Terminal(#[source] TerminalRefusal),
    #[error("Connected Devices refused this step ({code}): {message}")]
    Refused {
        code: String,
        message: String,
        /// Connected Devices' own `detail`, unchecked. It is never shown.
        detail: Option<Value>,
    },
    #[error("Connected Devices is not available right now ({code}): {message}")]
    Unavailable {
        code: String,
        message: String,
        /// True only when the helper returned a structured reply and exited with status 4.
        helper_replied: bool,
    },
    #[error("Connected Devices couldn't run this step ({code}): {message}")]
    Failed { code: String, message: String },
    #[error("Connected Devices returned a reply this command cannot read")]
    Invalid,
}

impl StepError {
    /// Unknown reasons on exit 4 get startup advice. Deletion is not a startup problem,
    /// even if the helper names it in `detail.reason` rather than as its error code.
    /// `vault_unavailable` counts, too: this command has just used the vault, so it's
    /// Connected Devices that hasn't reached it yet, as after a restart of the vault.
    pub(crate) fn still_starting(&self) -> bool {
        matches!(self, Self::Unavailable { helper_replied: true, code, .. }
            if matches!(code.as_str(), "not_running" | "not_ready" | "vault_unavailable")
                || (!matches!(code.as_str(), ACCOUNT_DELETED | DELETION_PENDING)
                    && known_helper_reason(code).is_none()))
    }

    /// The request and the account that a refusal names, if it names them.
    pub(crate) fn names(&self) -> (Option<&str>, Option<&str>) {
        let member = |name: &str| match self {
            Self::Refused {
                detail: Some(detail),
                ..
            } => detail.get(name)?.as_str(),
            _ => None,
        };
        (member("enrollment_id"), member("account_id"))
    }
}

/// This computer's Connected Devices keys and what the account binds about them.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Material {
    pub x25519_pubkey_hex: String,
    pub ed25519_pubkey_hex: String,
    pub platform: String,
    #[serde(default)]
    pub push_seal_pubkey_hex: Option<String>,
    #[serde(default)]
    pub capabilities: Option<Vec<String>>,
    /// The rendezvous origin this computer's Connected Devices uses. The pair registers
    /// there, so both halves of the request live on the service its device half
    /// later collects from.
    pub rendezvous_url: String,
}

/// Where Connected Devices' half of a pair stands. Each `join status` call checks once,
/// and collects and installs the credential when the pair has been approved.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct JoinStatus {
    pub state: String,
    #[serde(default)]
    pub enrollment_id: Option<String>,
    #[serde(default)]
    pub account: Option<String>,
}

/// Only callers waiting for Connected Devices itself opt in. Older callers reject
/// additional fields on plain `join status`, which can also collect an approval.
fn dated_status(bytes: &[u8]) -> Result<(JoinStatus, Option<String>), StepError> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Reply {
        state: String,
        enrollment_id: Option<String>,
        account: Option<String>,
        activate_after_ms: Option<String>,
    }
    if bytes.trim_ascii_start().first() != Some(&b'{') {
        return Err(StepError::Invalid);
    }
    let reply: Reply = serde_json::from_slice(bytes).map_err(|_| StepError::Invalid)?;
    if let Some(date) = &reply.activate_after_ms {
        if reply.state != "pending"
            || !reply
                .enrollment_id
                .as_deref()
                .is_some_and(|id| ulid(id).is_ok())
            || decimal_value("activate_after_ms", date).is_err()
        {
            return Err(StepError::Invalid);
        }
    }
    Ok((
        JoinStatus {
            state: reply.state,
            enrollment_id: reply.enrollment_id,
            account: reply.account,
        },
        reply.activate_after_ms,
    ))
}

/// The challenge fields Connected Devices signs over, plus the vault key and the one
/// name; it rebuilds the lines itself and never signs bytes it is handed. It reads the
/// vault key named by `machine_key_id` itself and refuses a different key here.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct ProofRequest {
    pub account: String,
    pub flow_id: String,
    pub challenge_id: String,
    pub nonce: String,
    pub expires_at_ms: String,
    pub server_eph_x25519_pubkey: String,
    pub pair_approval_fingerprint: String,
    pub metadata_sha256: String,
    pub machine_key_id: String,
    pub machine_ed25519_pubkey_hex: String,
    pub name: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Proofs {
    pub device_ed25519_sig_hex: String,
    pub device_x25519_proof_hex: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Adopted {
    pub enrollment_id: String,
    pub already_saved: bool,
}

/// Which copy of this computer Connected Devices runs in, as the exact text that the account
/// service reads. It identifies the computer, so it has no `Debug` and no error quotes it.
pub struct DeviceCopy(Zeroizing<String>);

impl DeviceCopy {
    /// Accepts only `v1 <32 lowercase hex digits> <milliseconds>`, where the number has at most
    /// 15 digits and no leading zero.
    fn checked(value: Zeroizing<String>) -> Option<Self> {
        let (id, time) = value.strip_prefix("v1 ")?.split_once(' ')?;
        let id_fits = id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        let time_fits = (1..=15).contains(&time.len())
            && time.bytes().all(|b| b.is_ascii_digit())
            && (time == "0" || !time.starts_with('0'));
        (id_fits && time_fits).then_some(Self(value))
    }

    pub(crate) fn header_value(&self) -> &str {
        &self.0
    }
}

/// The reply of `join copy`: an object that is empty or has only `device_copy`. It is read by
/// hand because a derived reader would also take an array.
struct CopyReply(Option<DeviceCopy>);

impl<'de> Deserialize<'de> for CopyReply {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Members;

        impl<'de> Visitor<'de> for Members {
            type Value = CopyReply;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("an object with at most the member device_copy")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut members: A) -> Result<CopyReply, A::Error> {
                let mut copy = None;
                while let Some(name) = members.next_key::<String>()? {
                    if name != "device_copy" || copy.is_some() {
                        return Err(A::Error::custom("an unknown or repeated member"));
                    }
                    let value = Zeroizing::new(members.next_value::<String>()?);
                    copy = Some(
                        DeviceCopy::checked(value)
                            .ok_or_else(|| A::Error::custom("device_copy has another form"))?,
                    );
                }
                Ok(CopyReply(copy))
            }
        }

        deserializer.deserialize_map(Members)
    }
}

/// What `join enroll` made of a sign-in.
pub enum Enrollment {
    /// The account's first device, or one that needs no approval, joins at once.
    Active { account: String },
    /// Another device has to approve it, or the time `activate_after_ms` has to come. `code` is
    /// the one to compare there.
    Pending {
        enrollment_id: String,
        code: String,
        activate_after_ms: String,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EnrollReply {
    state: String,
    enrollment_id: String,
    #[serde(default)]
    account: Option<String>,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    activate_after_ms: Option<String>,
}

impl TryFrom<EnrollReply> for Enrollment {
    type Error = StepError;

    /// The code and the time are shown to a person and saved, so another form is refused.
    fn try_from(reply: EnrollReply) -> Result<Self, StepError> {
        if ulid(&reply.enrollment_id).is_err() {
            return Err(StepError::Invalid);
        }
        match (
            reply.state.as_str(),
            reply.account,
            reply.code,
            reply.activate_after_ms,
        ) {
            ("active", Some(account), None, None) if ulid(&account).is_ok() => {
                Ok(Self::Active { account })
            }
            ("pending", None, Some(code), Some(activate_after_ms))
                if is_comparison_code(&code)
                    && decimal_value("activate_after_ms", &activate_after_ms).is_ok() =>
            {
                Ok(Self::Pending {
                    enrollment_id: reply.enrollment_id,
                    code,
                    activate_after_ms,
                })
            }
            _ => Err(StepError::Invalid),
        }
    }
}

/// Twelve digits in three groups, as every device shows them.
pub(crate) fn is_comparison_code(code: &str) -> bool {
    code.len() == 14
        && code.bytes().enumerate().all(|(index, byte)| match index {
            4 | 9 => byte == b'-',
            _ => byte.is_ascii_digit(),
        })
}

/// Connected Devices itself runs, but the service that it asks can't answer now.
pub(crate) const SERVICE_BUSY: &str = "fed_target_unavailable";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ErrorReply {
    error: ErrorBody,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ErrorBody {
    code: String,
    #[serde(rename = "message")]
    _message: String,
    #[serde(default)]
    detail: Option<Value>,
}

impl ErrorBody {
    /// The most exact name for the refusal: a join step's `detail.reason` where Connected
    /// Devices sends one, otherwise its code.
    fn reason(&self) -> &str {
        self.detail
            .as_ref()
            .and_then(|detail| detail.get("reason"))
            .and_then(Value::as_str)
            .filter(|reason| is_printable_code(reason))
            .unwrap_or(&self.code)
    }
}

/// The public message for a known helper reason. The helper's own message is never shown.
fn known_helper_reason(code: &str) -> Option<&'static str> {
    Some(match code {
        "not_running" => "Connected Devices is not running.",
        "not_ready" => "Connected Devices is not ready yet.",
        "join_cancelled" => "the join was cancelled",
        "device_removed" => "This device was removed",
        "write_failed" => "Could not save the name",
        "vault_unavailable" => "The vault is not available.",
        "already_joined" => "This computer has already joined an account.",
        "already_active" => "This computer is in your account already, so this join can't be stopped.",
        "already_waiting" => "Another request of this computer is still waiting.",
        "no_machine_key" => "The vault has no account key for this computer.",
        "ended" => "The request has ended.",
        "account_key_unproven" => "This computer couldn't check that the answer really came from CortexKit. If you're in a company network, try again from another one.",
        "account_key_mismatch" => "This computer doesn't recognize the account's signing key. This never happens by itself. Don't sign in on this computer, and ask for help at cortexkit.io/support.",
        _ => return None,
    })
}

const STARTING: &str = "It may still be starting. Try again in a minute.";

/// The steps a pair login needs from Connected Devices, behind a trait so the flow can
/// be tested against recorded replies without a running Connected Devices.
pub trait JoinSteps {
    /// Stages this computer's keys for a pair with the vault key `machine_key_id`
    /// (`signing:ck-account-machine:<n>`), which Connected Devices reads from the vault
    /// itself and records, so its later steps refuse any other key.
    fn material(&self, machine_key_id: &str) -> Result<Material, StepError>;
    /// Which copy of this computer asks for a new pair, so that the account service can tell
    /// when another copy has taken its place. `None` means that Connected Devices has nothing
    /// to say about it, or is too old to know the step.
    fn device_copy(&self) -> Result<Option<DeviceCopy>, StepError>;
    fn proofs(&self, request: &ProofRequest) -> Result<Proofs, StepError>;
    /// Hands Connected Devices its half of the registered request. `handoff` is the
    /// JSON `{status, enrollment, device_enrollment_token, challenge_id}`; Connected
    /// Devices accepts it only for the account and challenge it signed proofs for. It
    /// holds a bearer token, so it is never logged.
    fn adopt(&self, handoff: &Zeroizing<Vec<u8>>) -> Result<Adopted, StepError>;
    fn status(&self) -> Result<JoinStatus, StepError>;
    fn status_with_date(&self) -> Result<(JoinStatus, Option<String>), StepError> {
        self.status().map(|status| (status, None))
    }
    /// Drops a join that was never handed over, with the keys staged for it. A request that waits
    /// is withdrawn, whichever it is.
    fn cancel(&self) -> Result<(), StepError>;
    /// Stops the join with the request `enrollment_id` and no other one, if Connected Devices can be
    /// told which one is meant. Otherwise it is [`Self::cancel`], so ask for the status first.
    fn cancel_request(&self, enrollment_id: &str) -> Result<(), StepError> {
        let _ = enrollment_id;
        self.cancel()
    }
}

/// For a machine-only wait, which never hands anything to Connected Devices. A stored
/// pair met through it is refused rather than silently left without its other half.
pub struct NoJoinSteps;

impl JoinSteps for NoJoinSteps {
    fn material(&self, _: &str) -> Result<Material, StepError> {
        Err(StepError::Invalid)
    }
    fn device_copy(&self) -> Result<Option<DeviceCopy>, StepError> {
        Err(StepError::Invalid)
    }
    fn proofs(&self, _: &ProofRequest) -> Result<Proofs, StepError> {
        Err(StepError::Invalid)
    }
    fn adopt(&self, _: &Zeroizing<Vec<u8>>) -> Result<Adopted, StepError> {
        Err(StepError::Invalid)
    }
    fn status(&self) -> Result<JoinStatus, StepError> {
        Err(StepError::Invalid)
    }
    fn cancel(&self) -> Result<(), StepError> {
        Err(StepError::Invalid)
    }
}

#[derive(Default)]
pub struct ConnectedDevices {
    deadline: Option<std::time::Instant>,
}

#[derive(Debug, thiserror::Error)]
pub enum SharedPermissionsError {
    #[error("Shared permissions were not confirmed.")]
    Declined,
    #[error(transparent)]
    Step(#[from] StepError),
}

#[derive(Clone, Copy)]
enum PermissionCheck {
    Legacy,
    Delegated,
}

pub(crate) enum EnrollmentQuestion {
    AskHere,
    ConnectedDevicesAsks,
    AlreadyConfirmed,
}

/// Remembers the shared-permissions check for each account during a login, including retries.
pub struct SharedPermissions<'a> {
    join: &'a ConnectedDevices,
    checked: RefCell<HashMap<String, PermissionCheck>>,
}

impl<'a> SharedPermissions<'a> {
    pub fn new(join: &'a ConnectedDevices) -> Self {
        Self {
            join,
            checked: RefCell::default(),
        }
    }

    pub(crate) async fn enrollment_question(
        &self,
        account: &str,
    ) -> Result<EnrollmentQuestion, SharedPermissionsError> {
        let checked = self.checked.borrow().get(account).copied();
        match checked {
            Some(PermissionCheck::Delegated) => Ok(EnrollmentQuestion::AlreadyConfirmed),
            Some(PermissionCheck::Legacy) => Ok(EnrollmentQuestion::AskHere),
            None => self.join.enrollment_question(account).await,
        }
    }

    pub(crate) async fn confirm_delegated(
        &self,
        account: &str,
        json: bool,
    ) -> Result<(), SharedPermissionsError> {
        self.ask(account, json, PermissionCheck::Delegated).await
    }

    pub async fn confirm(&self, account: &str, json: bool) -> Result<(), SharedPermissionsError> {
        if self.checked.borrow().contains_key(account) {
            return Ok(());
        }
        self.ask(account, json, PermissionCheck::Legacy).await
    }

    async fn ask(
        &self,
        account: &str,
        json: bool,
        check: PermissionCheck,
    ) -> Result<(), SharedPermissionsError> {
        if !self
            .join
            .confirm_shared_permissions(account, json, check)
            .await?
        {
            return Err(SharedPermissionsError::Declined);
        }
        self.checked.borrow_mut().insert(account.into(), check);
        Ok(())
    }
}

enum CallosumStep<'a> {
    Join(&'a str),
    Rename(&'a str),
}

impl JoinSteps for ConnectedDevices {
    fn material(&self, machine_key_id: &str) -> Result<Material, StepError> {
        let input = serde_json::to_vec(&serde_json::json!({ "machine_key_id": machine_key_id }))
            .map_err(|_| StepError::Invalid)?;
        decode(self.run(CallosumStep::Join("material"), Some(&input))?)
    }
    fn device_copy(&self) -> Result<Option<DeviceCopy>, StepError> {
        let mut command = Helper::Ck.command().map_err(|_| not_located())?;
        command.args(["callosum", "join", "copy"]);
        // Only this exact answer proves a Connected Devices without the step. After any other
        // failure the sign-in stops, because without the header the account service couldn't
        // tell that another copy has replaced this one.
        let reply = run_checking_diagnostic(
            command,
            None,
            STEP_TIME,
            self.deadline,
            &["ck-callosum: unknown join step 'copy'"],
        )
        .map_err(|_| unavailable(NOT_COMPLETED))?;
        match reply.status.code() {
            Some(0) => decode::<CopyReply>(reply.stdout).map(|reply| reply.0),
            Some(code @ (3 | 4)) => Err(error_reply(code, &reply.stdout)),
            Some(1) if reply.stdout.is_empty() && reply.matched => Ok(None),
            _ => Err(unavailable(ENDED_UNEXPECTEDLY)),
        }
    }
    fn proofs(&self, request: &ProofRequest) -> Result<Proofs, StepError> {
        let input = serde_json::to_vec(request).map_err(|_| StepError::Invalid)?;
        decode(self.run(CallosumStep::Join("proofs"), Some(&input))?)
    }
    fn adopt(&self, handoff: &Zeroizing<Vec<u8>>) -> Result<Adopted, StepError> {
        decode(self.run(CallosumStep::Join("adopt"), Some(handoff))?)
    }
    fn status(&self) -> Result<JoinStatus, StepError> {
        decode(self.run(CallosumStep::Join("status"), None)?)
    }
    fn status_with_date(&self) -> Result<(JoinStatus, Option<String>), StepError> {
        let mut command = Helper::Ck.command().map_err(|_| not_located())?;
        command.args(["callosum", "join", "status", "--with-waiting-date"]);
        let reply = run_checking_diagnostic(
            command,
            None,
            STEP_TIME,
            self.deadline,
            &["ck-callosum: unexpected argument \"--with-waiting-date\""],
        )
        .map_err(|_| unavailable(NOT_COMPLETED))?;
        match reply.status.code() {
            Some(0) => dated_status(&reply.stdout),
            Some(code @ (3 | 4)) => Err(error_reply(code, &reply.stdout)),
            // Only a refusal by the argument parser proves there was no poll.
            Some(1) if reply.stdout.is_empty() && reply.matched => {
                self.status().map(|status| (status, None))
            }
            _ => Err(unavailable(ENDED_UNEXPECTEDLY)),
        }
    }
    fn cancel(&self) -> Result<(), StepError> {
        self.run(CallosumStep::Join("cancel"), None).map(|_| ())
    }
    fn cancel_request(&self, enrollment_id: &str) -> Result<(), StepError> {
        let mut command = Helper::Ck.command().map_err(|_| not_located())?;
        command.args(["callosum", "join", "cancel", "--enrollment", enrollment_id]);
        // Only the argument parser of Connected Devices 0.1.0 proves no cancel was sent.
        // A launcher failure or a lost reply must never cause a second, unnamed cancel.
        let reply = run_checking_diagnostic(
            command,
            None,
            STEP_TIME,
            self.deadline,
            &["ck-callosum: unexpected argument \"--enrollment\""],
        )
        .map_err(|_| unavailable(NOT_COMPLETED))?;
        match reply.status.code() {
            Some(0) => Ok(()),
            Some(code @ (3 | 4)) => Err(error_reply(code, &reply.stdout)),
            Some(1) if reply.stdout.is_empty() && reply.matched => {
                use crate::join_enroll::{ask, State};
                match ask(self)? {
                    State::Nothing => Ok(()),
                    State::Waits { request, .. } | State::Over { request, .. }
                        if request.as_deref() == Some(enrollment_id) =>
                    {
                        self.cancel()
                    }
                    _ => Err(StepError::Invalid),
                }
            }
            _ => Err(unavailable(ENDED_UNEXPECTEDLY)),
        }
    }
}

impl ConnectedDevices {
    pub(crate) fn until(deadline: std::time::Instant) -> Self {
        Self {
            deadline: Some(deadline),
        }
    }

    pub fn rename(&self, name: &str) -> Result<(), StepError> {
        self.run(CallosumStep::Rename(name), None).map(|_| ())
    }

    /// `join proofs` for a computer that was added with a code. `add` names the request that was
    /// approved.
    pub(crate) fn proofs_for(
        &self,
        request: &ProofRequest,
        add: &str,
    ) -> Result<Proofs, StepError> {
        #[derive(Serialize)]
        struct Input<'a> {
            #[serde(flatten)]
            proof: &'a ProofRequest,
            request: &'a str,
        }
        let input = serde_json::to_vec(&Input {
            proof: request,
            request: add,
        })
        .map_err(|_| StepError::Invalid)?;
        decode(self.run(CallosumStep::Join("proofs"), Some(&input))?)
    }

    async fn enrollment_question(
        &self,
        account: &str,
    ) -> Result<EnrollmentQuestion, SharedPermissionsError> {
        use EnrollmentQuestion::{AskHere, ConnectedDevicesAsks};
        let Ok(mut command) = Helper::Ck.command() else {
            return Ok(AskHere);
        };
        let Ok(mut interrupts) = terminal_echo::interrupts() else {
            return Ok(AskHere);
        };
        command.args([
            "callosum",
            "use-shared-permissions",
            "--account",
            account,
            "--check",
        ]);
        let mut foreground = terminal_echo::ForegroundInterrupt::take_over();
        match run_shared_permissions_probe(command, self.deadline, &[], interrupts.recv()).await {
            Err(RunError::Interrupted) => {
                foreground.received();
                Err(SharedPermissionsError::Declined)
            }
            Ok(reply) if terminal_echo::was_interrupted(reply.status) => {
                foreground.received();
                Err(SharedPermissionsError::Declined)
            }
            Ok(reply)
                if reply.status.success()
                    && reply.stderr_empty
                    && matches!(
                        reply.stdout.as_slice(),
                        b"{\"will_ask\":true}\n"
                            | b"{\"will_ask\":true}\r\n"
                            | b"{\"will_ask\":true}"
                    ) =>
            {
                Ok(ConnectedDevicesAsks)
            }
            _ => Ok(AskHere),
        }
    }

    /// Ask before opening a join. A positive read-only check already established support;
    /// otherwise only a recognized parser reply enables the foreground command.
    async fn confirm_shared_permissions(
        &self,
        account: &str,
        json: bool,
        check: PermissionCheck,
    ) -> Result<bool, StepError> {
        let mut interrupts = terminal_echo::interrupts().map_err(|_| unavailable(NOT_COMPLETED))?;
        let mut foreground = terminal_echo::ForegroundInterrupt::take_over();
        if matches!(check, PermissionCheck::Legacy) {
            let mut probe = Helper::Ck.command().map_err(|_| not_located())?;
            probe.args(["callosum", "use-shared-permissions", "--account"]);
            // The parser refuses a missing account before opening a connection or a terminal.
            const SUPPORTED: &[&str] = &["ck-callosum: --account needs an account id"];
            match run_shared_permissions_probe(probe, self.deadline, SUPPORTED, interrupts.recv())
                .await
            {
                Ok(reply) if reply.status.code() == Some(1) && reply.matched => {}
                Ok(_) => return Ok(true),
                Err(RunError::Interrupted) => {
                    foreground.received();
                    return Ok(false);
                }
                Err(_) => return Err(unavailable(NOT_COMPLETED)),
            }
        }

        let mut command = Helper::Ck.command().map_err(|_| not_located())?;
        command
            .args(["callosum", "use-shared-permissions", "--account", account])
            .stdin(Stdio::inherit())
            .stderr(Stdio::inherit());
        // The helper's words are for the person, even when stdout is a JSON stream for an app.
        command.stdout(if json {
            Stdio::from(std::io::stderr())
        } else {
            Stdio::inherit()
        });
        let mut child = command.spawn().map_err(|_| unavailable(NOT_COMPLETED))?;
        let status = tokio::select! {
            biased;
            _ = interrupts.recv() => {
                let _ = child.kill();
                let _ = child.wait();
                None
            }
            status = async {
                loop {
                    if let Some(status) = child.try_wait()? {
                        break Ok::<_, std::io::Error>(status);
                    }
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
            } => Some(status.map_err(|_| unavailable(NOT_COMPLETED))?),
        };
        let Some(status) = status.filter(|status| !terminal_echo::was_interrupted(*status)) else {
            foreground.received();
            // A password prompt can leave the cursor on its line when interrupted.
            if !json {
                let mut stderr = std::io::stderr().lock();
                if stderr.is_terminal() {
                    let _ = writeln!(stderr);
                }
            }
            return Ok(false);
        };
        match status.code() {
            Some(0) => Ok(true),
            Some(1) => Ok(false),
            _ => Err(unavailable(ENDED_UNEXPECTEDLY)),
        }
    }

    /// Whether this Connected Devices has `join enroll`. It is asked with an empty object, which
    /// it refuses without saving anything, and which carries no sign-in. A version without the
    /// step ends with a usage error instead, mostly before it reads its input.
    pub fn knows_enroll(&self) -> Result<bool, StepError> {
        let mut command = Helper::Ck.command().map_err(|_| not_located())?;
        command.args(["callosum", "join", "enroll"]);
        match run_bounded(command, Some(b"{}"), STEP_TIME, self.deadline) {
            Ok((status, stdout)) => match status.code() {
                Some(4) => Err(error_reply(4, &stdout)),
                Some(0 | 3) => Ok(true),
                Some(_) => Ok(false),
                None => Err(unavailable(ENDED_UNEXPECTEDLY)),
            },
            Err(RunError::Input) => Ok(false),
            Err(_) => Err(unavailable(NOT_COMPLETED)),
        }
    }

    /// Signs in only Connected Devices, with the two secrets of an ordinary sign-in. They go
    /// through a pipe, because other programs can read a command line.
    pub fn enroll(
        &self,
        account_token: &str,
        signin_context: &str,
    ) -> Result<Enrollment, StepError> {
        #[derive(Serialize)]
        struct Input<'a> {
            account_token: &'a str,
            signin_context: &'a str,
        }
        // With enough room from the start, no part of the secrets is left in memory by growing.
        let room = account_token.len() + signin_context.len() + 64;
        let mut input = Zeroizing::new(Vec::<u8>::with_capacity(room));
        serde_json::to_writer(
            &mut *input,
            &Input {
                account_token,
                signin_context,
            },
        )
        .map_err(|_| StepError::Invalid)?;
        decode::<EnrollReply>(self.run(CallosumStep::Join("enroll"), Some(&input))?)?.try_into()
    }

    fn run(
        &self,
        step: CallosumStep<'_>,
        input: Option<&[u8]>,
    ) -> Result<Zeroizing<Vec<u8>>, StepError> {
        let mut command = Helper::Ck.command().map_err(|_| not_located())?;
        command.arg("callosum");
        match step {
            CallosumStep::Join(step) => command.args(["join", step]),
            CallosumStep::Rename(name) if name.starts_with('-') => {
                command.args(["rename", "--", name])
            }
            CallosumStep::Rename(name) => command.args(["rename", name]),
        };
        let (status, stdout) = run_bounded(command, input, STEP_TIME, self.deadline)
            .map_err(|_| unavailable(NOT_COMPLETED))?;
        match (step, status.code()) {
            (_, Some(0)) => Ok(stdout),
            (_, Some(code @ (3 | 4))) | (CallosumStep::Rename(_), Some(code @ 1)) => {
                Err(error_reply(code, &stdout))
            }
            (CallosumStep::Join(_), _) => Err(unavailable(ENDED_UNEXPECTEDLY)),
            (CallosumStep::Rename(_), _) => Err(StepError::Invalid),
        }
    }
}

async fn run_shared_permissions_probe(
    command: Command,
    deadline: Option<Instant>,
    diagnostics: &'static [&'static str],
    interrupt: impl Future<Output = Option<()>>,
) -> Result<CheckedReply, RunError> {
    let interrupted = Arc::new(AtomicBool::new(false));
    let probe_interrupted = Arc::clone(&interrupted);
    let mut probing = tokio::task::spawn_blocking(move || {
        crate::helper_io::run_command(
            command,
            None,
            STEP_TIME,
            deadline,
            diagnostics,
            Some(&probe_interrupted),
        )
    });
    tokio::select! {
        biased;
        _ = interrupt => {
            interrupted.store(true, Ordering::Relaxed);
            let _ = probing.await;
            Err(RunError::Interrupted)
        }
        result = &mut probing => result.map_err(|_| RunError::Output)?,
    }
}

pub(crate) const STEP_TIME: Duration = Duration::from_secs(120);
pub(crate) const NOT_COMPLETED: &str =
    "The Connected Devices helper could not complete its request.";
pub(crate) const ENDED_UNEXPECTEDLY: &str = "ck callosum ended unexpectedly";

pub(crate) fn unavailable(message: &str) -> StepError {
    StepError::Unavailable {
        code: "not_started".into(),
        message: message.into(),
        helper_replied: false,
    }
}

pub(crate) fn not_located() -> StepError {
    unavailable("The Connected Devices helper could not be located.")
}

/// The error that a step printed before it ended with the exit code `exit`.
pub(crate) fn error_reply(exit: i32, stdout: &[u8]) -> StepError {
    let Ok(reply) = serde_json::from_slice::<ErrorReply>(stdout) else {
        return StepError::Invalid;
    };
    match reply.error.code.as_str() {
        ACCOUNT_DELETED => return StepError::Terminal(TerminalRefusal::Deleted),
        DELETION_PENDING => return StepError::Terminal(TerminalRefusal::Pending),
        _ => {}
    }
    let reason = reply.error.reason();
    let code = if is_printable_code(reason) {
        reason
    } else {
        "helper_refused"
    };
    let message =
        known_helper_reason(reason).unwrap_or(if exit == 4 { STARTING } else { UNKNOWN_REASON });
    let (code, message) = (code.to_owned(), message.to_owned());
    match exit {
        3 => StepError::Refused {
            code,
            message,
            detail: reply.error.detail,
        },
        4 => StepError::Unavailable {
            code,
            message,
            helper_replied: true,
        },
        _ => StepError::Failed { code, message },
    }
}

pub(crate) fn decode<T: serde::de::DeserializeOwned>(
    bytes: Zeroizing<Vec<u8>>,
) -> Result<T, StepError> {
    serde_json::from_slice(&bytes).map_err(|_| StepError::Invalid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refusal_is_named_by_its_reason_then_its_code() {
        let refusal = |body: &str| {
            let StepError::Refused { code, message, .. } = error_reply(3, body.as_bytes()) else {
                panic!("expected a refusal");
            };
            (code, message)
        };
        assert_eq!(
            refusal(
                r#"{"error":{"code":"refused","message":"m","detail":{"reason":"already_joined","more":1}}}"#
            ),
            (
                "already_joined".into(),
                "This computer has already joined an account.".into()
            )
        );
        let (code, message) = refusal(
            r#"{"error":{"code":"refused","message":"m","detail":{"reason":"account_key_unproven"}}}"#,
        );
        assert_eq!(code, "account_key_unproven");
        assert!(message.contains("really came from CortexKit"), "{message}");
        assert_eq!(
            refusal(r#"{"error":{"code":"refused","message":"m","detail":{"reason":"mismatch"}}}"#),
            ("mismatch".into(), UNKNOWN_REASON.into())
        );
        for detail in [
            r#""text""#,
            r#"{"reason":"See http://x"}"#,
            r#"{"reason":3}"#,
            "null",
        ] {
            assert_eq!(
                refusal(&format!(
                    r#"{{"error":{{"code":"refused","message":"m","detail":{detail}}}}}"#
                ))
                .0,
                "refused"
            );
        }
        assert_eq!(
            refusal(r#"{"error":{"code":"Not a code","message":"m"}}"#).0,
            "helper_refused"
        );
    }

    /// Every recorded answer about a request for Connected Devices alone goes through the readers
    /// that a run uses.
    #[test]
    fn every_recorded_answer_to_join_enroll_can_be_read() {
        let all: Value =
            serde_json::from_str(include_str!("../tests/fixtures/join-enroll-v2/cases.json"))
                .unwrap();
        let cases = all["cases"].as_array().unwrap();
        assert_eq!(cases.len(), 19);
        for case in cases {
            let name = &case["name"];
            let reply = || Zeroizing::new(case["reply"].to_string().into_bytes());
            let method = case["request"]["method"].as_str().unwrap();
            if let Some(error) = case.get("error") {
                let body = serde_json::json!({ "error": error }).to_string();
                let reason = &error["detail"]["reason"];
                if reason.is_null() {
                    let busy = error_reply(4, body.as_bytes());
                    assert!(
                        matches!(&busy, StepError::Unavailable { code, .. } if code == SERVICE_BUSY),
                        "{name}"
                    );
                    continue;
                }
                let refused = error_reply(3, body.as_bytes());
                let named = refused.names().0.map(str::to_owned);
                let StepError::Refused { code, detail, .. } = refused else {
                    panic!("{name} is a refusal");
                };
                assert_eq!(&Value::String(code), reason, "{name}");
                assert_eq!(detail.as_ref(), error.get("detail"), "{name}");
                assert_eq!(named.as_deref(), error["detail"]["enrollment_id"].as_str());
            } else if method == "callosum.join_enroll" {
                let read = decode::<EnrollReply>(reply()).unwrap();
                match Enrollment::try_from(read).unwrap() {
                    Enrollment::Active { account } => {
                        assert_eq!(case["reply"]["account"], account, "{name}");
                    }
                    Enrollment::Pending {
                        enrollment_id,
                        code,
                        activate_after_ms,
                    } => {
                        let read = serde_json::json!({"state": "pending", "code": code,
                            "enrollment_id": enrollment_id,
                            "activate_after_ms": activate_after_ms});
                        assert_eq!(read, case["reply"], "{name}");
                    }
                }
            } else if method == "callosum.join_status" {
                let status = decode::<JoinStatus>(reply()).unwrap();
                assert_eq!(case["reply"]["state"], status.state, "{name}");
            } else {
                assert_eq!(method, "callosum.join_cancel");
            }
        }
    }

    /// What is shown to the person and saved can't carry anything but a code and a time.
    #[test]
    fn a_reply_to_join_enroll_in_another_form_is_refused() {
        let good = serde_json::json!({"state": "pending", "code": "4862-0469-1599",
            "enrollment_id": "01ARZ3NDEKTSV4RRFFQ69G5FAW", "activate_after_ms": "172801000"});
        let read = |reply: &Value| {
            decode::<EnrollReply>(Zeroizing::new(reply.to_string().into_bytes()))
                .and_then(Enrollment::try_from)
        };
        assert!(read(&good).is_ok());
        for (member, value) in [
            ("state", "active"),
            ("state", "later"),
            ("code", "4862 0469 1599"),
            ("code", "4862-0469-15999"),
            ("activate_after_ms", "in two days"),
            ("enrollment_id", "a request"),
            ("account", "01ARZ3NDEKTSV4RRFFQ69G5FAV"),
            ("unknown", "member"),
        ] {
            let mut bad = good.clone();
            bad[member] = value.into();
            assert!(
                matches!(read(&bad), Err(StepError::Invalid)),
                "{member}: {value}"
            );
        }
    }

    #[test]
    fn a_device_copy_is_read_only_in_its_exact_form() {
        const ID: &str = "5fe2c0cc4b013abf7e4901c328829eb1";
        let read = |reply: &str| {
            decode::<CopyReply>(Zeroizing::new(reply.as_bytes().to_vec())).map(|reply| reply.0)
        };
        assert!(matches!(read("{}"), Ok(None)));
        for time in ["0", "7", "1800000060000", "999999999999999"] {
            let value = format!("v1 {ID} {time}");
            let copy = read(&serde_json::json!({ "device_copy": value }).to_string());
            assert_eq!(copy.ok().flatten().unwrap().header_value(), value);
        }
        for value in [
            String::new(),
            format!("v2 {ID} 1"),
            format!("V1 {ID} 1"),
            format!("v1  {ID} 1"),
            format!("v1 {ID}"),
            format!("v1 {ID} "),
            format!("v1 {ID} 01"),
            format!("v1 {ID} 00"),
            format!("v1 {ID} +1"),
            format!("v1 {ID} -1"),
            format!("v1 {ID} 1.0"),
            format!("v1 {ID} \u{0661}"),
            format!("v1 {ID} 1000000000000000"),
            format!("v1 {ID} 1 1"),
            format!(" v1 {ID} 1"),
            format!("v1 {ID} 1 "),
            format!("v1 {ID} 1\n"),
            format!("v1 {} 1", ID.to_uppercase()),
            format!("v1 {} 1", &ID[1..]),
            format!("v1 {ID}0 1"),
            format!("v1 {}g 1", &ID[1..]),
        ] {
            let reply = serde_json::json!({ "device_copy": value }).to_string();
            assert!(matches!(read(&reply), Err(StepError::Invalid)), "{value:?}");
        }
        let good = format!("\"v1 {ID} 1\"");
        for reply in [
            String::new(),
            "null".into(),
            "[]".into(),
            format!("[{good}]"),
            good.clone(),
            r#"{"device_copy":null}"#.into(),
            r#"{"device_copy":1}"#.into(),
            format!(r#"{{"device_copy":[{good}]}}"#),
            r#"{"other":1}"#.into(),
            format!(r#"{{"device_copy":{good},"other":1}}"#),
            format!(r#"{{"device_copy":{good},"device_copy":{good}}}"#),
            format!(r#"{{"device_copy":{good}}} {{}}"#),
        ] {
            assert!(matches!(read(&reply), Err(StepError::Invalid)), "{reply}");
        }
    }

    #[test]
    fn join_status_reads_the_members_connected_devices_sends() {
        let active: JoinStatus = serde_json::from_str(
            r#"{"state":"active","enrollment_id":"01Q9GD6E00XDRGGMZKQ66FMS85","account":"01K00000000000000000000F02"}"#,
        )
        .unwrap();
        assert_eq!(
            active.account.as_deref(),
            Some("01K00000000000000000000F02")
        );
        let pending: JoinStatus = serde_json::from_str(r#"{"state":"pending"}"#).unwrap();
        assert_eq!(pending.enrollment_id, None);
        assert!(serde_json::from_str::<JoinStatus>(r#"{"state":"active","extra":1}"#).is_err());
    }
}
