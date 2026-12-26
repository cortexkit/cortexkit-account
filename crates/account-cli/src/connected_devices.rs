//! The local Connected Devices steps a computer-pair sign-in needs: its public keys and
//! descriptive material, its two possession proofs for a challenge, taking over its
//! half of the registered request, checking that half until it is installed, and
//! dropping a join that was never handed over. Renaming this computer uses the same
//! runner, but passes the name as an argument to `ck callosum rename`.
//!
//! Connected Devices keeps its keys in its own running service, so these run
//! `ck callosum join <step>` with JSON on stdin and stdout. Exit code 0 is success,
//! 3 is a refusal that saved nothing (retrying the same input cannot help), and 4 is
//! "not available right now" (not running, not ready, or the vault unavailable).
//! Other failures count as unavailable for joins and as command errors for rename.

use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::{
    client::{is_printable_code, UNKNOWN_REASON},
    deletion::{TerminalRefusal, ACCOUNT_DELETED, DELETION_PENDING},
    helper::Helper,
    helper_io::run_bounded,
};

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
    Unavailable { code: String, message: String },
    #[error("Connected Devices couldn't run this step ({code}): {message}")]
    Failed { code: String, message: String },
    #[error("Connected Devices returned a reply this command cannot read")]
    Invalid,
}

impl StepError {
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
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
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

/// The code and sentence shown for a helper's refusal. Its own message never reaches the
/// terminal, but an unknown code does: it is the only clue to what went wrong.
fn helper_refusal(code: &str) -> (&str, &'static str) {
    match code {
        "not_running" => ("not_running", "Connected Devices is not running."),
        "not_ready" => ("not_ready", "Connected Devices is not ready yet."),
        "join_cancelled" => ("join_cancelled", "the join was cancelled"),
        "device_removed" => ("device_removed", "This device was removed"),
        "write_failed" => ("write_failed", "Could not save the name"),
        "vault_unavailable" => ("vault_unavailable", "The vault is not available."),
        "already_joined" => (code, "This computer has already joined an account."),
        "already_active" => (
            code,
            "This computer is in your account already, so this join can't be stopped.",
        ),
        "already_waiting" => (code, "Another request of this computer is still waiting."),
        "no_machine_key" => (code, "The vault has no account key for this computer."),
        "ended" => (code, "The request has ended."),
        "account_key_mismatch" => (
            code,
            "The signing key of this account isn't the one that this computer knows. If you reset the account, run `ck callosum join accept-new-key`, then `ck account login --pair`. If you didn't, stop and ask for help.",
        ),
        _ if is_printable_code(code) => (code, UNKNOWN_REASON),
        _ => ("helper_refused", UNKNOWN_REASON),
    }
}

/// The code and sentence shown when Connected Devices couldn't be reached. That mostly
/// means the computer was just switched on, so an unknown code gets advice, too.
fn helper_unavailable(code: &str) -> (&str, &'static str) {
    match helper_refusal(code) {
        (code, UNKNOWN_REASON) => (code, STARTING),
        known => known,
    }
}

const STARTING: &str = "It may still be starting. Try again in a minute.";

/// The steps a pair login needs from Connected Devices, behind a trait so the flow can
/// be tested against recorded replies without a running Connected Devices.
pub trait JoinSteps {
    /// Stages this computer's keys for a pair with the vault key `machine_key_id`
    /// (`signing:ck-account-machine:<n>`), which Connected Devices reads from the vault
    /// itself and records, so its later steps refuse any other key.
    fn material(&self, machine_key_id: &str) -> Result<Material, StepError>;
    fn proofs(&self, request: &ProofRequest) -> Result<Proofs, StepError>;
    /// Hands Connected Devices its half of the registered request. `handoff` is the
    /// JSON `{status, enrollment, device_enrollment_token, challenge_id}`; Connected
    /// Devices accepts it only for the account and challenge it signed proofs for. It
    /// holds a bearer token, so it is never logged.
    fn adopt(&self, handoff: &Zeroizing<Vec<u8>>) -> Result<Adopted, StepError>;
    fn status(&self) -> Result<JoinStatus, StepError>;
    /// Drops a join that was never handed over, with the keys staged for it.
    fn cancel(&self) -> Result<(), StepError>;
}

/// For a machine-only wait, which never hands anything to Connected Devices. A stored
/// pair met through it is refused rather than silently left without its other half.
pub struct NoJoinSteps;

impl JoinSteps for NoJoinSteps {
    fn material(&self, _: &str) -> Result<Material, StepError> {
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
    fn cancel(&self) -> Result<(), StepError> {
        self.run(CallosumStep::Join("cancel"), None).map(|_| ())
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

    fn run(
        &self,
        step: CallosumStep<'_>,
        input: Option<&[u8]>,
    ) -> Result<Zeroizing<Vec<u8>>, StepError> {
        let unavailable = |message: &str| StepError::Unavailable {
            code: "not_started".into(),
            message: message.into(),
        };
        let mut command = Helper::Ck
            .command()
            .map_err(|_| unavailable("The Connected Devices helper could not be located."))?;
        command.arg("callosum");
        match step {
            CallosumStep::Join(step) => command.args(["join", step]),
            CallosumStep::Rename(name) if name.starts_with('-') => {
                command.args(["rename", "--", name])
            }
            CallosumStep::Rename(name) => command.args(["rename", name]),
        };
        let (status, stdout) = run_bounded(command, input, Duration::from_secs(120), self.deadline)
            .map_err(|_| {
                unavailable("The Connected Devices helper could not complete its request.")
            })?;
        match (step, status.code()) {
            (_, Some(0)) => Ok(stdout),
            (_, Some(code @ (3 | 4))) | (CallosumStep::Rename(_), Some(code @ 1)) => {
                let reply: ErrorReply =
                    serde_json::from_slice(&stdout).map_err(|_| StepError::Invalid)?;
                let error_code = reply.error.code.as_str();
                if let Some(terminal) = match error_code {
                    ACCOUNT_DELETED => Some(TerminalRefusal::Deleted),
                    DELETION_PENDING => Some(TerminalRefusal::Pending),
                    _ => None,
                } {
                    return Err(StepError::Terminal(terminal));
                }
                let reason = reply.error.reason();
                let (error_code, message) = if code == 4 {
                    helper_unavailable(reason)
                } else {
                    helper_refusal(reason)
                };
                let error_code: String = error_code.into();
                let message = message.into();
                Err(match code {
                    3 => StepError::Refused {
                        code: error_code,
                        message,
                        detail: reply.error.detail,
                    },
                    4 => StepError::Unavailable {
                        code: error_code,
                        message,
                    },
                    _ => StepError::Failed {
                        code: error_code,
                        message,
                    },
                })
            }
            (CallosumStep::Join(_), _) => Err(unavailable("ck callosum ended unexpectedly")),
            (CallosumStep::Rename(_), _) => Err(StepError::Invalid),
        }
    }
}

fn decode<T: serde::de::DeserializeOwned>(bytes: Zeroizing<Vec<u8>>) -> Result<T, StepError> {
    serde_json::from_slice(&bytes).map_err(|_| StepError::Invalid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refusal_is_named_by_its_reason_then_its_code() {
        let refusal = |body: &str| {
            let reply: ErrorReply = serde_json::from_str(body).unwrap();
            let (code, message) = helper_refusal(reply.error.reason());
            (code.to_owned(), message)
        };
        assert_eq!(
            refusal(
                r#"{"error":{"code":"refused","message":"m","detail":{"reason":"already_joined","more":1}}}"#
            ),
            (
                "already_joined".into(),
                "This computer has already joined an account."
            )
        );
        assert_eq!(
            refusal(r#"{"error":{"code":"refused","message":"m","detail":{"reason":"mismatch"}}}"#),
            ("mismatch".into(), UNKNOWN_REASON)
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
