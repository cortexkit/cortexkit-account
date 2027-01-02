//! Long-lived machine possession proofs are signed by the claustrum credential
//! vault through ck-auth, without exporting their private key. Per-ceremony
//! step-up channel keys are generated and used only in process memory.
use std::{process::Command, sync::atomic::AtomicBool, time::Duration};

use ed25519_dalek::{Signature as EdSignature, Signer, SigningKey, VerifyingKey};
use rand_core::OsRng;
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::{
    helper::Helper,
    helper_io::{run_vault_command_interruptibly, RunError},
    machine::{hex, unhex, Error},
    relay_vault::Vault,
};

pub const KEY_ID: &str = "signing:ck-account-machine:1";

/// Said before a command after which the vault may ask the person for confirmation. This program
/// can neither show the question nor pass on an answer: it appears outside the terminal, or, on
/// Linux without a screen, polkit asks in this terminal itself.
pub const VAULT_MAY_ASK: &str = "The Credential Vault may now ask you to confirm: in its own window on this computer's screen, or on another device of yours. On a server without a screen, it asks here for this computer's password.";

/// How long one vault command that may ask the person for confirmation can take. A login can run
/// two of them: one makes this computer's key, the other lets Connected Devices read it.
const PERSON_ANSWERS: Duration = Duration::from_secs(5 * 60);
/// How long one that only reads can take.
const VAULT_ANSWERS: Duration = Duration::from_secs(120);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signature {
    pub key_id: String,
    pub public_key_hex: String,
    pub signature_hex: String,
}

pub trait MachineSigner {
    fn credential_id(&self) -> &str {
        KEY_ID
    }
    fn public_key(&self) -> Result<String, Error>;
    fn sign(&self, payload: &[u8]) -> Result<Signature, Error>;
    fn sign_device_approval(&self, payload: &[u8]) -> Result<Signature, Error> {
        self.sign(payload)
    }
}

/// One ceremony's channel key, wiped by SigningKey's zeroize-on-drop support.
pub struct StepUpSigner(SigningKey);

impl StepUpSigner {
    pub fn generate() -> Self {
        Self(SigningKey::generate(&mut OsRng))
    }
}

impl MachineSigner for StepUpSigner {
    fn public_key(&self) -> Result<String, Error> {
        Ok(hex(self.0.verifying_key().as_bytes()))
    }

    fn sign(&self, payload: &[u8]) -> Result<Signature, Error> {
        Ok(Signature {
            key_id: crate::machine::hash(self.0.verifying_key().as_bytes())[..16].into(),
            public_key_hex: self.public_key()?,
            signature_hex: hex(&self.0.sign(payload).to_bytes()),
        })
    }
}

pub struct VaultSigner {
    helper: Helper,
    id: String,
    deadline: Option<std::time::Instant>,
}

impl VaultSigner {
    pub fn for_machine(&self, id: Option<&str>) -> Result<Self, Error> {
        let id = match id {
            Some(id) => id.to_owned(),
            None => self.latest_machine_id()?.unwrap_or_else(|| KEY_ID.into()),
        };
        machine_key_number(&id)?;
        Ok(self.with_id(id))
    }

    pub fn for_catalog_publisher(&self, scope: &str) -> Self {
        self.with_id(format!("signing:catalog-publisher:{scope}"))
    }

    fn with_id(&self, id: String) -> Self {
        Self {
            helper: self.helper.clone(),
            id,
            deadline: self.deadline,
        }
    }

    pub fn next_machine(&self) -> Result<Self, Error> {
        let next = machine_key_number(&self.id)?
            .checked_add(1)
            .ok_or(Error::Invalid)?;
        self.for_machine(Some(&format!("signing:ck-account-machine:{next}")))
    }

    fn latest_machine_id(&self) -> Result<Option<String>, Error> {
        let highest = self
            .machine_inventory()?
            .iter()
            .filter_map(|id| machine_key_number(id).ok())
            .max();
        Ok(highest.map(|n| format!("signing:ck-account-machine:{n}")))
    }

    pub fn machine_inventory(&self) -> Result<Vec<String>, Error> {
        let mut ids = self.inventory()?;
        ids.retain(|id| machine_key_number(id).is_ok());
        ids.sort_unstable();
        ids.dedup();
        Ok(ids)
    }

    fn inventory(&self) -> Result<Vec<String>, Error> {
        self.inventory_interruptibly(None)
    }

    fn inventory_interruptibly(
        &self,
        interrupted: Option<&AtomicBool>,
    ) -> Result<Vec<String>, Error> {
        let output = self.run_interruptibly(&["list", "--json"], VAULT_ANSWERS, interrupted)?;
        let text = std::str::from_utf8(&output).map_err(|_| Error::Vault)?;
        crate::relay_vault::parse_inventory(text).map_err(vault_error)
    }

    fn present(&self) -> Result<bool, Error> {
        self.present_interruptibly(None)
    }

    fn present_interruptibly(&self, interrupted: Option<&AtomicBool>) -> Result<bool, Error> {
        Ok(self
            .inventory_interruptibly(interrupted)?
            .iter()
            .any(|entry| entry == &self.id))
    }

    pub fn remove_machine_record(&self) -> Result<(), Error> {
        machine_key_number(&self.id)?;
        self.vault()
            .command(&["remove", "--id", &self.id], None)
            .map_err(vault_error)?;
        Ok(())
    }
    pub fn from_env() -> Result<Self, Error> {
        let signer = Self::with_helper(Helper::Auth);
        signer.command()?;
        Ok(signer)
    }

    pub(crate) fn until(mut self, deadline: std::time::Instant) -> Self {
        self.deadline = Some(deadline);
        self
    }

    #[cfg(feature = "test-seam")]
    pub fn new(bin: std::path::PathBuf) -> Self {
        Self::with_helper(Helper::AuthOverride(bin))
    }

    pub(crate) fn with_helper(helper: Helper) -> Self {
        Self {
            helper,
            id: KEY_ID.into(),
            deadline: None,
        }
    }

    fn command(&self) -> Result<Command, Error> {
        Ok(self.helper.command()?)
    }

    /// Runs a vault command that isn't about signing, and returns what it printed. A vault that
    /// doesn't answer must not hold this computer's login for good.
    fn run(&self, args: &[&str], limit: Duration) -> Result<Zeroizing<Vec<u8>>, Error> {
        self.run_interruptibly(args, limit, None)
    }

    /// Older vaults can sign a device approval without asking the person.
    pub(crate) fn verifies_device_approvals(&self) -> bool {
        self.run(&["--version"], VAULT_ANSWERS)
            .ok()
            .and_then(|output| vault_version(&output))
            .is_some_and(|version| version >= (0, 9, 0))
    }

    fn run_interruptibly(
        &self,
        args: &[&str],
        limit: Duration,
        interrupted: Option<&AtomicBool>,
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        let mut command = self.command()?;
        command.args(args);
        let limit = test_limit().unwrap_or(limit);
        let reply =
            run_vault_command_interruptibly(command, None, limit, self.deadline, interrupted)
                .map_err(|error| match error {
                    RunError::Interrupted => Error::VaultProcess(error),
                    _ => Error::Vault,
                })?;
        if interrupted.is_some() && crate::terminal_echo::was_interrupted(reply.status) {
            return Err(Error::VaultProcess(RunError::Interrupted));
        }
        if reply.vault_password_locked() {
            return Err(Error::VaultLocked);
        }
        if !reply.status.success() {
            return Err(match reply.status.code() {
                Some(7) => Error::VaultDeclined,
                Some(8) => Error::VaultCannotAsk,
                _ => Error::VaultRefused,
            });
        }
        Ok(reply.stdout)
    }

    /// Whether the vault asks the person before a command makes a key or a grant. A vault that
    /// doesn't tell, or can't, counts as no: the command itself then says what is wrong.
    pub fn asks_before_changes(&self) -> bool {
        self.run(&["status", "--json"], VAULT_ANSWERS)
            .ok()
            .and_then(|status| serde_json::from_slice::<serde_json::Value>(&status).ok())
            .is_some_and(|status| status["safety"]["terminal_widening"] == "approve")
    }

    /// Every grant of the vault, as the table that `ck auth grants` prints.
    pub fn grants(&self) -> Result<String, Error> {
        let table = self.run(&["grants"], VAULT_ANSWERS)?;
        Ok(String::from_utf8_lossy(&table).into_owned())
    }

    /// Lets `principal` use this key for one operation. The vault may ask the person first, so
    /// the caller shows `VAULT_MAY_ASK` before.
    pub fn grant(&self, principal: &str, operation: &str) -> Result<(), Error> {
        self.run(
            &[
                "grant",
                "--principal",
                principal,
                "--selector-kind",
                "exact",
                "--selector",
                &self.id,
                "--operation",
                operation,
            ],
            PERSON_ANSWERS,
        )?;
        Ok(())
    }

    fn vault(&self) -> Vault<'_> {
        Vault {
            helper: &self.helper,
            deadline: self.deadline,
        }
    }

    /// Reports whether the vault key this command signs with is the key the machine
    /// metadata records. A different key would produce transcripts naming another
    /// device, so the command refuses before it asks a person for a code.
    pub fn is_key(&self, expected_public_hex: &str) -> Result<bool, Error> {
        crate::machine::unhex(expected_public_hex, 32)?;
        Ok(crate::machine_signer::MachineSigner::public_key(self)? == expected_public_hex)
    }

    /// Lets Connected Devices read this key's public half. Its pair proofs read the vault
    /// key from the vault itself and refuse a caller-supplied key that differs, so a
    /// pair login grants it before asking for proofs. The vault treats an existing
    /// identical grant as already done, and read on a signing key serves only
    /// `credential.public_key`.
    pub fn grant_connected_devices_read(&self) -> Result<(), Error> {
        self.grant("reserved:callosum", "read")
    }

    /// This key's public half. The key is made first if it doesn't exist. The vault may ask the
    /// person before it makes one, so `announce` shows `VAULT_MAY_ASK` then.
    pub fn ensure_key(&self, announce: impl FnOnce()) -> Result<String, Error> {
        let present = self.present()?;
        if !present {
            announce();
            let output = self.run(
                &["mint-signing-key", "--id", &self.id, "--operator-sign"],
                PERSON_ANSWERS,
            )?;
            let text = std::str::from_utf8(&output).map_err(|_| Error::Vault)?;
            let public = text
                .lines()
                .filter_map(|l| l.strip_prefix("public_key_hex "))
                .collect::<Vec<_>>();
            let ids = text
                .lines()
                .filter_map(|l| l.strip_prefix("key_id "))
                .collect::<Vec<_>>();
            if public.len() != 1
                || ids.len() != 1
                || unhex(public[0], 32).is_err()
                || unhex(ids[0], 8).is_err()
            {
                return Err(Error::Vault);
            }
            let discovered = self.public_key()?;
            if discovered != public[0] {
                return Err(Error::Vault);
            }
            return Ok(discovered);
        }
        self.public_key()
    }

    pub(crate) fn sign_device_approval_interruptibly(
        &self,
        payload: &[u8],
        interrupted: &AtomicBool,
    ) -> Result<Signature, Error> {
        self.sign_with_limit(payload, PERSON_ANSWERS, true, Some(interrupted))
    }

    fn sign_with_limit(
        &self,
        payload: &[u8],
        limit: Duration,
        approval: bool,
        interrupted: Option<&AtomicBool>,
    ) -> Result<Signature, Error> {
        let mut command = self.command()?;
        command.args(["sign", "--id", &self.id, "--payload-file", "-"]);
        let reply = run_sign_command(command, payload, limit, self.deadline, interrupted).map_err(
            |error| match error {
                RunError::Timeout | RunError::OutputLimit(_) | RunError::Interrupted => {
                    Error::VaultProcess(error)
                }
                _ => Error::Vault,
            },
        )?;
        if reply.vault_password_locked() {
            return Err(Error::VaultLocked);
        }
        if !reply.status.success() {
            if approval {
                if crate::terminal_echo::was_interrupted(reply.status) {
                    return Err(Error::VaultProcess(RunError::Interrupted));
                }
                match reply.status.code() {
                    Some(7) => return Err(Error::ApprovalVerificationDeclined),
                    Some(8) => return Err(Error::ApprovalVerificationUnavailable),
                    _ => {}
                }
            }
            // Only a vault that lists its keys without this one proves that it is gone.
            let gone = if machine_key_number(&self.id).is_ok() {
                match self.present_interruptibly(interrupted) {
                    Ok(present) => !present,
                    Err(error @ Error::VaultProcess(RunError::Interrupted)) => return Err(error),
                    Err(_) => false,
                }
            } else {
                false
            };
            return Err(if gone {
                Error::VaultKeyGone
            } else {
                Error::Vault
            });
        }
        if reply.stdout.len() > 8192 {
            return Err(Error::Vault);
        }
        parse_signature(&reply.stdout, payload)
    }
}

fn vault_version(output: &[u8]) -> Option<(u32, u32, u32)> {
    let text = std::str::from_utf8(output).ok()?.trim();
    let mut words = text.split_ascii_whitespace();
    if words.next()? != "ck-auth" {
        return None;
    }
    let mut parts = words.next()?.split('.');
    let mut number = || {
        let part = parts.next()?;
        if part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        part.parse().ok()
    };
    let version = (number()?, number()?, number()?);
    if parts.next().is_some() {
        return None;
    }
    if let Some(commit) = words.next() {
        if commit.strip_prefix('(')?.strip_suffix(')')?.is_empty() || words.next().is_some() {
            return None;
        }
    }
    Some(version)
}

#[cfg(test)]
type TestSignRunner =
    Box<dyn FnOnce(Command, &[u8], Duration) -> Result<crate::helper_io::CheckedReply, RunError>>;

#[cfg(test)]
thread_local! {
    static TEST_SIGN_RUNNER: std::cell::RefCell<Option<TestSignRunner>> = std::cell::RefCell::new(None);
}

fn run_sign_command(
    command: Command,
    payload: &[u8],
    limit: Duration,
    deadline: Option<std::time::Instant>,
    interrupted: Option<&AtomicBool>,
) -> Result<crate::helper_io::CheckedReply, RunError> {
    #[cfg(test)]
    let command = match TEST_SIGN_RUNNER.with(|runner| runner.borrow_mut().take()) {
        Some(runner) => return runner(command, payload, limit),
        None => command,
    };
    run_vault_command_interruptibly(command, Some(payload), limit, deadline, interrupted)
}

/// Tests of a vault that never answers don't wait for minutes.
fn test_limit() -> Option<Duration> {
    #[cfg(feature = "test-seam")]
    if let Ok(ms) = std::env::var("CK_ACCOUNT_TEST_VAULT_TIMEOUT_MS") {
        return ms.parse().ok().map(Duration::from_millis);
    }
    None
}

fn vault_error(error: crate::relay::Error) -> Error {
    match error {
        crate::relay::Error::Helper { message } => message.into(),
        _ => Error::Vault,
    }
}

impl MachineSigner for VaultSigner {
    fn credential_id(&self) -> &str {
        &self.id
    }
    fn public_key(&self) -> Result<String, Error> {
        Ok(self
            .sign(b"cortexkit-machine-key-discovery|v1")?
            .public_key_hex)
    }

    fn sign(&self, payload: &[u8]) -> Result<Signature, Error> {
        self.sign_with_limit(payload, Duration::from_secs(30), false, None)
    }

    fn sign_device_approval(&self, payload: &[u8]) -> Result<Signature, Error> {
        self.sign_with_limit(payload, PERSON_ANSWERS, true, None)
    }
}

pub fn machine_key_number(id: &str) -> Result<u64, Error> {
    let number = id
        .strip_prefix("signing:ck-account-machine:")
        .ok_or(Error::Invalid)?;
    let n: u64 = number.parse().map_err(|_| Error::Invalid)?;
    if n == 0 || n.to_string() != number {
        return Err(Error::Invalid);
    }
    Ok(n)
}

pub fn parse_signature(bytes: &[u8], payload: &[u8]) -> Result<Signature, Error> {
    // Exactly one JSON line; serde also rejects duplicates, unknown fields and trailing data.
    let line = bytes.strip_suffix(b"\n").unwrap_or(bytes);
    if line.contains(&b'\n') || line.contains(&b'\r') {
        return Err(Error::Vault);
    }
    let reply: Signature = serde_json::from_slice(line).map_err(|_| Error::Vault)?;
    unhex(&reply.key_id, 8)?;
    let public: [u8; 32] = unhex(&reply.public_key_hex, 32)?
        .try_into()
        .map_err(|_| Error::Vault)?;
    let signature =
        EdSignature::from_slice(&unhex(&reply.signature_hex, 64)?).map_err(|_| Error::Vault)?;
    let key = VerifyingKey::from_bytes(&public).map_err(|_| Error::Vault)?;
    key.verify_strict(payload, &signature)
        .map_err(|_| Error::Vault)?;
    if hex(key.as_bytes()) != reply.public_key_hex {
        return Err(Error::Vault);
    }
    Ok(reply)
}

#[cfg(all(test, feature = "test-seam", unix))]
mod approval_signing_tests {
    use super::*;
    use std::os::unix::process::ExitStatusExt;

    fn answer_after(seconds: u64) {
        TEST_SIGN_RUNNER.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(move |command, payload, limit| {
                assert_eq!(command.get_program(), std::ffi::OsStr::new("fake-vault"));
                assert_eq!(
                    command.get_args().collect::<Vec<_>>(),
                    ["sign", "--id", KEY_ID, "--payload-file", "-"]
                );
                if Duration::from_secs(seconds) >= limit {
                    return Err(RunError::Timeout);
                }
                let key = SigningKey::from_bytes(&[9; 32]);
                let signature = key.sign(payload);
                let stdout = serde_json::to_vec(&serde_json::json!({
                    "key_id": "0123456789abcdef",
                    "public_key_hex": hex(key.verifying_key().as_bytes()),
                    "signature_hex": hex(&signature.to_bytes()),
                }))
                .unwrap();
                Ok(crate::helper_io::CheckedReply {
                    status: std::process::ExitStatus::from_raw(0),
                    stdout: Zeroizing::new(stdout),
                    matched: false,
                    only_line: false,
                    stderr_empty: true,
                })
            }));
        });
    }

    #[test]
    fn approval_waits_for_an_answer_after_thirty_seconds() {
        let signer = VaultSigner::new("fake-vault".into());
        answer_after(31);
        assert!(signer.sign_device_approval(b"approval").is_ok());
    }

    #[test]
    fn ordinary_signature_still_times_out_at_thirty_seconds() {
        let signer = VaultSigner::new("fake-vault".into());
        answer_after(31);
        assert!(matches!(
            signer.sign(b"ordinary"),
            Err(Error::VaultProcess(RunError::Timeout))
        ));
    }

    #[test]
    fn older_vault_signs_approval_immediately() {
        let signer = VaultSigner::new("fake-vault".into());
        answer_after(0);
        assert!(signer.sign_device_approval(b"approval").is_ok());
    }
}
