//! Long-lived machine possession proofs are signed by the claustrum credential
//! vault through ck-auth, without exporting their private key. Per-ceremony
//! step-up channel keys are generated and used only in process memory.
use std::{process::Command, time::Duration};

use ed25519_dalek::{Signature as EdSignature, Signer, SigningKey, VerifyingKey};
use rand_core::OsRng;
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::{
    helper::Helper,
    helper_io::{run_bounded, run_bounded_with, Input, RunError},
    machine::{hex, unhex, Error},
    relay_vault::Vault,
};

pub const KEY_ID: &str = "signing:ck-account-machine:1";

/// How long a vault command that may ask the person for confirmation can take.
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
        let mut ids = self.vault().inventory().map_err(vault_error)?;
        ids.retain(|id| machine_key_number(id).is_ok());
        ids.sort_unstable();
        ids.dedup();
        Ok(ids)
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
    fn run(
        &self,
        args: &[&str],
        input: Input<'_>,
        limit: Duration,
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        let mut command = self.command()?;
        command.args(args);
        let (status, stdout) =
            run_bounded_with(command, input, test_limit().unwrap_or(limit), self.deadline)
                .map_err(|_| Error::Vault)?;
        if !status.success() {
            return Err(Error::Vault);
        }
        Ok(stdout)
    }

    /// Every grant of the vault, as the table that `ck auth grants` prints.
    pub fn grants(&self) -> Result<String, Error> {
        let table = self.run(&["grants"], Input::Closed, VAULT_ANSWERS)?;
        Ok(String::from_utf8_lossy(&table).into_owned())
    }

    /// Lets `principal` use this key for one operation. With `ask`, the vault can read a
    /// person's answer from this program's input.
    pub fn grant(&self, principal: &str, operation: &str, ask: bool) -> Result<(), Error> {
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
            if ask { Input::Inherited } else { Input::Closed },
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
    pub fn grant_connected_devices_read(&self, noninteractive: bool) -> Result<(), Error> {
        // The grant must not inherit the stream caller's input: this command doesn't show the
        // vault's output, so its prompts would be invisible.
        self.grant("reserved:callosum", "read", !noninteractive)
    }

    pub fn ensure_key(&self) -> Result<String, Error> {
        let present = self.vault().present(&self.id).map_err(vault_error)?;
        if !present {
            let output = self.run(
                &["mint-signing-key", "--id", &self.id, "--operator-sign"],
                Input::Closed,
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
        let mut command = self.command()?;
        command.args(["sign", "--id", &self.id, "--payload-file", "-"]);
        let (status, stdout) = run_bounded(
            command,
            Some(payload),
            Duration::from_secs(30),
            self.deadline,
        )
        .map_err(|error| match error {
            RunError::Timeout | RunError::OutputLimit(_) => Error::VaultProcess(error),
            _ => Error::Vault,
        })?;
        if !status.success() || stdout.len() > 8192 {
            return Err(Error::Vault);
        }
        parse_signature(&stdout, payload)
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
