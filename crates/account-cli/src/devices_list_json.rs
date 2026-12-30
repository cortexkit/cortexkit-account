//! The noninteractive list of active account computers. Unlike the text list,
//! it does not reconcile requests or read the notice inbox.

use cortexkit_cli_output::{errln, write_all};
use reqwest::{Method, StatusCode};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

use crate::{
    client::{AccountClient, ClientError},
    devices::{bind_vault_signer, computer_name, is_live_key, DevicesError, JoiningRead},
    machine::{self, Machine},
    machine_signer::VaultSigner,
    removal_checklist::pairing_fingerprint,
    status::{self, MachineKey, Report, ReportError},
};

#[derive(Serialize)]
struct Reply {
    v: u8,
    account: Option<String>,
    computers: Option<Vec<Computer>>,
    error: Option<ReportError>,
}

#[derive(Serialize)]
struct Computer {
    key_id: String,
    name: String,
    this_computer: bool,
    added_at_ms: u64,
    last_used_at_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    connected: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pairing_fingerprint: Option<String>,
}

struct Failure {
    error: ReportError,
    exit_code: i32,
}

impl Failure {
    fn signed_out() -> Self {
        Self {
            error: ReportError {
                code: "not_signed_in".into(),
                message: status::SIGNED_OUT_MESSAGE.into(),
            },
            exit_code: 0,
        }
    }

    fn from_status(report: Report) -> Self {
        let exit_code = report.exit_code();
        let error = report.error.unwrap_or_else(|| {
            let joining = report.joining.expect("a sign-in report without an error");
            ReportError {
                code: "waiting_for_approval".into(),
                message: joining.message,
            }
        });
        Self { error, exit_code }
    }

    fn unread(error: DevicesError) -> Self {
        Self::from_status(Report::unread(&error))
    }
}

/// Writes one document, even for an operational error, and returns its process exit code.
pub async fn run(base_url: &str) -> Result<i32, DevicesError> {
    let (account, result) = match machine::state_path().and_then(|path| Machine::load(&path)) {
        Ok(machine) => (
            Some(machine.account.clone()),
            computers(base_url, &machine).await,
        ),
        Err(machine::Error::NotEnrolled) => (None, Err(Failure::signed_out())),
        Err(error) => (None, Err(Failure::unread(error.into()))),
    };
    let (computers, error, exit_code) = match result {
        Ok(computers) => (Some(computers), None, 0),
        Err(failure) => (None, Some(failure.error), failure.exit_code),
    };
    let reply = Reply {
        v: 1,
        account,
        computers,
        error,
    };
    let mut line = serde_json::to_string(&reply).expect("computer list serialization cannot fail");
    line.push('\n');
    if let Err(error) = write_all(line.as_bytes()) {
        let error = DevicesError::Output(error);
        if exit_code == 0 {
            return Err(error);
        }
        errln!("ck account: {error}");
    }
    Ok(exit_code)
}

async fn computers(base_url: &str, machine: &Machine) -> Result<Vec<Computer>, Failure> {
    let refused =
        |error| Failure::from_status(status::service_failure(Report::local(machine), error));
    let client = AccountClient::new(base_url).map_err(refused)?;
    if let Some(report) = status::read_joining(&client, machine, JoiningRead::ReadOnly)
        .await
        .map_err(Failure::unread)?
    {
        return Err(Failure::from_status(report));
    }
    let key_id = machine.key_id.as_deref().ok_or_else(Failure::signed_out)?;
    let signer = VaultSigner::from_env()
        .and_then(|signer| bind_vault_signer(machine, signer))
        .map_err(|error| Failure::unread(error.into()))?;
    let jwt = machine
        .exchange(&client, &signer, machine::ACCOUNT_AUD)
        .await
        .map_err(|error| match error {
            machine::Error::Client(error) => refused(error),
            other => Failure::unread(other.into()),
        })?;
    let keys = read_keys(&client, &jwt).await.map_err(refused)?;
    Ok(keys
        .into_iter()
        .filter(|row| is_live_key(&row.key, &jwt))
        .map(|row| row.computer(key_id, &jwt))
        .collect())
}

#[derive(Deserialize)]
struct LinkedKeys {
    keys: Vec<LinkedKey>,
}

#[derive(Deserialize)]
struct LinkedKey {
    #[serde(flatten)]
    key: MachineKey,
    #[serde(default, deserialize_with = "decode_link")]
    linked: Link,
}

impl LinkedKey {
    fn computer(self, own_key: &str, jwt: &str) -> Computer {
        let (connected, pairing_fingerprint) = match self.linked {
            Link::Unknown => (None, None),
            Link::Absent => (Some(false), None),
            Link::Rendezvous(fingerprint) => (Some(true), Some(fingerprint)),
        };
        Computer {
            this_computer: own_key == self.key.key_id,
            name: computer_name(&self.key.label, jwt),
            key_id: self.key.key_id,
            added_at_ms: self.key.created_at_ms,
            last_used_at_ms: self.key.last_used_at_ms,
            connected,
            pairing_fingerprint,
        }
    }
}

#[derive(Default)]
enum Link {
    #[default]
    Unknown,
    Absent,
    Rendezvous(String),
}

fn decode_link<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Link, D::Error> {
    // Serde uses the default only for an omitted member; an explicit null means no link.
    let value = Value::deserialize(deserializer)?;
    if value.is_null() {
        return Ok(Link::Absent);
    }
    if value.get("roster").and_then(Value::as_str) == Some("rendezvous") {
        if let Some(fingerprint) = value
            .get("device_id")
            .and_then(Value::as_str)
            .and_then(pairing_fingerprint)
        {
            return Ok(Link::Rendezvous(fingerprint));
        }
    }
    Ok(Link::Unknown)
}

async fn read_keys(client: &AccountClient, jwt: &str) -> Result<Vec<LinkedKey>, ClientError> {
    let linked: Result<LinkedKeys, _> = client
        .machine_request(
            Method::GET,
            "/v1/machine/keys?linked=1",
            None,
            Some(jwt),
            None,
        )
        .await;
    match linked {
        Ok(list) => Ok(list.keys),
        Err(ClientError::Api {
            status: StatusCode::BAD_REQUEST | StatusCode::NOT_FOUND,
            ..
        }) => Ok(status::read_keys(client, jwt)
            .await?
            .keys
            .into_iter()
            .map(|key| LinkedKey {
                key,
                linked: Link::Unknown,
            })
            .collect()),
        Err(error) => Err(error),
    }
}
