//! The noninteractive list of active account computers. Unlike the text list,
//! it does not reconcile requests or read the notice inbox.

use cortexkit_cli_output::{errln, write_all};
use serde::Serialize;

use crate::{
    client::AccountClient,
    connected_devices::DeviceNames,
    devices::{bind_vault_signer, is_live_key, DevicesError, JoiningRead},
    machine::{self, Machine},
    machine_signer::VaultSigner,
    removal_checklist::pairing_fingerprint,
    status::{self, Link, MachineKey, Report, ReportError},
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
    connected_name: Option<String>,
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
    let list = status::read_linked_keys(&client, &jwt)
        .await
        .map_err(refused)?;
    let names = DeviceNames::read(list.keys.iter().any(MachineKey::has_link));
    Ok(list
        .keys
        .into_iter()
        .filter(|key| is_live_key(key, &jwt))
        .map(|key| computer(key, key_id, &jwt, &names))
        .collect())
}

fn computer(key: MachineKey, own_key: &str, jwt: &str, local: &DeviceNames) -> Computer {
    let (connected, pairing_fingerprint) = match &key.linked {
        Link::Unknown => (None, None),
        Link::Absent => (Some(false), None),
        Link::Rendezvous(id) => (Some(true), pairing_fingerprint(id)),
    };
    let names = key.names(local);
    Computer {
        this_computer: own_key == key.key_id,
        name: names.account_label(&[jwt]),
        connected_name: names.connected_label(&[jwt]),
        key_id: key.key_id,
        added_at_ms: key.created_at_ms,
        last_used_at_ms: key.last_used_at_ms,
        connected,
        pairing_fingerprint,
    }
}
