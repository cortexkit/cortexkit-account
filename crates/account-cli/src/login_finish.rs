//! Noninteractive completion of a request that this computer already saved.

use std::{
    cell::Cell,
    time::{Duration, Instant},
};

use serde::Serialize;

use crate::{
    client::{AccountClient, ClientError},
    connected_devices::ConnectedDevices,
    devices::{DevicesError, Terminal},
    enrollment_state::{self, TransitionLock},
    join_enroll,
    machine::{self, EnrollmentProgress, Error, JoinOutcome, Machine, Paths, Quiet},
    machine_signer::VaultSigner,
    new_computer::{self, Refusal},
    pair_login::PairError,
};

const MAX_FINISH_TIME: Duration = Duration::from_secs(90);

#[derive(Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
enum Reply {
    None,
    Busy,
    Waiting {
        #[serde(skip_serializing_if = "Option::is_none")]
        by_itself_at_ms: Option<u64>,
    },
    Finished {
        account_id: String,
    },
    Unfinished,
    Cancelled,
    Unreachable,
    Failed {
        code: &'static str,
    },
}

pub async fn run(base_url: &str) -> i32 {
    let deadline = Instant::now() + finish_time();
    let quiet = Quiet {
        deadline,
        approved: Cell::new(false),
    };
    let result = tokio::time::timeout_at(deadline.into(), finish(base_url, &quiet)).await;
    let incomplete = || {
        if quiet.approved.get() {
            Reply::Unfinished
        } else {
            Reply::Unreachable
        }
    };
    let reply = match result {
        Ok(Ok(reply)) => reply,
        Err(_) => incomplete(),
        Ok(Err(Error::EnrollmentBusy)) => Reply::Busy,
        Ok(Err(
            Error::EnrollmentCancelled | Error::EnrollmentDeclined | Error::EnrollmentMissing,
        )) => Reply::Cancelled,
        Ok(Err(Error::Client(ClientError::Api {
            status: reqwest::StatusCode::CONFLICT,
            code,
            ..
        }))) if code == "enrollment_cancelled" => Reply::Cancelled,
        Ok(Err(Error::Client(ClientError::Transport(_)))) => incomplete(),
        Ok(Err(_)) if Instant::now() >= deadline => incomplete(),
        Ok(Err(error)) => Reply::Failed {
            code: failure_code(&error),
        },
    };
    println!(
        "{}",
        serde_json::to_string(&reply).expect("finish reply serialization cannot fail")
    );
    i32::from(matches!(reply, Reply::Failed { .. }))
}

fn failure_code(error: &Error) -> &'static str {
    match error {
        Error::Client(ClientError::Api { .. } | ClientError::Terminal(_)) => "service_refused",
        Error::Client(_) => "service_error",
        Error::JoinRefused { .. } | Error::JoinEnded { .. } | Error::JoinUnreadable => {
            "join_failed"
        }
        Error::Vault
        | Error::VaultLocked
        | Error::VaultKeyGone
        | Error::Helper(_)
        | Error::VaultProcess(_) => "vault_failed",
        Error::EnrollmentIdentityMismatch => "identity_mismatch",
        _ => "invalid_state",
    }
}

async fn finish(base_url: &str, quiet: &Quiet) -> Result<Reply, Error> {
    let path = enrollment_state::path()?;
    let _transition = TransitionLock::acquire(&path)?;
    let paths = Paths {
        machine: machine::state_path()?,
        enrollment: path.clone(),
    };
    // A computer that was added with a code goes first. An approval of it also ends a sign-in that
    // waits in the same file.
    let client = AccountClient::new(base_url)?;
    if let Some(finished) =
        new_computer::finish_in_background(&client, &paths, quiet, &QuietTerminal).await
    {
        return new_computer_reply(finished, quiet);
    }
    if enrollment_state::load(&path)?.is_none() {
        return Ok(connected_devices_request(quiet.deadline));
    }
    let mut machine = Machine::load(&paths.machine)?;
    let signer = VaultSigner::from_env()?
        .until(quiet.deadline)
        .for_machine(machine.vault_key_id.as_deref())?;
    let join = ConnectedDevices::until(quiet.deadline);
    Ok(
        match machine
            .wait_for_join_with(&client, &signer, &path, &QuietTerminal, &join, Some(quiet))
            .await?
        {
            JoinOutcome::Waiting(by_itself_at_ms) => Reply::Waiting { by_itself_at_ms },
            JoinOutcome::Finished => Reply::Finished {
                account_id: machine.account,
            },
            JoinOutcome::Cancelled => Reply::Cancelled,
            JoinOutcome::Unfinished => Reply::Unfinished,
        },
    )
}

fn new_computer_reply(
    finished: Result<Option<String>, Refusal>,
    quiet: &Quiet,
) -> Result<Reply, Error> {
    let incomplete = || {
        if quiet.approved.get() {
            Reply::Unfinished
        } else {
            Reply::Unreachable
        }
    };
    Ok(match finished {
        Ok(Some(account_id)) => Reply::Finished { account_id },
        Ok(None) | Err(Refusal::TakenBack | Refusal::NotAdded) => Reply::Cancelled,
        Err(Refusal::NotYet(by_itself_at_ms)) => Reply::Waiting { by_itself_at_ms },
        Err(Refusal::Unfinished) => Reply::Unfinished,
        Err(error) if error.is_without_an_answer() => incomplete(),
        Err(Refusal::Service(error)) => return Err(error.into()),
        Err(Refusal::Machine(error) | Refusal::Pair(PairError::Machine(error))) => {
            return Err(error);
        }
        Err(Refusal::AccountsDiffer) => Reply::Failed {
            code: "identity_mismatch",
        },
        Err(Refusal::Step(_)) => Reply::Failed {
            code: "join_failed",
        },
        Err(_) => Reply::Failed {
            code: "service_refused",
        },
    })
}

/// Asks once about a request to sign in only Connected Devices. It is saved in a file of its own,
/// and a computer without that file asks nothing here: `join status` calls every computer active
/// that once joined, so only the file tells a request that is finished now. What the file says
/// about a request that is over stays, so that the next login can tell the person.
///
/// The credential vault asks again after `Unreachable`, but never after `None`. So `None` is only
/// for a computer that certainly has no such request, and not for one where nobody could look.
fn connected_devices_request(deadline: Instant) -> Reply {
    use join_enroll::State;
    let Ok(path) = join_enroll::path() else {
        return Reply::Unreachable;
    };
    let saved = match join_enroll::read(&path) {
        Ok(Some(saved)) => saved,
        Ok(None) => return Reply::None,
        Err(_) => return Reply::Unreachable,
    };
    match machine::state_path().and_then(|path| Machine::load(&path)) {
        Ok(machine) if machine.key_id.is_some() && machine.account == saved.account => {}
        Ok(_) | Err(Error::NotEnrolled) => return Reply::None,
        Err(_) => return Reply::Unreachable,
    }
    let own = |request: &Option<String>| request.as_ref() == Some(&saved.enrollment_id);
    match join_enroll::ask_with_date(&ConnectedDevices::until(deadline)) {
        Ok(State::Waits { request, date }) if own(&request) => Reply::Waiting {
            by_itself_at_ms: date.map_or_else(|| saved.by_itself_at_ms(), |date| date.parse().ok()),
        },
        Ok(State::Joined { request, account })
            if own(&request) && account.as_ref() == Some(&saved.account) =>
        {
            join_enroll::remove(&path);
            Reply::Finished {
                account_id: saved.account,
            }
        }
        Ok(State::Over { request, .. }) if own(&request) => Reply::Cancelled,
        // Another request, or none, took its place.
        Ok(_) => {
            join_enroll::remove(&path);
            Reply::None
        }
        // No refusal here says that the request is over. That is `State::Over`.
        Err(_) => Reply::Unreachable,
    }
}

fn finish_time() -> Duration {
    #[cfg(feature = "test-seam")]
    if let Some(ms) = std::env::var("CK_ACCOUNT_TEST_FINISH_TIMEOUT_MS")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
    {
        return Duration::from_millis(ms).min(MAX_FINISH_TIME);
    }
    MAX_FINISH_TIME
}

pub(crate) struct QuietTerminal;

impl Terminal for QuietTerminal {
    fn prompt(&self, _: &str) -> Result<String, DevicesError> {
        Err(DevicesError::NeedsTerminal)
    }

    fn now_ms(&self) -> u64 {
        machine::now_ms()
    }

    async fn wait(&self, seconds: u64) {
        // The quiet command still sleeps for the full delay when a test records the wait.
        #[cfg(feature = "test-seam")]
        crate::devices::record_test_wait(seconds);
        tokio::time::sleep(Duration::from_secs(seconds)).await;
    }

    fn enrollment_progress(&self, _: EnrollmentProgress<'_>) -> Result<(), Error> {
        Ok(())
    }
}
