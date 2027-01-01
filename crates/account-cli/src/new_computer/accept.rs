//! `ck account devices accept`: somebody at this computer has read which account it was added to,
//! and says that this is right. Before that it works with no other computer, because a stranger can
//! have scanned the code first.

use std::time::Duration;

use super::{
    account_name,
    clock::Clock,
    lines::{write, Line},
    refusal::Refusal,
    saved,
    steps::{NewStatus, StepFailure, Steps},
};
use crate::{
    client::AccountClient,
    connected_devices::StepError,
    enrollment_state::{self, TransitionLock},
    machine::{self, Machine},
};

/// How long the others get to connect before the command ends without them.
const CONNECTING: Duration = Duration::from_secs(20);
const LOOK_AGAIN: Duration = Duration::from_secs(1);

/// Repeating it does no harm and gives the same answer.
pub async fn accept(client: &AccountClient, json: bool) -> Result<(), Refusal> {
    let (steps, clock) = (Steps, Clock::new());
    let (path, page_path) = (enrollment_state::path()?, saved::page_path()?);
    let run = enrollment_state::load_run(&path)?;
    if run.as_ref().is_some_and(|run| run.leaving) {
        return Err(Refusal::NotInAccount);
    }
    if let Some(run) = &run {
        if !super::still_allowed(client, run).await? {
            return Err(Refusal::NotInAccount);
        }
    }
    let known = run
        .as_ref()
        .map(saved::SavedRun::page)
        .or_else(|| saved::load_page(&page_path));
    let status = steps.status(&clock).await?;
    let own = Machine::load(&machine::state_path()?).ok();
    let joined = own.as_ref().filter(|own| own.key_id.is_some());
    if let (None, Some(page)) = (&run, &known) {
        // Somebody can have removed it between the page and this.
        let removed = super::key_was_removed(client, joined, &page.account);
        if tokio::time::timeout(super::ANSWER, removed).await == Ok(true) {
            saved::forget_page(&page_path)?;
            return Err(Refusal::NotInAccount);
        }
    }
    let request = match (&known, status.accepted) {
        (Some(known), _) => Some(known.request.clone()),
        (None, Some(_)) => status.enrollment_id.clone(),
        (None, None) => None,
    };
    let Some(request) = request else {
        // It was added in another way, so there was never anything to accept.
        let account = match (&status.account, joined) {
            (Some(account), _) if status.state == "active" => account.clone(),
            (_, Some(own)) => own.account.clone(),
            _ => return Err(Refusal::NotInAccount),
        };
        let name = known_name(client, joined).await;
        return done(json, &account, name.as_deref(), &status);
    };
    match steps.accept(&request).await {
        Ok(()) => {}
        Err(StepFailure::Step(StepError::Refused { code, .. })) if code == "over" => {
            // If another run has the lock, that one finds out that the request is over.
            if let Ok(_lock) = TransitionLock::acquire(&path) {
                enrollment_state::forget_run(&path)?;
                saved::forget_page(&page_path)?;
            }
            return Err(Refusal::NotInAccount);
        }
        Err(error) => return Err(error.into()),
    }
    if json {
        write(&Line::Accepted)?;
    }
    let give_up = clock.now() + CONNECTING;
    let mut last = steps.status(&clock).await.unwrap_or(status);
    loop {
        let waits = last.waits_until_ms.is_some();
        if waits || last.works_with.iter().all(|other| other.connected) || clock.now() >= give_up {
            break;
        }
        clock.sleep(LOOK_AGAIN).await;
        if let Ok(now) = steps.status(&clock).await {
            last = now;
        }
    }
    let account = known
        .as_ref()
        .map(|known| known.account.clone())
        .or_else(|| last.account.clone())
        .ok_or(Refusal::NotInAccount)?;
    let name = match known.and_then(|known| known.account_name) {
        Some(name) => Some(name),
        None => known_name(client, joined).await,
    };
    // A saved run stays: it is needed until the computer has joined.
    let _ = saved::forget_page(&page_path);
    done(json, &account, name.as_deref(), &last)
}

async fn known_name(client: &AccountClient, own: Option<&Machine>) -> Option<String> {
    account_name(client, own?).await
}

fn done(
    json: bool,
    account: &str,
    account_name: Option<&str>,
    status: &NewStatus,
) -> Result<(), Refusal> {
    if json {
        return Ok(write(&Line::DoneAccepting {
            account,
            account_name,
            accepted: true,
            works_with: &status.works_with,
            waits_until_ms: status.waits_until_ms,
        })?);
    }
    println!(
        "This computer is in your account {}.",
        account_name.unwrap_or(account)
    );
    if let Some(ms) = status.waits_until_ms {
        println!(
            "For your safety it works with your other computers from {}.",
            crate::notice::local_time(ms)
        );
    }
    for other in &status.works_with {
        let state = if other.connected {
            "connected"
        } else {
            "connects when it's on"
        };
        let twins = status
            .works_with
            .iter()
            .filter(|one| one.name == other.name);
        let mark = match &other.fingerprint {
            Some(fingerprint) if twins.count() > 1 => format!(" · {}", &fingerprint[..8]),
            _ => String::new(),
        };
        println!("  {}{mark}: {state}", other.name);
    }
    Ok(())
}
