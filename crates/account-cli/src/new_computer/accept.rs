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
    connected_devices::{ConnectedDevices, EnrollmentQuestion, SharedPermissions, StepError},
    enrollment_state::{self, TransitionLock},
    machine::{self, Error, Machine},
};

/// How long the others get to connect before the command ends without them.
const CONNECTING: Duration = Duration::from_secs(20);
const LOOK_AGAIN: Duration = Duration::from_secs(1);
/// How long Connected Devices gets to say whether there is earlier work to ask about.
const LOOKS_FOR_WORK: Duration = Duration::from_secs(5);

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
    let status = in_account(&steps, &clock, known.as_ref()).await?;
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
        return done(json, &account, name.as_deref(), &status, false);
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
    let account = known
        .as_ref()
        .map(|known| known.account.clone())
        .or_else(|| status.account.clone())
        .ok_or(Refusal::NotInAccount)?;
    let mut last = in_account(&steps, &clock, known.as_ref()).await?;
    if last.accepted == Some(false) {
        // The yes went to another request than the one that this computer joined with.
        return Err(Refusal::StillJoining);
    }
    if last.refused.is_some() && json {
        write(&Line::Accepted { asks: false })?;
    }
    can_join(&last)?;
    let apart = !work_comes_along(json, &account).await?;
    let give_up = clock.now() + CONNECTING;
    loop {
        can_join(&last)?;
        let waits = last.waits_until_ms.is_some();
        if waits || last.works_with.iter().all(|other| other.connected) || clock.now() >= give_up {
            break;
        }
        clock.sleep(LOOK_AGAIN).await;
        if let Ok(now) = steps.status(&clock).await {
            last = now;
        }
    }
    let name = match known.and_then(|known| known.account_name) {
        Some(name) => Some(name),
        None => known_name(client, joined).await,
    };
    // A saved run stays: it is needed until the computer has joined.
    let _ = saved::forget_page(&page_path);
    done(json, &account, name.as_deref(), &last, apart)
}

/// What Connected Devices says once this computer is in the account. Somebody can be quicker than
/// the join that `login --pair --new` still makes. A yes before it would end with "done" on a
/// computer that is in no account.
async fn in_account(
    steps: &Steps,
    clock: &Clock,
    known: Option<&saved::Page>,
) -> Result<NewStatus, Refusal> {
    let give_up = clock.now() + CONNECTING;
    loop {
        let status = steps.status(clock).await?;
        // A computer in another network joins when its time has come, and an older Connected
        // Devices doesn't say anything here.
        let waits = status.waits_until_ms.is_some()
            || known.is_some_and(|known| known.waits_until_ms.is_some());
        if status.state != "none" || waits || status.refused.is_some() {
            return Ok(status);
        }
        let added = known.is_some()
            || Machine::load(&machine::state_path()?).is_ok_and(|own| own.key_id.is_some());
        if !added {
            return Err(Refusal::NotInAccount);
        }
        if clock.now() >= give_up {
            return Err(Refusal::StillJoining);
        }
        clock.sleep(LOOK_AGAIN).await;
    }
}

/// The yes of the person is saved, but it doesn't help if this computer can't join.
fn can_join(status: &NewStatus) -> Result<(), Refusal> {
    match &status.refused {
        Some((code, message)) => Err(Refusal::Machine(Error::JoinRefused {
            code: code.clone(),
            message: message.clone(),
        })),
        None => Ok(()),
    }
}

/// A computer that was in another account asks once whether its chats, saved keys and permissions
/// come along. Without a yes it works in the new account all the same, and they stay apart.
async fn work_comes_along(json: bool, account: &str) -> Result<bool, Refusal> {
    let join = ConnectedDevices::until(std::time::Instant::now() + LOOKS_FOR_WORK);
    let work = SharedPermissions::new(&join);
    let question = work.enrollment_question(account).await;
    let asks = matches!(question, Ok(EnrollmentQuestion::ConnectedDevicesAsks));
    if json {
        write(&Line::Accepted { asks })?;
        if asks {
            write(&Line::Confirm {
                about: Some("earlier_work"),
            })?;
        }
    }
    if !asks {
        // An older Connected Devices doesn't know the question and has nothing to ask.
        return Ok(true);
    }
    Ok(work.confirm_delegated(account, json).await.is_ok())
}

async fn known_name(client: &AccountClient, own: Option<&Machine>) -> Option<String> {
    account_name(client, own?).await
}

fn done(
    json: bool,
    account: &str,
    account_name: Option<&str>,
    status: &NewStatus,
    work_stays_apart: bool,
) -> Result<(), Refusal> {
    if json {
        return Ok(write(&Line::DoneAccepting {
            account,
            account_name,
            accepted: true,
            works_with: &status.works_with,
            waits_until_ms: status.waits_until_ms,
            work_stays_apart,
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
    if work_stays_apart {
        println!(
            "Its earlier work stays apart. To bring it into this account, run `ck callosum use-shared-permissions`."
        );
    }
    Ok(())
}
