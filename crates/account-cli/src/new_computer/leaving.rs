//! What `ck account devices leave` has to undo of a code that was scanned: the request at the
//! account service, the approval that Connected Devices stores, the saved run and the page.
//!
//! The yes of the person is saved in the run before anything is withdrawn. From then on nobody joins
//! this computer with it any more: `login --finish`, `--resume` and `--new` withdraw it, too, if the
//! command itself couldn't finish.

use std::{
    cell::Cell,
    time::{Duration, Instant},
};

use super::{finish_in_background, saved, NewComputer, Refusal, SavedRun};
use crate::{
    client::AccountClient,
    devices::Terminal,
    enrollment_state::{self, SignIn},
    machine::{Error, Paths, Quiet},
};

/// How long the rest of a join may take before this computer can leave.
const JOIN_TIME: Duration = Duration::from_secs(90);

pub(crate) struct ScannedCode<'a> {
    computer: NewComputer<'a>,
    run: SavedRun,
}

impl<'a> ScannedCode<'a> {
    /// The caller holds the `TransitionLock` as long as it uses this.
    pub(crate) fn load(client: &'a AccountClient, paths: &'a Paths) -> Result<Option<Self>, Error> {
        let Some(run) = enrollment_state::load_run(&paths.enrollment)? else {
            return Ok(None);
        };
        let computer = NewComputer::new(client, paths, true)?;
        computer.kept.set(true);
        Ok(Some(Self { computer, run }))
    }

    /// The computer was in the account before, and the code was only for its connections.
    pub(crate) fn is_in_account(&self) -> bool {
        self.run.connect_only
    }

    /// The account can have let this computer in, so withdrawing the request is no longer enough.
    pub(crate) fn is_joining(&self) -> Result<bool, Refusal> {
        Ok(self.computer.is_registered(&self.run)?
            || (self.run.joining && self.computer.has_sent(&self.run)?))
    }

    pub(crate) fn is_approved(&self) -> bool {
        self.run.added
    }

    pub(crate) fn has_a_yes(&self) -> bool {
        self.run.leaving
    }

    pub(crate) fn account(&self) -> &str {
        &self.run.account
    }

    /// The person has said yes.
    pub(crate) fn leave(&mut self) -> Result<(), Refusal> {
        self.run.leaving = true;
        self.computer.save(&self.run, SignIn::Keep)
    }

    /// Whether Connected Devices has dropped the approval. It says that after a leave of which the
    /// answer got lost.
    pub(crate) async fn approval_is_gone(&self) -> bool {
        let status = self.computer.steps.status(&self.computer.clock).await;
        // Without a state it didn't really answer.
        status.is_ok_and(|status| status.accepted.is_none() && !status.state.is_empty())
    }

    /// Withdraws the request and forgets the run. An older sign-in is alone in the file again.
    pub(crate) async fn end(&self) -> Result<(), Refusal> {
        self.computer.finish_leaving(&self.run).await
    }
}

/// Brings a join to its end that broke off after the account let this computer in: only a computer
/// with its account key can take that key out again.
pub(crate) async fn finish_join(
    client: &AccountClient,
    paths: &Paths,
    terminal: &impl Terminal,
) -> Result<(), Refusal> {
    let quiet = Quiet {
        deadline: Instant::now() + JOIN_TIME,
        approved: Cell::new(true),
    };
    let finish = finish_in_background(client, paths, &quiet, terminal);
    match tokio::time::timeout_at(quiet.deadline.into(), finish).await {
        Ok(Some(Err(error))) => Err(error),
        Ok(_) => Ok(()),
        Err(_) => Err(Refusal::Unfinished),
    }
}

/// The page of a computer that has left says nothing true any more.
pub(crate) fn forget_page() -> Result<(), Error> {
    saved::forget_page(&saved::page_path()?)
}
