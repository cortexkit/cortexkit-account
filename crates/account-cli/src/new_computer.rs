//! `ck account login --pair --json --new`: a new computer gets into its owner's account by a code
//! that a device of the owner scans. Nobody signs in here.
//!
//! The account service carries five messages between this computer and that device, and Connected
//! Devices writes and reads them. This program asks for the request and shows the code, passes the
//! messages on, and after the approval joins with the credentials that the service gives, exactly as
//! after a sign-in (`pair_login.rs`).
//!
//! Until the last message of this computer leaves, no account has changed, and an end of the program
//! withdraws the request. From then on the device can approve, so the run is saved before
//! (`new_computer/saved.rs`), and a later run asks the service what became of it.
//!
//! A computer on another network than the device has to wait. The service then gives no credentials
//! before the time has come, whatever the clock of this computer says. Connected Devices starts
//! `ck account login --pair --resume` in the background afterwards.

mod accept;
mod clock;
mod ending;
mod lines;
mod refusal;
mod saved;
mod service;
mod steps;

use std::{
    cell::{Cell, RefCell},
    path::PathBuf,
    time::Duration,
};

use zeroize::Zeroizing;

pub use accept::accept;
pub use ending::{End, Ending};
pub use refusal::Refusal;

use clock::Clock;
use lines::{write, Joined, Line};
use saved::SavedRun;
use service::{again_after, is_conflict, is_gone, pause, Adds, Approved, Keys};
use steps::{Decision, Join, Start, StepFailure, Steps};

use crate::{
    client::{AccountClient, ClientError},
    connected_devices::{ConnectedDevices, StepError},
    devices::Terminal,
    enrollment_state,
    machine::{self, ConfirmedEnrollment, Error, Machine, Paths},
    machine_signer::{MachineSigner, VaultSigner},
    pair_login::{self, PairError, Rendezvous, SignedIn, Staged},
};

/// How long the service keeps a request. It decides; this is only for when it can't be asked.
const LIFETIME: Duration = Duration::from_secs(10 * 60);
/// A new code comes this long before the end of the one on the screen.
const RENEW_BEFORE: Duration = Duration::from_secs(15);
/// The longest that the service lets a question wait.
const LONG_WAIT_S: u64 = 20;
/// How long an approval may take after the last message, before the page says that the device is
/// waited for.
const APPROVAL_IS_LATE: Duration = Duration::from_secs(8);
const PAUSE_WITHOUT_NETWORK: Duration = Duration::from_secs(30);
/// How often a lost answer is asked for again before the person hears of it.
const REPEATS: u32 = 4;
/// How long the end of the program may take to withdraw the request.
const GIVE_UP_TIME: Duration = Duration::from_secs(5);

/// What the code is for.
pub struct Computer {
    pub name: String,
    pub machine_key_id: String,
    pub machine_public: String,
    /// The account that this computer is in already, connected with nothing.
    pub connect_only: Option<String>,
    pub account_name: Option<String>,
}

pub enum Answer {
    /// This computer is in the account, and the last line is written.
    Done,
    /// An earlier sign-in of this computer was approved meanwhile. The caller finishes that one.
    EarlierSignIn,
    /// Nothing is left of the saved run, so it's a computer without one.
    StartOver,
}

/// What became of a sign-in that this computer still waits with.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Earlier {
    None,
    Waits,
    Approved,
    Over,
}

/// A code that is or was on the screen.
struct Round<'a> {
    keys: Keys,
    service: Adds<'a>,
    material: crate::connected_devices::Material,
    /// When the request was sent. The service counts its ten minutes from a little later, so a new
    /// code that is timed by this never comes too late.
    sent_at: Duration,
    /// A device has the request already.
    taken: bool,
}

enum Exchange {
    /// Saved, and the device can approve now.
    Stored(Box<SavedRun>),
    /// The code is used up or ran out.
    Again {
        withdraw: bool,
    },
    Renew,
}

/// How a saved run goes on after the last message.
enum Receipt {
    Approved(Approved),
    /// The device had nothing to ask the service for.
    ConnectOnly,
    RanOut,
}

pub struct NewComputer<'a> {
    client: &'a AccountClient,
    paths: &'a Paths,
    registration: PathBuf,
    saved: PathBuf,
    steps: Steps,
    clock: Clock,
    /// The requests that an end of the program has to withdraw, with the service they're at.
    live: RefCell<Vec<(Keys, Option<String>)>>,
    /// The run is saved, so its request has to outlive the program.
    kept: Cell<bool>,
    quiet: bool,
}

impl<'a> NewComputer<'a> {
    /// `quiet` is for the background, which writes no lines.
    pub fn new(client: &'a AccountClient, paths: &'a Paths, quiet: bool) -> Result<Self, Error> {
        Ok(Self {
            client,
            paths,
            registration: enrollment_state::registration_path()?,
            saved: saved::path()?,
            steps: Steps,
            clock: Clock::new(),
            live: RefCell::default(),
            kept: Cell::new(false),
            quiet,
        })
    }

    fn line(&self, line: &Line<'_>) -> Result<(), Refusal> {
        if self.quiet {
            return Ok(());
        }
        Ok(write(line)?)
    }

    fn joined<'l>(&self, run: &'l SavedRun, accepted: bool) -> Joined<'l> {
        Joined {
            account: &run.account,
            account_name: run.account_name.as_deref(),
            by: run.by.as_deref(),
            waits_until_ms: run.waits_until_ms,
            works_with: &run.works_with,
            accepted,
        }
    }

    // ---- The code ----

    /// Shows codes until a device has decided about one of them.
    pub async fn show_codes(
        &self,
        computer: &Computer,
        signer: &VaultSigner,
        terminal: &impl Terminal,
    ) -> Result<Answer, Refusal> {
        let mut on_screen: Option<Round<'_>> = None;
        let mut first = true;
        loop {
            if self.earlier_sign_in(signer).await == Earlier::Approved {
                self.give_up().await;
                return Ok(Answer::EarlierSignIn);
            }
            let round = self.next_code(computer, on_screen.take(), first).await?;
            first = false;
            match self.exchange(computer, &round).await? {
                Exchange::Renew => on_screen = Some(round),
                Exchange::Again { withdraw } => self.end(&round, withdraw).await,
                Exchange::Stored(mut run) => {
                    let receipt = self.after_last_message(&run, &round.service).await?;
                    match receipt {
                        Receipt::RanOut => {
                            self.forget()?;
                            self.end(&round, false).await;
                        }
                        Receipt::Approved(approved) => {
                            return self
                                .added(&mut run, approved, false, signer, terminal)
                                .await;
                        }
                        Receipt::ConnectOnly => return self.connected_only(&mut run, false),
                    }
                }
            }
        }
    }

    /// Makes a request and puts its code on the screen. The code before (`old`) is still there
    /// until then, and stays if a device has taken it meanwhile.
    async fn next_code<'s>(
        &'s self,
        computer: &Computer,
        old: Option<Round<'s>>,
        first: bool,
    ) -> Result<Round<'s>, Refusal> {
        loop {
            let keys = Keys::new();
            self.live.borrow_mut().push((keys.clone(), None));
            if self.steps.status(&self.clock).await?.new_needs_confirm {
                self.line(&Line::Confirm)?;
            }
            let start = Start {
                request: &keys.request,
                machine_key_id: &computer.machine_key_id,
                machine_public_key: &computer.machine_public,
                name: &computer.name,
                system: machine::build_platform(),
                connect_only: computer.connect_only.is_some(),
            };
            let started = match self.steps.start(&start, &self.clock).await {
                Err(StepFailure::Step(StepError::Refused { code, .. }))
                    if code == "already_connected" && computer.connect_only.is_some() =>
                {
                    return Err(Refusal::AlreadyAdded {
                        account: computer.connect_only.clone().unwrap_or_default(),
                        account_name: computer.account_name.clone(),
                    });
                }
                started => started?,
            };
            let service = Adds::new(&started.material.rendezvous_url, &self.clock)?;
            self.at_the_service(&keys, &started.material.rendezvous_url);
            let sent_at = self.clock.now();
            let opened = match service.open(&keys, &started.m0, REPEATS).await {
                Ok(opened) => opened,
                // A computer whose code was there before can have lost its network for a while,
                // for example because it slept. The page takes the old code away by itself.
                Err(error) if !first && can_pass(&error) => {
                    self.steps.stop(&keys.request).await;
                    self.live
                        .borrow_mut()
                        .retain(|(live, _)| live.request != keys.request);
                    let wait = again_after(&error, 0).unwrap_or(PAUSE_WITHOUT_NETWORK);
                    self.clock.sleep(wait.max(PAUSE_WITHOUT_NETWORK)).await;
                    continue;
                }
                Err(error) => return Err(error.into()),
            };
            service.show_other_address(&keys, &opened);
            let code = self.steps.code(&keys.request, &opened.find).await?;
            let round = Round {
                keys,
                service,
                material: started.material,
                sent_at,
                taken: false,
            };
            if let Some(mut old) = old {
                if self.has_a_device(&old).await {
                    self.end(&round, true).await;
                    old.taken = true;
                    return Ok(old);
                }
                self.show(computer, &code, opened.expires_at_ms)?;
                self.end(&old, true).await;
            } else {
                self.show(computer, &code, opened.expires_at_ms)?;
            }
            return Ok(round);
        }
    }

    fn show(
        &self,
        computer: &Computer,
        code: &steps::Code,
        expires_at_ms: u64,
    ) -> Result<(), Refusal> {
        self.line(&Line::Add {
            digits: &code.digits,
            qr: &code.qr,
            expires_at_ms,
            sensitive: true,
            connect_only: computer.connect_only.is_some(),
        })
    }

    fn at_the_service(&self, keys: &Keys, origin: &str) {
        for (live, at) in self.live.borrow_mut().iter_mut() {
            if live.request == keys.request {
                *at = Some(origin.to_owned());
            }
        }
    }

    async fn has_a_device(&self, round: &Round<'_>) -> bool {
        let view = round.service.read(&round.keys, 0, 0).await;
        view.is_ok_and(|view| view.state == "taken")
    }

    /// A code that is over. `withdraw` says that the service can still have the request.
    async fn end(&self, round: &Round<'_>, withdraw: bool) {
        if withdraw {
            round.service.withdraw(&round.keys).await;
        }
        self.steps.stop(&round.keys.request).await;
        self.live
            .borrow_mut()
            .retain(|(keys, _)| keys.request != round.keys.request);
    }

    /// Withdraws everything that nobody can approve yet. A saved run stays.
    pub async fn give_up(&self) {
        if self.kept.get() {
            return;
        }
        let live = std::mem::take(&mut *self.live.borrow_mut());
        let withdraw = async {
            for (keys, origin) in live {
                if let Some(service) = origin.and_then(|at| Adds::new(&at, &self.clock).ok()) {
                    service.withdraw(&keys).await;
                }
                self.steps.stop(&keys.request).await;
            }
        };
        let _ = tokio::time::timeout(GIVE_UP_TIME, withdraw).await;
    }

    // ---- The five messages ----

    async fn exchange(&self, computer: &Computer, round: &Round<'_>) -> Result<Exchange, Refusal> {
        let (keys, service) = (&round.keys, &round.service);
        let again = Ok(Exchange::Again { withdraw: true });
        let gone = Ok(Exchange::Again { withdraw: false });
        let Some(m1) = self.first_message(round).await? else {
            let used = self.clock.now() - round.sent_at;
            return if used >= LIFETIME {
                gone
            } else {
                Ok(Exchange::Renew)
            };
        };
        let m1 = match m1 {
            First::Message(m1) => m1,
            First::Over => return gone,
        };
        // Whatever goes wrong with it, this code can't be used a second time.
        let Ok(Some(m2)) = self.steps.message(&keys.request, &m1).await else {
            return again;
        };
        self.line(&Line::Taken)?;
        if !self.deliver(round, 2, &m2).await? {
            return gone;
        }
        let mut tries = 0;
        let m3 = loop {
            match service.read(keys, 1, LONG_WAIT_S).await {
                Ok(mut view) => {
                    tries = 0;
                    if let Some(m3) = view.message(3) {
                        break m3;
                    }
                    match view.state.as_str() {
                        "declined" => return Err(Refusal::NotAdded),
                        "taken" => {}
                        _ => return gone,
                    }
                }
                Err(error) if is_gone(&error) => return gone,
                Err(error) => {
                    let Some(wait) = again_after(&error, tries) else {
                        return Err(error.into());
                    };
                    if self.clock.now() - round.sent_at >= LIFETIME {
                        return gone;
                    }
                    self.clock.sleep(wait).await;
                    tries += 1;
                }
            }
        };
        let approval = match self.steps.decision(&keys.request, &m3).await {
            Ok(Decision::Approved(approval)) => approval,
            Ok(Decision::Declined) => return Err(Refusal::NotAdded),
            Ok(Decision::UsedUp) | Err(_) => return again,
        };
        if computer
            .connect_only
            .as_ref()
            .is_some_and(|own| *own != approval.account)
        {
            return Err(Refusal::AccountsDiffer);
        }
        let run = SavedRun {
            request: keys.request.clone(),
            bearer: keys.bearer.clone(),
            m4: approval.m4,
            account: approval.account,
            account_name: computer.account_name.clone(),
            by: approval.by,
            works_with: not_connected(approval.works_with),
            waits_until_ms: approval
                .waits_until_ms
                .filter(|_| computer.connect_only.is_some()),
            connect_only: computer.connect_only.is_some(),
            name: computer.name.clone(),
            machine_key_id: computer.machine_key_id.clone(),
            machine_public: computer.machine_public.clone(),
            material: round.material.clone(),
            added: false,
            joining: false,
            joined: false,
        };
        // The device approves only after the next message, so nothing is lost before this.
        run.save(&self.saved)?;
        self.kept.set(true);
        Ok(Exchange::Stored(Box::new(run)))
    }

    /// The first message of a device, or `None` when it's time for a new code.
    async fn first_message(&self, round: &Round<'_>) -> Result<Option<First>, Refusal> {
        let mut taken = round.taken;
        let mut tries = 0;
        loop {
            let asked_at = self.clock.now();
            let used = asked_at - round.sent_at;
            let left = (LIFETIME - RENEW_BEFORE).saturating_sub(used);
            if (!taken && left.is_zero()) || used >= LIFETIME {
                return Ok(None);
            }
            let wait_s = if taken {
                LONG_WAIT_S
            } else {
                left.as_secs().clamp(1, LONG_WAIT_S)
            };
            match round.service.read(&round.keys, 0, wait_s).await {
                Ok(mut view) => {
                    tries = 0;
                    if let Some(m1) = view.message(1) {
                        return Ok(Some(First::Message(m1)));
                    }
                    let before = taken;
                    match view.state.as_str() {
                        "open" => {}
                        "taken" => taken = true,
                        _ => return Ok(Some(First::Over)),
                    }
                    // A service that answers at once without any news isn't asked without a pause.
                    if taken == before && self.clock.now() - asked_at < pause(0) {
                        self.clock.sleep(pause(0)).await;
                    }
                }
                Err(error) if is_gone(&error) => return Ok(Some(First::Over)),
                Err(error) => {
                    let Some(wait) = again_after(&error, tries) else {
                        return Err(error.into());
                    };
                    self.clock.sleep(wait).await;
                    tries += 1;
                }
            }
        }
    }

    /// Sends a message, again and again with the same bytes if its answer got lost. False means that
    /// the exchange is over.
    async fn deliver(&self, round: &Round<'_>, n: u8, message: &str) -> Result<bool, Refusal> {
        let mut tries = 0;
        loop {
            match round.service.send_message(&round.keys, n, message).await {
                Ok(()) => return Ok(true),
                Err(error) if is_gone(&error) || is_conflict(&error) => return Ok(false),
                Err(error) => {
                    let Some(wait) = again_after(&error, tries) else {
                        return Err(error.into());
                    };
                    if self.clock.now() - round.sent_at >= LIFETIME {
                        return Ok(false);
                    }
                    self.clock.sleep(wait).await;
                    tries += 1;
                }
            }
        }
    }

    /// Sends the last message and waits until the device has told the service. Only the service
    /// ends this, because until then the approval can still come.
    async fn after_last_message(
        &self,
        run: &SavedRun,
        service: &Adds<'_>,
    ) -> Result<Receipt, Refusal> {
        let keys = run.keys();
        let mut tries = 0;
        loop {
            match service.send_message(&keys, 4, &run.m4).await {
                Ok(()) => break,
                // Its state says why.
                Err(error) if is_conflict(&error) => break,
                Err(error) if is_gone(&error) => return Ok(Receipt::RanOut),
                Err(error) => match again_after(&error, tries) {
                    Some(wait) => {
                        self.clock.sleep(wait).await;
                        tries += 1;
                    }
                    None => return Err(error.into()),
                },
            }
        }
        if run.connect_only {
            return Ok(Receipt::ConnectOnly);
        }
        let sent_at = self.clock.now();
        let (mut told, mut tries) = (false, 0);
        loop {
            let asked_at = self.clock.now();
            let late_in = APPROVAL_IS_LATE.saturating_sub(asked_at - sent_at);
            if !told && late_in.is_zero() {
                self.line(&Line::Waiting {
                    waits_for: "device",
                    by: run.by.as_deref(),
                })?;
                told = true;
            }
            let wait_s = if told {
                LONG_WAIT_S
            } else {
                late_in.as_secs().max(1)
            };
            match service.read(&keys, 4, wait_s).await {
                Ok(view) => {
                    tries = 0;
                    match (view.state.as_str(), view.add) {
                        ("approved", Some(approved)) => return Ok(Receipt::Approved(approved)),
                        ("declined", _) => {
                            self.forget()?;
                            return Err(Refusal::NotAdded);
                        }
                        ("ended", _) => {
                            self.forget()?;
                            return Err(Refusal::TakenBack);
                        }
                        _ => {}
                    }
                    if self.clock.now() - asked_at < pause(0) {
                        self.clock.sleep(pause(0)).await;
                    }
                }
                Err(error) if is_gone(&error) => return Ok(Receipt::RanOut),
                Err(error) => {
                    let Some(wait) = again_after(&error, tries) else {
                        return Err(error.into());
                    };
                    self.clock.sleep(wait).await;
                    tries += 1;
                }
            }
        }
    }

    fn forget(&self) -> Result<(), Refusal> {
        saved::forget(&self.saved)?;
        self.kept.set(false);
        Ok(())
    }

    // ---- After the approval ----

    fn connected_only(&self, run: &mut SavedRun, accepted: bool) -> Result<Answer, Refusal> {
        (run.added, run.joined) = (true, true);
        run.save(&self.saved)?;
        self.line(&Line::Added(self.joined(run, accepted)))?;
        self.line(&Line::Done(self.joined(run, accepted)))?;
        Ok(Answer::Done)
    }

    /// `accepted` says that somebody has accepted the account here already, which is possible while
    /// this computer still waits.
    async fn added(
        &self,
        run: &mut SavedRun,
        approved: Approved,
        accepted: bool,
        signer: &VaultSigner,
        terminal: &impl Terminal,
    ) -> Result<Answer, Refusal> {
        self.check_account(run, &approved).await?;
        run.added = true;
        run.account_name = approved.account_name.clone().or(run.account_name.take());
        // The service keeps the credentials back until this computer may join. Its word counts,
        // and not the clock here.
        run.waits_until_ms = approved
            .credentials
            .is_none()
            .then_some(approved.works_at_ms);
        run.save(&self.saved)?;
        self.line(&Line::Added(self.joined(run, accepted)))?;
        if approved.credentials.is_some() {
            self.join(run, Some(approved), signer, terminal).await?;
        }
        self.line(&Line::Done(self.joined(run, accepted)))?;
        Ok(Answer::Done)
    }

    /// The service could name another account than the device did. This computer then joins none.
    async fn check_account(&self, run: &SavedRun, approved: &Approved) -> Result<(), Refusal> {
        if approved.account == run.account {
            return Ok(());
        }
        self.withdraw(run).await?;
        self.steps.stop(&run.request).await;
        self.forget()?;
        Err(Refusal::AccountsDiffer)
    }

    async fn withdraw(&self, run: &SavedRun) -> Result<(), Refusal> {
        let service = Adds::new(&run.material.rendezvous_url, &self.clock)?;
        service.withdraw(&run.keys()).await;
        Ok(())
    }

    /// Joins with the credentials of the approval and brings both halves into the account. It goes
    /// on from whatever an earlier run has reached.
    async fn join(
        &self,
        run: &mut SavedRun,
        mut approved: Option<Approved>,
        signer: &VaultSigner,
        terminal: &impl Terminal,
    ) -> Result<(), Refusal> {
        let join = Join {
            inner: ConnectedDevices::default(),
            request: run.request.clone(),
        };
        let mut tries = 0;
        loop {
            match self.register(run, approved.take(), signer, &join).await {
                Ok(()) => break,
                Err(error) if tries < REPEATS && answer_is_missing(&error) => {
                    self.clock.sleep(pause(tries)).await;
                    tries += 1;
                }
                Err(error) => {
                    if is_final(&error) {
                        self.withdraw(run).await?;
                        self.forget()?;
                    }
                    return Err(error);
                }
            }
        }
        let mut own = Machine::load(&self.paths.machine)?;
        if enrollment_state::load(&self.paths.enrollment)?.is_some() {
            let waited = own
                .wait_for_join(self.client, signer, &self.paths.enrollment, terminal, &join)
                .await;
            match waited {
                Ok(()) => {}
                Err(error) if machine::request_is_over(&error, true) || ended(&error) => {
                    self.forget()?;
                    return Err(Refusal::TakenBack);
                }
                Err(error) => return Err(error.into()),
            }
        }
        (run.joined, run.waits_until_ms) = (true, None);
        if run.account_name.is_none() {
            run.account_name = name_with(self.client, &own, signer).await;
        }
        // The files of the join are what counts from here, so this may fail.
        let _ = run.save(&self.saved);
        Ok(())
    }

    /// Brings the request to join into the account, or finds that it's there already.
    async fn register(
        &self,
        run: &mut SavedRun,
        approved: Option<Approved>,
        signer: &VaultSigner,
        join: &Join,
    ) -> Result<(), Refusal> {
        if self.is_registered(run)? {
            return Ok(());
        }
        let origin = run.material.rendezvous_url.clone();
        let rendezvous = || Rendezvous::new(&origin);
        if run.joining {
            let sent = enrollment_state::load_registration(&self.registration)?.filter(|sent| {
                enrollment_state::registration_belongs_to(sent, &run.account, &run.machine_public)
            });
            if let Some(sent) = sent {
                // Its answer got lost. The service recognizes exactly these bytes.
                pair_login::send_registration(
                    self.client,
                    &rendezvous()?,
                    join,
                    &sent,
                    self.paths,
                    &self.registration,
                )
                .await?;
                if self.is_registered(run)? {
                    return Ok(());
                }
            }
        }
        let approved = match approved {
            Some(approved) => approved,
            None => {
                let service = Adds::new(&origin, &self.clock)?;
                match service.read(&run.keys(), 4, 0).await {
                    Ok(view) => view.add.ok_or(Refusal::TakenBack)?,
                    Err(error) if is_gone(&error) => return Err(Refusal::TakenBack),
                    Err(error) => return Err(error.into()),
                }
            }
        };
        self.check_account(run, &approved).await?;
        let credentials = approved
            .credentials
            .ok_or(Refusal::NotYet(Some(approved.works_at_ms)))?;
        let completed = ConfirmedEnrollment::for_account(run.account.clone(), credentials)
            .map_err(|_| Refusal::AccountsDiffer)?;
        let flow_id = completed.flow_id()?;
        let staged = Staged {
            material: run.material.clone(),
            machine_key_id: run.machine_key_id.clone(),
        };
        run.joining = true;
        run.save(&self.saved)?;
        let before = Machine::load(&self.paths.machine).ok();
        let sent = pair_login::register(
            self.client,
            &rendezvous()?,
            join,
            signer,
            &run.machine_public,
            &run.name,
            &staged,
            SignedIn {
                flow_id: &flow_id,
                completed,
            },
            self.paths,
            &self.registration,
        )
        .await;
        match sent {
            Ok(pending) if pending.device_id == run.request => Ok(()),
            Ok(_) => Err(PairError::Mismatch.into()),
            Err(error) => {
                // A sign-in that waits beside this one is still for the account it was made for.
                if let Some(before) = before.filter(|_| !error.may_be_committed()) {
                    before.save(&self.paths.machine)?;
                }
                Err(error.into())
            }
        }
    }

    /// Whether this computer has the answer to the request to join, or everything that followed.
    fn is_registered(&self, run: &SavedRun) -> Result<bool, Refusal> {
        let waits = enrollment_state::load(&self.paths.enrollment)?;
        Ok(
            waits.is_some_and(|pending| pending.device_id == run.request)
                || (run.joining && self.has_key_of(run)),
        )
    }

    fn has_key_of(&self, run: &SavedRun) -> bool {
        Machine::load(&self.paths.machine).is_ok_and(|own| {
            own.key_id.is_some()
                && own.account == run.account
                && own.public_key_hex == run.machine_public
        })
    }

    // ---- A run that was saved ----

    pub fn has_saved_run(&self) -> bool {
        saved::load(&self.saved).is_some()
    }

    /// The key that the saved run was approved with.
    pub fn saved_key_id(&self) -> Option<String> {
        saved::load(&self.saved).map(|run| run.machine_key_id)
    }

    /// Goes on with the saved run in the foreground.
    pub async fn go_on(
        &self,
        signer: &VaultSigner,
        terminal: &impl Terminal,
    ) -> Result<Answer, Refusal> {
        let Some(mut run) = saved::load(&self.saved) else {
            return Ok(Answer::StartOver);
        };
        self.kept.set(true);
        if run.joined {
            return self.show_joined(&mut run, signer).await;
        }
        let service = Adds::new(&run.material.rendezvous_url, &self.clock)?;
        if self.is_registered(&run)? || (run.joining && self.has_sent(&run)?) {
            self.line(&Line::Resumed)?;
            let accepted = self.is_accepted().await;
            self.line(&Line::Added(self.joined(&run, accepted)))?;
            self.join(&mut run, None, signer, terminal).await?;
            self.line(&Line::Done(self.joined(&run, accepted)))?;
            return Ok(Answer::Done);
        }
        let mut resumed = false;
        let mut tries = 0;
        let view = loop {
            match service.read(&run.keys(), 4, 0).await {
                Ok(view) => break Some(view),
                Err(error) if is_gone(&error) => break None,
                Err(error) => {
                    // It could have been approved, and nobody can say it now.
                    if !resumed {
                        self.line(&Line::Resumed)?;
                        resumed = true;
                    }
                    match again_after(&error, tries) {
                        Some(wait) if tries < REPEATS => {
                            self.clock.sleep(wait).await;
                            tries += 1;
                        }
                        _ => return Err(error.into()),
                    }
                }
            }
        };
        let Some(view) = view else {
            self.forget()?;
            self.steps.stop(&run.request).await;
            return if run.added {
                Err(Refusal::TakenBack)
            } else {
                Ok(Answer::StartOver)
            };
        };
        match view.state.as_str() {
            "ended" => {
                self.forget()?;
                return Err(Refusal::TakenBack);
            }
            "declined" => {
                self.forget()?;
                return Err(Refusal::NotAdded);
            }
            _ => {}
        }
        if !resumed {
            self.line(&Line::Resumed)?;
        }
        let accepted = self.is_accepted().await;
        let approved = match view.add {
            Some(approved) => approved,
            None => match self.after_last_message(&run, &service).await? {
                Receipt::Approved(approved) => approved,
                Receipt::ConnectOnly => return self.connected_only(&mut run, accepted),
                Receipt::RanOut => {
                    self.forget()?;
                    self.steps.stop(&run.request).await;
                    return Ok(Answer::StartOver);
                }
            },
        };
        self.added(&mut run, approved, accepted, signer, terminal)
            .await
    }

    /// Whether the request to join went out without an answer.
    fn has_sent(&self, run: &SavedRun) -> Result<bool, Refusal> {
        let sent = enrollment_state::load_registration(&self.registration)?;
        Ok(sent.is_some_and(|sent| {
            enrollment_state::registration_belongs_to(&sent, &run.account, &run.machine_public)
        }))
    }

    /// Both halves are in. Until somebody accepts the account here, the page is shown again.
    async fn show_joined(
        &self,
        run: &mut SavedRun,
        signer: &VaultSigner,
    ) -> Result<Answer, Refusal> {
        let removed = match Machine::load(&self.paths.machine) {
            Ok(own) if own.key_id.is_some() && own.account == run.account => {
                match own
                    .exchange(self.client, signer, machine::ACCOUNT_AUD)
                    .await
                {
                    Err(error) => {
                        machine::key_was_removed(&error) || machine::account_was_deleted(&error)
                    }
                    Ok(_) => false,
                }
            }
            Ok(_) | Err(Error::NotEnrolled) => true,
            Err(error) => return Err(error.into()),
        };
        if removed || self.is_accepted().await {
            self.forget()?;
            return Ok(Answer::StartOver);
        }
        self.line(&Line::Resumed)?;
        self.line(&Line::Added(self.joined(run, false)))?;
        self.line(&Line::Done(self.joined(run, false)))?;
        Ok(Answer::Done)
    }

    async fn is_accepted(&self) -> bool {
        let status = self.steps.status(&self.clock).await;
        status.is_ok_and(|status| status.accepted == Some(true))
    }

    /// Whether Connected Devices still waits for somebody to accept the account, although this
    /// program has nothing saved about it. Then the page is shown with what is known.
    pub async fn shows_unaccepted(
        &self,
        account: &str,
        account_name: Option<&str>,
    ) -> Result<bool, Refusal> {
        let status = self.steps.status(&self.clock).await?;
        if status.accepted != Some(false) || status.account.as_deref() != Some(account) {
            return Ok(false);
        }
        let works_with = not_connected(status.works_with);
        let joined = Joined {
            account,
            account_name,
            by: None,
            waits_until_ms: status.waits_until_ms,
            works_with: &works_with,
            accepted: false,
        };
        self.line(&Line::Resumed)?;
        self.line(&Line::Added(joined))?;
        self.line(&Line::Done(joined))?;
        Ok(true)
    }

    /// The lines at the end of a sign-in that was approved while a code was asked for.
    pub async fn show_earlier_sign_in(
        &self,
        account: &str,
        signer: &VaultSigner,
    ) -> Result<(), Refusal> {
        let own = Machine::load(&self.paths.machine)?;
        let account_name = name_with(self.client, &own, signer).await;
        let status = self.steps.quick_status().await.unwrap_or_default();
        let joined = Joined {
            account,
            account_name: account_name.as_deref(),
            by: None,
            waits_until_ms: status.waits_until_ms,
            works_with: &status.works_with,
            // Whoever signed in here has chosen the account.
            accepted: status.accepted.unwrap_or(true),
        };
        self.line(&Line::Added(joined))?;
        self.line(&Line::Done(joined))
    }

    /// Finishes the saved run without a person, once the service lets it. `None` means that there
    /// is nothing left for it to do.
    pub async fn finish_quietly(
        &self,
        signer: &VaultSigner,
        terminal: &impl Terminal,
    ) -> Result<Option<String>, Refusal> {
        let Some(mut run) = saved::load(&self.saved) else {
            return Ok(None);
        };
        self.kept.set(true);
        if run.joined {
            // Only its page is still open. The caller checks the computer like any other.
            if self.is_accepted().await {
                self.forget()?;
            }
            return Ok(None);
        }
        if !(self.is_registered(&run)? || (run.joining && self.has_sent(&run)?)) {
            let service = Adds::new(&run.material.rendezvous_url, &self.clock)?;
            let view = match service.read(&run.keys(), 4, 0).await {
                Ok(view) => view,
                Err(error) if is_gone(&error) => {
                    self.forget()?;
                    return if run.added {
                        Err(Refusal::TakenBack)
                    } else {
                        Ok(None)
                    };
                }
                Err(error) => return Err(error.into()),
            };
            match (view.state.as_str(), view.add) {
                ("ended", _) => {
                    self.forget()?;
                    return Err(Refusal::TakenBack);
                }
                ("declined", _) => {
                    self.forget()?;
                    return Err(Refusal::NotAdded);
                }
                (_, Some(approved)) => {
                    self.check_account(&run, &approved).await?;
                    if approved.credentials.is_none() {
                        return Err(Refusal::NotYet(Some(approved.works_at_ms)));
                    }
                    run.added = true;
                    self.join(&mut run, Some(approved), signer, terminal)
                        .await?;
                }
                _ => return Err(Refusal::NotYet(None)),
            }
        } else {
            self.join(&mut run, None, signer, terminal).await?;
        }
        if self.is_accepted().await {
            self.forget()?;
        }
        Ok(Some(run.account))
    }

    // ---- A sign-in of this computer that waits beside the code ----

    /// Asks once about it. No answer says nothing, and never stops a code.
    pub async fn earlier_sign_in(&self, signer: &VaultSigner) -> Earlier {
        let Ok(Some(pending)) = enrollment_state::load(&self.paths.enrollment) else {
            return Earlier::None;
        };
        let Ok(own) = Machine::load(&self.paths.machine) else {
            return Earlier::None;
        };
        if pending.check_origin(self.client).is_err()
            || !enrollment_state::belongs_to(&pending, &own)
        {
            return Earlier::Waits;
        }
        let pair = pending.pair.is_some();
        let mut waiting =
            crate::approval::Enrollment::from_stored(pending, self.paths.enrollment.clone())
                .for_machine(&own);
        match machine::read_request(&mut waiting, self.client, signer, machine::now_ms()).await {
            Ok(status) => match status.enrollment.state.as_str() {
                "active" => Earlier::Approved,
                "cancelled" => Earlier::Over,
                _ => Earlier::Waits,
            },
            Err(error) if machine::request_is_over(&error, pair) => Earlier::Over,
            Err(_) => Earlier::Waits,
        }
    }

    /// Drops a sign-in that the account has ended. This never withdraws one that still waits.
    pub fn drop_ended_sign_in(&self) -> Result<(), Error> {
        let Some(pending) = enrollment_state::load(&self.paths.enrollment)? else {
            return Ok(());
        };
        let mut own = Machine::load(&self.paths.machine)?;
        let ended =
            crate::approval::Enrollment::from_stored(pending, self.paths.enrollment.clone());
        own.drop_request(&self.paths.enrollment, &ended)
    }
}

enum First {
    Message(Zeroizing<String>),
    Over,
}

/// Before somebody has accepted the account here, this computer is connected with nobody.
fn not_connected(mut others: Vec<steps::Other>) -> Vec<steps::Other> {
    for other in &mut others {
        other.connected = false;
    }
    others
}

/// Whether a new code can be asked for later without the person.
fn can_pass(error: &ClientError) -> bool {
    again_after(error, 0).is_some()
}

/// Whether the same step can be tried again, because nobody knows what became of it or because the
/// credentials were too old.
fn answer_is_missing(error: &Refusal) -> bool {
    match error {
        Refusal::Service(ClientError::Api { code, .. })
            if matches!(code.as_str(), "auth_failed" | "signin_context_required") =>
        {
            true
        }
        Refusal::Service(error) => service::is_lost(error),
        Refusal::Pair(PairError::ReplyLost) => true,
        _ => false,
    }
}

/// Whether the approval can never lead to anything any more.
fn is_final(error: &Refusal) -> bool {
    match error {
        Refusal::Pair(PairError::EnrolledElsewhere | PairError::AlreadyOnAccount) => true,
        Refusal::Service(error) => pair_login::key_retired(error),
        Refusal::TakenBack => true,
        _ => false,
    }
}

fn ended(error: &Error) -> bool {
    matches!(
        error,
        Error::EnrollmentCancelled
            | Error::EnrollmentDeclined
            | Error::EnrollmentMissing
            | Error::RequestAccountGone(_)
    ) || machine::key_was_removed(error)
}

/// What to call the account of this computer's own key.
async fn account_name(client: &AccountClient, own: &Machine) -> Option<String> {
    let signer = VaultSigner::from_env()
        .ok()?
        .for_machine(own.vault_key_id.as_deref())
        .ok()?;
    name_with(client, own, &signer).await
}

pub async fn name_with(
    client: &AccountClient,
    own: &Machine,
    signer: &impl MachineSigner,
) -> Option<String> {
    let token = own
        .exchange(client, signer, machine::ACCOUNT_AUD)
        .await
        .ok()?;
    let account = crate::status::read_account(client, &token).await.ok()?;
    let labels = || {
        account
            .methods
            .iter()
            .filter(|method| method.kind != crate::status::MethodKind::Passkey)
            .map(|method| crate::display::text(&method.label, 254))
            .filter(|label| !label.trim().is_empty())
    };
    labels()
        .find(|label| label.contains('@'))
        .or_else(|| labels().next())
}

/// Whether somebody still has to accept the account that this computer was added to.
pub(crate) async fn waits_for_a_person() -> bool {
    let known = saved::path().ok().and_then(|path| saved::load(&path));
    if !known.is_some_and(|run| run.added) {
        return false;
    }
    let status = Steps.quick_status().await;
    status.is_some_and(|status| status.accepted == Some(false))
}
