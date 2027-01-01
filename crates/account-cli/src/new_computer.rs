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
//! before the time has come, whatever the clock of this computer says. The credential vault runs
//! `ck account login --finish` in the background while a run is saved, and that finishes it.
//!
//! Connected Devices stores the approval, too. It drops it only if it is told that the account
//! service called the request over, so that is never said after an answer that didn't come.

mod accept;
mod clock;
mod ending;
pub(crate) mod leaving;
mod lines;
mod open;
mod refusal;
pub(crate) mod saved;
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

pub use open::open_to_all;

use clock::Clock;
use lines::{write, Joined, Line};
use saved::{Page, SavedRun};
use service::{again_after, is_conflict, is_gone, pause, Adds, Approved, Keys};
use steps::{Decision, Join, Start, StepFailure, Steps};

use crate::{
    client::{AccountClient, ClientError},
    connected_devices::{ConnectedDevices, StepError},
    devices::{Joining, JoiningState, Terminal},
    enrollment_state::{self, SignIn},
    machine::{self, ConfirmedEnrollment, Error, JoinOutcome, Machine, Paths, Quiet},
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
/// How long the end of the program, or the next code, waits until a request is withdrawn.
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
    page: PathBuf,
    steps: Steps,
    clock: Clock,
    /// The requests that an end of the program has to withdraw.
    live: RefCell<Vec<Live>>,
    /// The run is saved, so its request has to outlive the program.
    kept: Cell<bool>,
    /// `--resume` writes no lines about this.
    silent: bool,
    /// Set if the credential vault runs this and nobody is there.
    background: Option<&'a Quiet>,
}

/// A request that isn't over.
struct Live {
    keys: Keys,
    /// The service, once it can have the request.
    origin: Option<String>,
    /// Connected Devices can have stored the approval of this request.
    stored: bool,
}

impl<'a> NewComputer<'a> {
    /// `silent` is for a run that writes no lines.
    pub fn new(client: &'a AccountClient, paths: &'a Paths, silent: bool) -> Result<Self, Error> {
        Ok(Self {
            client,
            paths,
            registration: enrollment_state::registration_path()?,
            page: saved::page_path()?,
            steps: Steps,
            clock: Clock::new(),
            live: RefCell::default(),
            kept: Cell::new(false),
            silent,
            background: None,
        })
    }

    /// Said before the vault can ask the person itself, so that the page can make room for the
    /// question. Connected Devices has its own.
    pub fn vault_may_ask(&self) -> Result<(), Refusal> {
        self.line(&Line::Confirm { about: None })
    }

    fn line(&self, line: &Line<'_>) -> Result<(), Refusal> {
        if self.silent {
            return Ok(());
        }
        Ok(write(line)?)
    }

    fn joined<'l>(&self, run: &'l SavedRun, accepted: bool) -> Joined<'l> {
        Joined {
            account: &run.account,
            account_name: run.account_name.as_deref(),
            by: run.by.as_deref(),
            by_fingerprint: run.by_fingerprint.as_deref(),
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
                Exchange::Again { withdraw } => self.end(&round, withdraw).await?,
                Exchange::Stored(mut run) => {
                    let receipt = self.after_last_message(&run, &round.service).await?;
                    match receipt {
                        Receipt::RanOut => self.over(&run).await?,
                        Receipt::Approved(approved) => {
                            return self
                                .added(&mut run, approved, false, signer, terminal)
                                .await;
                        }
                        Receipt::ConnectOnly => return self.connected_only(&run, false),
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
            self.live.borrow_mut().push(Live {
                keys: keys.clone(),
                origin: None,
                stored: false,
            });
            if self.steps.status(&self.clock).await?.new_needs_confirm {
                self.line(&Line::Confirm { about: None })?;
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
            self.change_live(&keys.request, |live| {
                live.origin = Some(started.material.rendezvous_url.clone());
            });
            let sent_at = self.clock.now();
            let opened = match service.open(&keys, &started.m0, REPEATS).await {
                Ok(opened) => opened,
                // A computer whose code was there before can have lost its network for a while,
                // for example because it slept. The page takes the old code away by itself.
                Err(error) if !first && can_pass(&error) => {
                    self.steps.stop(&keys.request).await;
                    self.no_longer_live(&keys.request);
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
                    self.end(&round, true).await?;
                    old.taken = true;
                    return Ok(old);
                }
                self.show(computer, &code, opened.expires_at_ms)?;
                self.end(&old, true).await?;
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

    fn change_live(&self, request: &str, change: impl FnOnce(&mut Live)) {
        let mut live = self.live.borrow_mut();
        if let Some(live) = live.iter_mut().find(|live| live.keys.request == request) {
            change(live);
        }
    }

    fn no_longer_live(&self, request: &str) {
        let mut live = self.live.borrow_mut();
        live.retain(|live| live.keys.request != request);
    }

    async fn has_a_device(&self, round: &Round<'_>) -> bool {
        let view = round.service.read(&round.keys, 0, 0).await;
        view.is_ok_and(|view| view.state == "taken")
    }

    /// A code that is over. `withdraw` says that the service can still have the request. After a
    /// wrong code this comes before the next one is made: only the end of the request tells the
    /// person at the other device that the digits were wrong. If it fails, the next code comes
    /// anyway.
    async fn end(&self, round: &Round<'_>, withdraw: bool) -> Result<(), Refusal> {
        let request = &round.keys.request;
        let over = !withdraw
            || tokio::time::timeout(GIVE_UP_TIME, round.service.withdraw(&round.keys))
                .await
                .unwrap_or(false);
        let is_stored = |live: &Live| live.keys.request == *request && live.stored;
        let stored = self.live.borrow().iter().any(is_stored);
        if over && stored {
            self.steps.end(request, &self.clock).await?;
        } else {
            self.steps.stop(request).await;
        }
        self.no_longer_live(request);
        Ok(())
    }

    /// Withdraws everything that nobody can approve yet. A saved run stays.
    pub async fn give_up(&self) {
        if self.kept.get() {
            return;
        }
        let live = std::mem::take(&mut *self.live.borrow_mut());
        let withdraw = async {
            for Live {
                keys,
                origin,
                stored,
            } in live
            {
                let service = origin.and_then(|at| Adds::new(&at, &self.clock).ok());
                let over = match service {
                    Some(service) => service.withdraw(&keys).await,
                    None => false,
                };
                if over && stored {
                    let _ = self.steps.end(&keys.request, &self.clock).await;
                } else {
                    self.steps.stop(&keys.request).await;
                }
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
        // An answer that doesn't come says nothing about what was stored.
        self.change_live(&keys.request, |live| live.stored = true);
        let decision = self.steps.decision(&keys.request, &m3).await;
        if matches!(decision, Ok(Decision::Declined | Decision::UsedUp)) {
            self.change_live(&keys.request, |live| live.stored = false);
        }
        let approval = match decision {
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
            by_fingerprint: approval.by_fingerprint,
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
            added_at_ms: None,
            joining: false,
            leaving: false,
        };
        // The device approves only after the next message, so nothing is lost before this.
        self.save(&run, SignIn::Keep)?;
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
                            self.over(run).await?;
                            return Err(Refusal::NotAdded);
                        }
                        ("ended", _) => {
                            self.over(run).await?;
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

    fn save(&self, run: &SavedRun, sign_in: SignIn) -> Result<(), Refusal> {
        Ok(enrollment_state::save_run(
            &self.paths.enrollment,
            run,
            sign_in,
        )?)
    }

    /// The account service has said that the request of a saved run is over. If Connected Devices
    /// can't hear it now, the run stays saved, and the next one tells it again.
    async fn over(&self, run: &SavedRun) -> Result<(), Refusal> {
        self.steps.end(&run.request, &self.clock).await?;
        self.no_longer_live(&run.request);
        enrollment_state::forget_run(&self.paths.enrollment)?;
        self.kept.set(false);
        Ok(())
    }

    /// Withdraws the request of a saved run that can't lead to anything. Without an answer of the
    /// service the run stays saved.
    async fn withdraw(&self, run: &SavedRun) -> Result<(), Refusal> {
        let service = Adds::new(&run.material.rendezvous_url, &self.clock)?;
        if service.withdraw(&run.keys()).await {
            self.over(run).await?;
        }
        Ok(())
    }

    /// Goes on with `ck account devices leave` after the person's yes.
    async fn finish_leaving(&self, run: &SavedRun) -> Result<(), Refusal> {
        let service = Adds::new(&run.material.rendezvous_url, &self.clock)?;
        if !service.withdraw(&run.keys()).await {
            return Err(Refusal::StillLeaving);
        }
        self.over(run).await?;
        Ok(saved::forget_page(&self.page)?)
    }

    /// This computer has everything it needs. From here only the page is left.
    fn ready(&self, run: &SavedRun) -> Result<(), Refusal> {
        // Without this file the page only lacks the name of the device that allowed it.
        let _ = saved::save_page(&self.page, &run.page());
        enrollment_state::forget_run(&self.paths.enrollment)?;
        self.no_longer_live(&run.request);
        Ok(())
    }

    // ---- After the approval ----

    fn connected_only(&self, run: &SavedRun, accepted: bool) -> Result<Answer, Refusal> {
        self.ready(run)?;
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
        self.approved(run, &approved).await?;
        self.line(&Line::Added(self.joined(run, accepted)))?;
        if approved.credentials.is_some() {
            self.join(run, Some(approved), signer, terminal).await?;
        }
        self.line(&Line::Done(self.joined(run, accepted)))?;
        Ok(Answer::Done)
    }

    /// Keeps what the approval says. It also ends a sign-in that waited beside it.
    async fn approved(&self, run: &mut SavedRun, approved: &Approved) -> Result<(), Refusal> {
        self.check_account(run, approved).await?;
        if let Some(quiet) = self.background {
            quiet.approved.set(true);
        }
        let account_name = approved.account_name.clone().or(run.account_name.clone());
        // The service keeps the credentials back until this computer may join. Its word counts,
        // and not the clock here.
        let waits_until_ms = approved
            .credentials
            .is_none()
            .then_some(approved.works_at_ms);
        // The vault asks more often after each change of the file, so it changes only for news.
        if !run.added || account_name != run.account_name || waits_until_ms != run.waits_until_ms {
            run.added_at_ms = run.added_at_ms.or(Some(machine::now_ms()));
            run.added = true;
            run.account_name = account_name;
            run.waits_until_ms = waits_until_ms;
            // A join that follows at once replaces the sign-in in the file. Until then it stays,
            // because the service refuses the join if that sign-in was approved first.
            let sign_in = if waits_until_ms.is_some() {
                SignIn::Drop
            } else {
                SignIn::Keep
            };
            self.save(run, sign_in)?;
        }
        Ok(())
    }

    /// The service could name another account than the device did. This computer then joins none.
    async fn check_account(&self, run: &SavedRun, approved: &Approved) -> Result<(), Refusal> {
        if approved.account == run.account {
            return Ok(());
        }
        self.withdraw(run).await?;
        Err(Refusal::AccountsDiffer)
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
            inner: match self.background {
                Some(quiet) => ConnectedDevices::until(quiet.deadline),
                None => ConnectedDevices::default(),
            },
            request: run.request.clone(),
        };
        // In the background the next run tries again.
        let repeats = if self.background.is_some() {
            0
        } else {
            REPEATS
        };
        let mut tries = 0;
        loop {
            match self.register(run, approved.take(), signer, &join).await {
                Ok(()) => break,
                Err(error) if tries < repeats && answer_is_missing(&error) => {
                    self.clock.sleep(pause(tries)).await;
                    tries += 1;
                }
                Err(error) => {
                    if is_final(&error) {
                        self.withdraw(run).await?;
                    }
                    return Err(error);
                }
            }
        }
        let mut own = Machine::load(&self.paths.machine)?;
        if enrollment_state::load(&self.paths.enrollment)?.is_some() {
            let waited = own
                .wait_for_join_with(
                    self.client,
                    signer,
                    &self.paths.enrollment,
                    terminal,
                    &join,
                    self.background,
                )
                .await;
            let taken_back = match waited {
                Ok(JoinOutcome::Finished) => false,
                Ok(JoinOutcome::Cancelled) => true,
                Ok(JoinOutcome::Waiting(_) | JoinOutcome::Unfinished) => {
                    return Err(Refusal::Unfinished);
                }
                Err(error) if machine::request_is_over(&error, true) || ended(&error) => true,
                Err(error) => return Err(error.into()),
            };
            if taken_back {
                self.over(run).await?;
                return Err(Refusal::TakenBack);
            }
        }
        run.waits_until_ms = None;
        if run.account_name.is_none() {
            run.account_name = name_with(self.client, &own, signer).await;
        }
        self.ready(run)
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
        self.save(run, SignIn::Keep)?;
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

    fn saved_run(&self) -> Option<SavedRun> {
        enrollment_state::load_run(&self.paths.enrollment)
            .ok()
            .flatten()
    }

    /// The key that the saved run was approved with.
    pub fn saved_key_id(&self) -> Option<String> {
        self.saved_run()
            .map(|run| run.machine_key_id)
            .or_else(|| saved::load_page(&self.page).map(|page| page.machine_key_id))
    }

    /// Goes on with the saved run in the foreground.
    pub async fn go_on(
        &self,
        signer: &VaultSigner,
        terminal: &impl Terminal,
    ) -> Result<Answer, Refusal> {
        let Some(mut run) = self.saved_run() else {
            return match saved::load_page(&self.page) {
                Some(page) => self.show_page(&page, signer).await,
                None => Ok(Answer::StartOver),
            };
        };
        self.kept.set(true);
        if run.leaving {
            self.finish_leaving(&run).await?;
            return Ok(Answer::StartOver);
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
            self.over(&run).await?;
            return if run.added {
                Err(Refusal::TakenBack)
            } else {
                Ok(Answer::StartOver)
            };
        };
        match view.state.as_str() {
            "ended" => {
                self.over(&run).await?;
                return Err(Refusal::TakenBack);
            }
            "declined" => {
                self.over(&run).await?;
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
                Receipt::ConnectOnly => return self.connected_only(&run, accepted),
                Receipt::RanOut => {
                    self.over(&run).await?;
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
    async fn show_page(&self, page: &Page, signer: &VaultSigner) -> Result<Answer, Refusal> {
        let removed = match Machine::load(&self.paths.machine) {
            Ok(own) if own.key_id.is_some() && own.account == page.account => {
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
            saved::forget_page(&self.page)?;
            return Ok(Answer::StartOver);
        }
        let joined = Joined {
            account: &page.account,
            account_name: page.account_name.as_deref(),
            by: page.by.as_deref(),
            by_fingerprint: page.by_fingerprint.as_deref(),
            waits_until_ms: page.waits_until_ms,
            works_with: &page.works_with,
            accepted: false,
        };
        self.line(&Line::Resumed)?;
        self.line(&Line::Added(joined))?;
        self.line(&Line::Done(joined))?;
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
        self.show_unfinished(account, account_name, status)?;
        Ok(true)
    }

    /// This computer was added, and Connected Devices still works on it, so it makes no new code.
    pub async fn show_still_joining(
        &self,
        account: &str,
        account_name: Option<&str>,
    ) -> Result<(), Refusal> {
        let status = self.steps.status(&self.clock).await?;
        self.show_unfinished(account, account_name, status)
    }

    fn show_unfinished(
        &self,
        account: &str,
        account_name: Option<&str>,
        status: steps::NewStatus,
    ) -> Result<(), Refusal> {
        let accepted = status.accepted == Some(true);
        let works_with = if accepted {
            status.works_with
        } else {
            not_connected(status.works_with)
        };
        let joined = Joined {
            account,
            account_name,
            by: None,
            by_fingerprint: None,
            waits_until_ms: status.waits_until_ms,
            works_with: &works_with,
            accepted,
        };
        self.line(&Line::Resumed)?;
        self.line(&Line::Added(joined))?;
        self.line(&Line::Done(joined))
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
            by_fingerprint: None,
            waits_until_ms: status.waits_until_ms,
            works_with: &status.works_with,
            // Whoever signed in here has chosen the account.
            accepted: status.accepted.unwrap_or(true),
        };
        self.line(&Line::Added(joined))?;
        self.line(&Line::Done(joined))
    }

    /// Finishes the saved run without a word, once the service lets it. `None` means that the
    /// request ended without an approval, or that there was no run.
    pub async fn finish_quietly(
        &self,
        signer: &VaultSigner,
        terminal: &impl Terminal,
    ) -> Result<Option<String>, Refusal> {
        let Some(mut run) = enrollment_state::load_run(&self.paths.enrollment)? else {
            return Ok(None);
        };
        self.kept.set(true);
        if run.leaving {
            self.finish_leaving(&run).await?;
            return Err(Refusal::TakenBack);
        }
        let mut credentials = None;
        if !(self.is_registered(&run)? || (run.joining && self.has_sent(&run)?)) {
            let service = Adds::new(&run.material.rendezvous_url, &self.clock)?;
            let view = match service.read(&run.keys(), 4, 0).await {
                Ok(view) => view,
                Err(error) if is_gone(&error) => return self.gone(&run).await,
                Err(error) => return Err(error.into()),
            };
            match (view.state.as_str(), view.add) {
                ("ended", _) => {
                    self.over(&run).await?;
                    return Err(Refusal::TakenBack);
                }
                ("declined", _) => {
                    self.over(&run).await?;
                    return Err(Refusal::NotAdded);
                }
                (_, Some(approved)) => {
                    self.approved(&mut run, &approved).await?;
                    if approved.credentials.is_none() {
                        return Err(Refusal::NotYet(Some(approved.works_at_ms)));
                    }
                    credentials = Some(approved);
                }
                _ => {
                    // The run before this one could have ended before its last message left.
                    match service.send_message(&run.keys(), 4, &run.m4).await {
                        Ok(()) => {}
                        Err(error) if is_conflict(&error) => {}
                        Err(error) if is_gone(&error) => return self.gone(&run).await,
                        Err(error) => return Err(error.into()),
                    }
                    if !run.connect_only {
                        return Err(Refusal::NotYet(None));
                    }
                    self.ready(&run)?;
                    return Ok(Some(run.account));
                }
            }
        } else if let Some(quiet) = self.background {
            quiet.approved.set(true);
        }
        self.join(&mut run, credentials, signer, terminal).await?;
        if self.is_accepted().await {
            saved::forget_page(&self.page)?;
        }
        Ok(Some(run.account))
    }

    /// The service doesn't have the request any more.
    async fn gone(&self, run: &SavedRun) -> Result<Option<String>, Refusal> {
        self.over(run).await?;
        if run.added {
            Err(Refusal::TakenBack)
        } else {
            Ok(None)
        }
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

/// `ck account login --finish` for a saved run. The outer `None` means that there is none.
pub(crate) async fn finish_in_background(
    client: &AccountClient,
    paths: &Paths,
    quiet: &Quiet,
    terminal: &impl Terminal,
) -> Option<Result<Option<String>, Refusal>> {
    let run = match enrollment_state::load_run(&paths.enrollment) {
        Ok(run) => run?,
        Err(error) => return Some(Err(error.into())),
    };
    let finish = async {
        let signer = VaultSigner::from_env()?
            .until(quiet.deadline)
            .for_machine(Some(&run.machine_key_id))?;
        let computer = NewComputer {
            background: Some(quiet),
            ..NewComputer::new(client, paths, true)?
        };
        computer.finish_quietly(&signer, terminal).await
    };
    Some(finish.await)
}

/// How long somebody who presses "Continue" waits for the account service.
const ANSWER: Duration = Duration::from_secs(5);

/// Whether the service says that this computer's key for `account` was removed.
async fn key_was_removed(client: &AccountClient, own: Option<&Machine>, account: &str) -> bool {
    let Some(own) = own.filter(|own| own.account == account) else {
        return false;
    };
    let signer =
        VaultSigner::from_env().and_then(|signer| signer.for_machine(own.vault_key_id.as_deref()));
    let Ok(signer) = signer else {
        return false;
    };
    let token = own.exchange(client, &signer, machine::ACCOUNT_AUD).await;
    token.is_err_and(|error| {
        machine::key_was_removed(&error) || machine::account_was_deleted(&error)
    })
}

/// Whether the approval of `run` still counts, or was taken back or declined meanwhile. Until this computer has
/// joined, only the account service knows, and Connected Devices would go on promising a date.
/// Without an answer the saved state counts: nothing joins without the service anyway.
async fn still_allowed(client: &AccountClient, run: &SavedRun) -> Result<bool, Refusal> {
    let paths = Paths {
        machine: machine::state_path()?,
        enrollment: enrollment_state::path()?,
    };
    // Another run that has the lock finds it out itself.
    let Ok(_lock) = enrollment_state::TransitionLock::acquire(&paths.enrollment) else {
        return Ok(true);
    };
    let computer = NewComputer::new(client, &paths, true)?;
    if computer.is_registered(run)? || (run.joining && computer.has_sent(run)?) {
        return Ok(true);
    }
    let service = Adds::new(&run.material.rendezvous_url, &computer.clock)?;
    let over = match tokio::time::timeout(ANSWER, service.read(&run.keys(), 4, 0)).await {
        Ok(Ok(view)) => matches!(view.state.as_str(), "ended" | "declined"),
        Ok(Err(error)) => run.added && is_gone(&error),
        Err(_) => false,
    };
    if over {
        computer.over(run).await?;
    }
    Ok(!over)
}

/// What `ck account status` says about a saved run. It asks the service once and changes nothing.
/// `None` if there is no run, or if it's further than this and the ordinary answer fits.
pub(crate) async fn joining() -> Result<Option<Joining>, Error> {
    let paths = Paths {
        machine: machine::state_path()?,
        enrollment: enrollment_state::path()?,
    };
    let Some(run) = enrollment_state::load_run(&paths.enrollment)? else {
        return Ok(None);
    };
    let registered = enrollment_state::load(&paths.enrollment)?
        .is_some_and(|pending| pending.device_id == run.request);
    let has_key = Machine::load(&paths.machine)
        .is_ok_and(|own| own.key_id.is_some() && own.account == run.account);
    if registered || has_key {
        return Ok(None);
    }
    if run.leaving {
        return Ok(Some(Joining {
            state: JoiningState::Cancelled,
            account_id: run.account,
            by_itself_at_ms: None,
            message: Refusal::StillLeaving.to_string(),
            refusal: None,
        }));
    }
    let clock = Clock::new();
    let view = match Adds::new(&run.material.rendezvous_url, &clock) {
        Ok(service) => service.read(&run.keys(), 4, 0).await.map_err(Some),
        Err(_) => Err(None),
    };
    let waits = |until_ms: Option<u64>| {
        (
            JoiningState::Waiting,
            until_ms,
            Refusal::NotYet(until_ms).to_string(),
        )
    };
    let over = |why: Refusal| (JoiningState::Cancelled, None, why.to_string());
    let approved = || {
        let message = "This computer was added to your account. It finishes by itself in a few minutes, or at once with `ck account login --pair --resume`.";
        (JoiningState::Approved, None, message.to_owned())
    };
    let (state, by_itself_at_ms, message) = match view {
        Ok(view) => match (view.state.as_str(), view.add) {
            ("ended", _) => over(Refusal::TakenBack),
            ("declined", _) => over(Refusal::NotAdded),
            (_, Some(add)) if add.credentials.is_none() => waits(Some(add.works_at_ms)),
            (_, Some(_)) => approved(),
            _ => waits(None),
        },
        Err(Some(error)) if is_gone(&error) => over(if run.added {
            Refusal::TakenBack
        } else {
            Refusal::NotAdded
        }),
        // What was known the last time.
        Err(_) if run.waits_until_ms.is_some() => waits(run.waits_until_ms),
        Err(_) if run.added => approved(),
        Err(_) => (
            JoiningState::Unknown,
            None,
            "This computer couldn't ask now whether your device has allowed it.".to_owned(),
        ),
    };
    Ok(Some(Joining {
        state,
        account_id: run.account,
        by_itself_at_ms,
        message,
        refusal: None,
    }))
}

/// Which device added this computer, if it's known.
#[derive(Clone, Debug, Default, Eq, PartialEq, serde::Serialize)]
pub struct NotUsed {
    by: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    by_fingerprint: Option<String>,
    /// By the clock of this computer.
    at_ms: Option<u64>,
}

/// Whether somebody still has to accept the account that this computer was added to.
pub(crate) async fn not_used() -> Option<NotUsed> {
    let run = enrollment_state::path()
        .and_then(|path| enrollment_state::load_run(&path))
        .ok()
        .flatten()
        .filter(|run| run.added && !run.leaving);
    let page = saved::page_path()
        .ok()
        .and_then(|path| saved::load_page(&path))
        .or_else(|| run.map(|run| run.page()))?;
    let status = Steps.quick_status().await?;
    (status.accepted == Some(false)).then_some(NotUsed {
        by: page.by,
        by_fingerprint: page.by_fingerprint,
        at_ms: page.added_at_ms,
    })
}
