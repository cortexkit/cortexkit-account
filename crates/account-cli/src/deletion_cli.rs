use std::io::{self, IsTerminal};

use cortexkit_account_cli::{
    client::AccountClient,
    connected_devices::ConnectedDevices,
    deletion::{
        self, AppleRevocation, DeletionError, DeletionView, PersonReply, State, TerminalRefusal,
    },
    devices::Session,
    display, enrollment_state,
    flow::{authenticate, prompt, Authenticated, Binding, FlowError, LoginMethod},
    join_enroll,
    machine::{self, Machine},
    machine_signer::{MachineSigner, VaultSigner},
    pair_login,
};

use crate::{choose_method, login_output::Output, AppError};

pub const DELETE_SUMMARY: &str = "Request or cancel deletion of your account";
pub const DELETE_HELP: &str = "Request deletion of the account that you sign in to. After the sign-in you see which account it is, and nothing is deleted until you type delete. It works on any computer, also on one that is in another account or in none.\n\n\
You normally have 48 hours after notices are delivered to cancel. Run `ck account delete --cancel` on any computer that is in the same account, or use the link in your notice email. An account that has never had a device, computer or stored data can be deleted at once. After deletion starts, the account and its hosted backups are erased. If you use cloud backup, move or archive your long conversations first, because afterwards that isn't possible any more.\n\n\
To see the current state, use `ck account status` on a computer that is in the same account. Cancelling uses that computer's connection and does not ask you to sign in again.";
pub const FORGET_SUMMARY: &str = "Clear a deleted account from this computer";
pub const FORGET_HELP: &str = "Clear the local account files and proven deleted computer key from this computer, also if it was still waiting to join that account.\n\n\
Requires a terminal, typed confirmation, and confirmation from the account service that this computer's account was deleted. Other vault credentials and local data are not removed. To sign in again, use `ck account login`. It clears a deleted account by itself, so you don't need this command first.";

fn require_terminal(command: &str) -> Result<(), AppError> {
    #[cfg(feature = "test-seam")]
    if std::env::var_os("CK_ACCOUNT_TEST_ASSUME_TTY").is_some() {
        return Ok(());
    }
    if io::stdin().is_terminal() && io::stdout().is_terminal() {
        Ok(())
    } else {
        Err(AppError::Usage(format!(
            "`{command}` requires a terminal for both input and output."
        )))
    }
}

/// The account that this computer is in, by its own files alone. It can have been removed from
/// that account since. A computer that still waits to join an account is in none.
struct ThisComputer(Result<Option<String>, machine::Error>);

impl ThisComputer {
    fn read() -> Self {
        Self(
            match machine::state_path().and_then(|path| Machine::load(&path)) {
                Ok(machine) => Ok(machine.key_id.is_some().then_some(machine.account)),
                Err(machine::Error::NotEnrolled) => Ok(None),
                Err(error) => Err(error),
            },
        )
    }

    fn is_in(&self, account: &str) -> bool {
        matches!(&self.0, Ok(Some(own)) if own == account)
    }

    /// Whether the account that is about to be deleted is this computer's own. Files that
    /// can't be read say nothing about that, and they don't stop the deletion.
    fn compared_to(&self, account: &str) -> Option<String> {
        match &self.0 {
            Ok(Some(own)) if own == account => Some("This computer's record says that it is in this account.".into()),
            Ok(Some(own)) => Some(format!(
                "This computer's record says that it is in ANOTHER account: {own}. That account is not deleted. If you want to delete that one, press Enter to stop, then start again and sign in to it."
            )),
            Ok(None) => Some("By its own record, this computer isn't signed in to any account.".into()),
            Err(_) => None,
        }
    }

    fn print_view(&self, view: &DeletionView) {
        println!("Account {}:", view.account);
        let cancel = if self.is_in(&view.account) {
            "To cancel, run `ck account delete --cancel` on this computer. If that fails, run it on another computer that is in this account, or use the link in the email about this deletion."
        } else {
            "To cancel, use the link in the email about this deletion, or run `ck account delete --cancel` on a computer that is in this account."
        };
        for line in view.lines_with(cancel) {
            println!("{line}");
        }
    }

    /// The Apple step belongs to one deletion, and that one is over. `now` is what the
    /// account has instead, if anything.
    fn print_apple_step_stopped(&self, now: Option<&DeletionView>) {
        if let Some(view) = now {
            self.print_view(view);
        }
        println!("The deletion that you asked for isn't waiting any more, for example because it was cancelled. So the Apple step was stopped. It started no new deletion.");
        if now.is_some_and(|view| view.state == State::Pending) {
            println!("The deletion shown above is another one.");
        } else {
            println!("If you still want to delete the account, run `ck account delete` again.");
        }
    }
}

/// How the person signed in. The account service names no user name or address in its reply
/// to this sign-in, so only an address typed here can be shown.
fn sign_in_name(method: LoginMethod, email: Option<&str>) -> String {
    match method {
        LoginMethod::Github => "GitHub".into(),
        LoginMethod::Google => "Google".into(),
        LoginMethod::Apple => "Apple".into(),
        LoginMethod::Passkey => "a passkey".into(),
        LoginMethod::Email => match email {
            Some(email) => format!("the email address {}", display::text(email, 254)),
            None => "an email code".into(),
        },
    }
}

/// The account that the service signed the person in to. Without it nobody could say what is
/// about to be deleted, so nothing is.
fn signed_in_account(token: &str) -> Result<String, AppError> {
    let account = machine::jwt_claims(token)
        .ok()
        .and_then(|claims| claims["account_id"].as_str().map(str::to_owned))
        .filter(|account| machine::ulid(account).is_ok());
    Ok(account.ok_or(FlowError::MalformedToken)?)
}

/// Whether `ck account forget` can have something to clear here for `account`, or for the
/// account of a sign-in that ended before it was known (`None`). An unfinished request counts,
/// too. Files that can't be read may be about any account.
fn may_be_recorded_here(account: Option<&str>) -> bool {
    let machine = match machine::state_path().and_then(|path| Machine::load(&path)) {
        Ok(machine) => machine,
        Err(error) => return !matches!(error, machine::Error::NotEnrolled),
    };
    let waits = || {
        enrollment_state::path()
            .and_then(|path| enrollment_state::load(&path))
            .is_ok_and(|pending| {
                pending.is_some_and(|pending| enrollment_state::belongs_to(&pending, &machine))
            })
    };
    account.is_none_or(|account| account == machine.account)
        && (machine.key_id.is_some() || machine.enrollment_jti.is_some() || waits())
}

pub async fn request(
    client: &AccountClient,
    method: Option<LoginMethod>,
    email: Option<&str>,
    no_browser: bool,
) -> Result<(), AppError> {
    let mut account = None;
    let result = request_for(client, method, email, no_browser, &mut account).await;
    // The person can be a guest on this computer. `ck account forget` would only refuse then.
    result.map_err(|error| {
        if account_is_gone(&error) && !may_be_recorded_here(account.as_deref()) {
            DeletionError::AccountDeletedElsewhere.into()
        } else {
            error
        }
    })
}

/// `signed_in` gets the account as soon as the sign-in names it.
async fn request_for(
    client: &AccountClient,
    method: Option<LoginMethod>,
    email: Option<&str>,
    no_browser: bool,
    signed_in: &mut Option<String>,
) -> Result<(), AppError> {
    require_terminal("ck account delete")?;
    println!("Account deletion normally waits 48 hours after notices go out, and you can cancel it until then. After the wait, your account and its hosted backups are erased; if the account has never had a device, computer or stored data, it can be deleted at once.");
    // Cloud backup keeps the older part of a long conversation only in the cloud, and a move or
    // an archive needs all of it.
    println!("If you use cloud backup, move or archive your long conversations first. Afterwards that isn't possible any more.");
    println!("First sign in to the account that you want to delete. You then see which account it is. Nothing is deleted until you type delete.");
    deletion::check_route(client).await?;
    let method = choose_method(method, "Sign-in method")?;
    let typed = match email {
        None if method == LoginMethod::Email => Some(prompt("Email address: ")?),
        _ => None,
    };
    let email = email.or(typed.as_deref());
    let Authenticated {
        token,
        deletion_attestation,
        ..
    } = authenticate(
        client,
        method,
        email,
        false,
        Binding::AccountDelete,
        no_browser,
    )
    .await?;
    let attestation = deletion_attestation.ok_or(FlowError::MissingExpectedToken)?;

    // The sign-in decides which account is deleted, and it can be another one than the account
    // of this computer. So the question comes after it and names the account.
    let account = signed_in_account(&token)?;
    *signed_in = Some(account.clone());
    let this_computer = ThisComputer::read();
    println!();
    println!(
        "You signed in with {}. This deletes account {account}.",
        sign_in_name(method, email)
    );
    if let Some(line) = this_computer.compared_to(&account) {
        println!("{line}");
    }
    if prompt("Type delete to continue: ")? != "delete" {
        return Err(AppError::Usage(
            "Account deletion was not confirmed. Nothing was deleted.".into(),
        ));
    }
    let first = match deletion::request(client, &token, &attestation, &account).await {
        Err(error) if error.lost_reply() => {
            deletion::request(client, &token, &attestation, &account).await?
        }
        result => result?,
    };
    drop(attestation);

    if first.status == State::Erasing || first.apple_revocation != AppleRevocation::Offered {
        this_computer.print_view(&first.deletion);
        return Ok(());
    }
    if !prompt("Sign in with Apple to remove the Apple link automatically? [y/N]: ")?
        .eq_ignore_ascii_case("y")
    {
        this_computer.print_view(&first.deletion);
        println!("The last email explains how to remove CortexKit in your Apple ID settings.");
        return Ok(());
    }

    let apple = match authenticate(
        client,
        LoginMethod::Apple,
        None,
        false,
        Binding::AccountDelete,
        no_browser,
    )
    .await
    {
        Ok(apple) => apple
            .deletion_attestation
            .ok_or(FlowError::MissingExpectedToken)?,
        Err(error) if TerminalRefusal::from_error(&error).is_some() => return Err(error.into()),
        Err(_) => {
            this_computer.print_view(&first.deletion);
            println!("Apple sign-in did not finish. The last email explains how to remove CortexKit in your Apple ID settings.");
            return Ok(());
        }
    };
    // The person agreed to remove the Apple link, not to ask for the deletion again. It can
    // have been cancelled during the Apple sign-in.
    let asked_for = first.deletion.deletion_id.clone();
    let result = match deletion::read_person(client, &token, &account).await {
        Ok(PersonReply {
            deletion: Some(now),
            ..
        }) if now.still_waits(&asked_for) => {
            deletion::attach_apple(client, &token, &apple, &now).await
        }
        Ok(now) => {
            this_computer.print_apple_step_stopped(now.deletion.as_ref());
            return Ok(());
        }
        Err(DeletionError::AccountDeleted) => return Err(DeletionError::AccountDeleted.into()),
        Err(_) => {
            this_computer.print_view(&first.deletion);
            println!("The account service didn't confirm that this deletion still waits, so the Apple step was stopped. The last email explains how to remove CortexKit in your Apple ID settings.");
            return Ok(());
        }
    };
    drop(apple);
    let (view, revocation) = match result {
        // An answer about another deletion says nothing about the Apple link of this one.
        Ok(attached) => {
            let revocation = attached
                .deletion
                .still_waits(&asked_for)
                .then_some(attached.apple_revocation);
            (attached.deletion, revocation)
        }
        Err(DeletionError::NotPending) => {
            let now = match deletion::read_person(client, &token, &account).await {
                Err(DeletionError::AccountDeleted) => {
                    return Err(DeletionError::AccountDeleted.into())
                }
                now => now.ok().and_then(|now| now.deletion),
            };
            this_computer.print_apple_step_stopped(now.as_ref());
            return Ok(());
        }
        Err(error) if error.lost_reply() => match deletion::read_person(client, &token, &account)
            .await
        {
            Ok(PersonReply {
                deletion: Some(now),
                apple_revocation,
            }) if now.still_waits(&asked_for) => (now, Some(apple_revocation)),
            // The lost call may have done something, so nothing is said about that here.
            Ok(PersonReply {
                deletion: Some(now),
                ..
            }) => (now, None),
            Ok(PersonReply { deletion: None, .. }) => {
                println!("No deletion of account {account} is waiting any more.");
                return Ok(());
            }
            Err(DeletionError::AccountDeleted) => return Err(DeletionError::AccountDeleted.into()),
            Err(_) => (first.deletion, None),
        },
        Err(error) => {
            if !matches!(error, DeletionError::AccountDeleted) {
                this_computer.print_view(&first.deletion);
                println!(
                    "The last email explains how to remove CortexKit in your Apple ID settings."
                );
            }
            return Err(error.into());
        }
    };
    this_computer.print_view(&view);
    if view.state == State::Pending && view.deletion_id != asked_for {
        println!("The deletion that you asked for first isn't waiting any more. The one shown above is another one. Cancel it if you want to keep the account.");
    }
    if view.state == State::Pending {
        match revocation {
            Some(AppleRevocation::Ready) => println!("The Apple link will be removed automatically when deletion starts."),
            Some(AppleRevocation::Offered) => println!("The Apple link was not attached. Running `ck account delete` again offers the Apple step again."),
            _ => println!("The Apple step could not be confirmed. The last email explains how to remove CortexKit in your Apple ID settings."),
        }
    }
    Ok(())
}

/// This computer can have been removed from the account, or be in another one. Then it can never
/// cancel the deletion.
const OTHER_WAYS_TO_CANCEL: &str = "There are other ways to cancel a deletion: run `ck account delete --cancel` on another computer that is in the same account, or use the link in the email about the deletion.";

pub async fn cancel(client: &AccountClient) -> Result<(), AppError> {
    let session = Session::load().inspect_err(|_| eprintln!("{OTHER_WAYS_TO_CANCEL}"))?;
    // Said before the answer, because "nothing to cancel" can mean that the deletion is in
    // another account than this computer.
    println!(
        "This computer's record says that it is in account {}. Cancelling the deletion of that account.",
        session.machine.account
    );
    let cancelled = cancel_from(client, &session).await;
    match &cancelled {
        Ok(view) => {
            for line in view.lines() {
                println!("{line}");
            }
        }
        Err(error) if !account_is_gone(error) => eprintln!("{OTHER_WAYS_TO_CANCEL}"),
        Err(_) => {}
    }
    cancelled.map(|_| ())
}

async fn cancel_from(client: &AccountClient, session: &Session) -> Result<DeletionView, AppError> {
    let token = session
        .machine
        .exchange(client, &session.signer, machine::ACCOUNT_AUD)
        .await?;
    let view = deletion::computer(client, &token, true)
        .await?
        .ok_or(DeletionError::NotFound)?;
    deletion::confirm_account(&view, &session.machine.account)?;
    Ok(view)
}

fn account_is_gone(error: &AppError) -> bool {
    matches!(error, AppError::Deletion(DeletionError::AccountDeleted))
        || TerminalRefusal::from_error(error) == Some(TerminalRefusal::Deleted)
}

/// What this computer has of the account in its record: the files, and maybe its key in the
/// vault. `forget` and a login that goes on after a deletion both clear it with this.
struct OnThisComputer {
    saved: Machine,
    signer: VaultSigner,
    /// The key can be gone with an earlier vault, for example after a fresh start of CortexKit.
    /// The files still name it, and the account service says that an account is deleted before it
    /// asks for a signature.
    key_is_here: bool,
    /// Every computer key in the vault.
    inventory: Vec<String>,
}

/// What `OnThisComputer::clear` left behind.
struct Cleared {
    /// What a person has to know about the files that stayed and about Connected Devices.
    lines: Vec<String>,
    /// Whether the vault gave up the key, if it had it.
    key: Result<(), machine::Error>,
}

impl OnThisComputer {
    fn find(saved: Machine, vault: &VaultSigner) -> Result<Self, AppError> {
        let signer = vault.for_machine(saved.vault_key_id.as_deref())?;
        let mut found = Self {
            saved,
            signer,
            key_is_here: false,
            inventory: Vec::new(),
        };
        found.key_is_here = found.has_key()?;
        found.inventory = found.signer.machine_inventory()?;
        let id = found.signer.credential_id();
        if found.key_is_here && !found.inventory.iter().any(|entry| entry == id) {
            return Err(AppError::ForgetRefused);
        }
        Ok(found)
    }

    fn has_key(&self) -> Result<bool, machine::Error> {
        match self.signer.is_key(&self.saved.public_key_hex) {
            Err(machine::Error::VaultKeyGone) => Ok(false),
            known => known,
        }
    }

    /// Clears the files and the vault key. The caller has the account service's own word that the
    /// account was deleted, about this record's key or request, and holds the `TransitionLock`.
    fn clear(&self, paths: &machine::Paths) -> Result<Cleared, AppError> {
        // Connected Devices keeps its own record of an unfinished join and refuses a new one
        // while it has it. The account's files are cleared also if Connected Devices is stopped.
        let join_left = enrollment_state::load(&paths.enrollment)
            .ok()
            .flatten()
            .filter(|pending| enrollment_state::belongs_to(pending, &self.saved))
            .and_then(|pending| pair_login::stop_join(&ConnectedDevices::default(), &pending))
            // A computer with an account key can wait with Connected Devices alone.
            .or_else(|| {
                let waiting = join_enroll::load(&join_enroll::path().ok()?)
                    .filter(|waiting| waiting.account == self.saved.account)?;
                pair_login::stop_request(
                    &ConnectedDevices::default(),
                    &waiting.enrollment_id,
                    &waiting.account,
                )
            });
        if self.has_key()? != self.key_is_here {
            return Err(AppError::ForgetRefused);
        }
        let kept = deletion::remove_account_files(&paths.machine, &self.saved)?
            .ok_or(AppError::ForgetRefused)?;
        let mut lines: Vec<String> = kept
            .into_iter()
            .map(|name| format!("Kept {}, because it belongs to another account or key. If the next `ck account login` fails, delete that file and try again.", paths.machine.with_file_name(name).display()))
            .collect();
        lines.extend(join_left.map(str::to_owned));
        let key = if self.key_is_here {
            self.signer.remove_machine_record()
        } else {
            Ok(())
        };
        Ok(Cleared { lines, key })
    }
}

pub async fn forget(client: &AccountClient) -> Result<(), AppError> {
    require_terminal("ck account forget")?;
    let paths = machine::Paths {
        machine: machine::state_path()?,
        enrollment: enrollment_state::path()?,
    };
    // Asking the service can renew a waiting request's token and save it. Without the lock,
    // that could put back a request that another program has just finished or replaced.
    let _transition = enrollment_state::TransitionLock::acquire(&paths.enrollment)?;
    let saved = match Machine::load(&paths.machine) {
        Ok(saved) => saved,
        Err(machine::Error::NotEnrolled) => return Err(AppError::ForgetRefused),
        Err(error) => return Err(error.into()),
    };
    let found = OnThisComputer::find(saved, &VaultSigner::from_env()?)?;
    let OnThisComputer {
        saved,
        signer,
        key_is_here,
        inventory,
    } = &found;
    let id = signer.credential_id();
    // Earlier computer keys left in the vault after a key replacement have no saved
    // server account or key IDs, so only the saved key can make a token exchange and
    // be proved deleted. A computer that never got a key ID proves it with its unfinished
    // request instead.
    let deleted = if saved.key_id.is_some() {
        saved
            .exchange(client, signer, machine::ACCOUNT_AUD)
            .await
            .is_err_and(|error| machine::account_was_deleted(&error))
    } else {
        saved
            .unfinished_request_was_deleted(client, signer, &paths.enrollment)
            .await?
    };
    if !deleted {
        // Without its key, an unfinished request can only be replaced by a new sign-in.
        if !key_is_here && saved.key_id.is_none() {
            return Err(machine::Error::VaultKeyGone.into());
        }
        return Err(AppError::ForgetRefused);
    }

    if *key_is_here {
        println!("This removes the local account files and this vault record: {id}. Other vault records and local data are not removed.");
    } else {
        println!("This removes the local account files. This computer's key for that account isn't in the vault any more, so no vault record is removed.");
    }
    if prompt("Type forget to continue: ")? != "forget" {
        return Err(AppError::Usage(
            "Clearing the local account was not confirmed.".into(),
        ));
    }
    let cleared = found.clear(&paths)?;
    for line in &cleared.lines {
        println!("{line}");
    }
    for kept in inventory
        .iter()
        .filter(|entry| entry.as_str() != id || !key_is_here || cleared.key.is_err())
    {
        println!("Kept vault record {kept}. To remove it yourself: ck auth remove --id {kept}");
    }
    cleared.key?;
    println!("Cleared the deleted account from this computer.");
    Ok(())
}

/// Clears the deleted account of this computer's record for a login that goes on with a new
/// sign-in. The caller has the account service's own word for the deletion. The person has just
/// asked for a sign-in, and an app has no terminal, so nothing is asked here. Returns the signer
/// for a key that this computer never had.
pub fn clear_for_login(
    vault: &VaultSigner,
    paths: &machine::Paths,
    output: &Output,
) -> Result<VaultSigner, AppError> {
    let saved = Machine::load(&paths.machine)?;
    let account = &saved.account;
    if saved.key_id.is_some() {
        output.human_line(format_args!(
            "The account that this computer was in was deleted: {account}."
        ));
    } else {
        output.human_line(format_args!("The account that this computer asked to join was deleted, so its request is over: {account}."));
    }
    let last = crate::last_machine_key(vault, saved.vault_key_id.as_deref())?;
    // The name was given to this computer and says nothing about an account. It stays for the
    // next sign-in, as `ck account rename` promises.
    let name = machine::saved_computer_name();
    // Both refusals of `forget` are about something else here: a vault that signs with a key which
    // it doesn't list, and a record that another command has changed in between.
    let found = OnThisComputer::find(saved, vault).map_err(|error| match error {
        AppError::ForgetRefused => machine::Error::Vault.into(),
        error => error,
    })?;
    let cleared = found.clear(paths).map_err(|error| match error {
        AppError::ForgetRefused => machine::Error::EnrollmentBusy.into(),
        error => error,
    })?;
    if let Some(name) = name {
        machine::save_computer_name(&name)?;
    }
    for line in &cleared.lines {
        output.human_line(format_args!("{line}"));
    }
    output.human_line(format_args!(
        "Everything that this computer kept for that account was removed."
    ));
    if cleared.key.is_err() {
        // The old key opens nothing any more, so it doesn't stop the sign-in.
        output.human_line(format_args!(
            "Only its old key is still in the vault. To remove it yourself: ck auth remove --id {}",
            found.signer.credential_id()
        ));
    }
    Ok(last.next_machine()?)
}
