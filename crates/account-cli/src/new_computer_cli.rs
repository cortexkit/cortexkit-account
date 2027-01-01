//! `ck account login --pair --json --new`, `ck account devices accept`, and the end of the first
//! one in the background: what this computer is before a code is shown, and how the run ends.

use cortexkit_account_cli::{
    client::AccountClient,
    connected_devices::{ConnectedDevices, StepError},
    enrollment_state::{self, TransitionLock},
    machine::{self, Machine, Paths},
    machine_signer::{MachineSigner, VaultSigner},
    new_computer::{self, Answer, Computer, Earlier, Ending, NewComputer, Refusal},
    pair_login::{self, PairError},
};

use crate::{
    deletion_cli, login_output::Output, next_machine_signer, replace_lost_key, resume_pair,
    use_next_key, wait_for_approval, AppError, Resumed,
};

pub async fn run(base_url: &str, name: Option<&str>) -> Result<i32, AppError> {
    let output = Output::for_new_computer();
    match show(base_url, name, &output).await {
        Ok(()) => Ok(0),
        Err(error) => output.finish(Err(in_plain_words(error))),
    }
}

/// Some steps are shared with the sign-in and end with its errors, whose sentences tell people to
/// sign in again. Here they get the sentences for a computer that is added with a code.
fn in_plain_words(error: AppError) -> AppError {
    match error {
        AppError::Machine(error) => Refusal::from(error).into(),
        AppError::Pair(error) => Refusal::from(error).into(),
        AppError::Client(error) => Refusal::Service(error).into(),
        error => error,
    }
}

async fn show(base_url: &str, name: Option<&str>, output: &Output) -> Result<(), AppError> {
    // The name goes to the other device sealed, so nobody after this could refuse it in time.
    let label = match name {
        Some(name) => machine::nfc_name(name),
        None => machine::saved_computer_name()
            .or_else(machine::system_name)
            .ok_or(Refusal::MissingName)?,
    };
    machine::label_hash(&label).map_err(|_| Refusal::InvalidName)?;
    let client = AccountClient::new(base_url)?;
    let paths = Paths {
        machine: machine::state_path()?,
        enrollment: enrollment_state::path()?,
    };
    let _transition = TransitionLock::acquire(&paths.enrollment)?;
    let run = NewComputer::new(&client, &paths, false)?;
    let mut ending = Ending::watch();
    let ended = tokio::select! {
        biased;
        end = ending.wait() => Err(end),
        answer = add(&client, &paths, &run, &label, output) => Ok(answer),
    };
    match ended {
        Ok(answer) => {
            if answer.is_err() {
                run.give_up().await;
            }
            answer?;
        }
        Err(end) => {
            run.give_up().await;
            end.exit();
        }
    }
    if name.is_some() {
        // As after a rename, a later sign-in of this computer keeps the name.
        machine::save_computer_name(&label)?;
    }
    Ok(())
}

async fn add(
    client: &AccountClient,
    paths: &Paths,
    run: &NewComputer<'_>,
    label: &str,
    output: &Output,
) -> Result<(), AppError> {
    let vault = VaultSigner::from_env()?;
    if let Some(id) = run.saved_key_id() {
        let signer = vault.for_machine(Some(&id))?;
        match run.go_on(&signer, output).await {
            Ok(Answer::Done) => return Ok(()),
            Err(error) if !earlier_one_counts(run, &signer, &error).await => {
                return Err(error.into());
            }
            _ => {}
        }
    }
    loop {
        let Some((signer, connect_only)) =
            before_the_code(client, paths, run, &vault, output).await?
        else {
            return Ok(());
        };
        let machine_public = ready_key(run, &signer).await?;
        let (connect_only, account_name) = connect_only.unzip();
        let computer = Computer {
            name: label.to_owned(),
            machine_key_id: signer.credential_id().to_owned(),
            machine_public,
            connect_only,
            account_name: account_name.flatten(),
        };
        match run.show_codes(&computer, &signer, output).await {
            Ok(Answer::Done) => return Ok(()),
            Ok(Answer::EarlierSignIn | Answer::StartOver) => {}
            Err(error) if earlier_one_counts(run, &signer, &error).await => {}
            Err(error) if is_still_joining(&error) && computer.connect_only.is_some() => {
                let account = computer.connect_only.as_deref().unwrap_or_default();
                run.show_still_joining(account, computer.account_name.as_deref())
                    .await?;
                return Ok(());
            }
            Err(error) => {
                if key_is_retired(&error) {
                    let _ = use_next_key(&signer, &paths.machine, output);
                }
                return Err(error.into());
            }
        }
    }
}

/// Makes the key if it's missing, and lets Connected Devices read its public half. The vault can
/// ask the person about both, so the end of this program is noticed meanwhile.
async fn ready_key(run: &NewComputer<'_>, signer: &VaultSigner) -> Result<String, AppError> {
    let signer = signer.for_machine(Some(signer.credential_id()))?;
    if signer.asks_before_changes() {
        run.vault_may_ask()?;
    }
    let public = tokio::task::spawn_blocking(move || {
        let public = signer.ensure_key(|| ())?;
        signer.grant_connected_devices_read()?;
        Ok::<_, machine::Error>(public)
    });
    Ok(public.await.map_err(|_| machine::Error::Vault)??)
}

/// The service refuses keys that are in the account already. If an earlier sign-in brought them
/// there, that one is what the person wanted.
async fn earlier_one_counts(run: &NewComputer<'_>, signer: &VaultSigner, error: &Refusal) -> bool {
    matches!(error, Refusal::Pair(PairError::AlreadyOnAccount))
        && run.earlier_sign_in(signer).await == Earlier::Approved
}

/// Connected Devices has an approval that it hasn't finished with.
fn is_still_joining(error: &Refusal) -> bool {
    matches!(error, Refusal::Step(StepError::Refused { code, .. }) if code == "already_waiting")
}

fn key_is_retired(error: &Refusal) -> bool {
    matches!(error, Refusal::Service(error) if pair_login::key_retired(error))
}

/// The key that a code is shown for, and the account if this computer is in one that it's
/// connected with nobody in. `None` means that the run is over.
#[allow(clippy::type_complexity)]
async fn before_the_code(
    client: &AccountClient,
    paths: &Paths,
    run: &NewComputer<'_>,
    vault: &VaultSigner,
    output: &Output,
) -> Result<Option<(VaultSigner, Option<(String, Option<String>)>)>, AppError> {
    let join = ConnectedDevices::default();
    loop {
        let own = match Machine::load(&paths.machine) {
            Ok(own) => own,
            Err(machine::Error::NotEnrolled) => return Ok(Some((vault.for_machine(None)?, None))),
            Err(error) => return Err(error.into()),
        };
        let signer = vault.for_machine(own.vault_key_id.as_deref())?;
        match run.earlier_sign_in(&signer).await {
            Earlier::Approved => {
                if finish_sign_in(client, paths, run, &signer, &join, output).await? {
                    return Ok(None);
                }
                continue;
            }
            Earlier::Over => {
                run.drop_ended_sign_in()?;
                use_next_key(&signer, &paths.machine, output)?;
                continue;
            }
            Earlier::Waits | Earlier::None => {}
        }
        if own.key_id.is_none() {
            return Ok(Some((signer, None)));
        }
        match own.exchange(client, &signer, machine::ACCOUNT_AUD).await {
            Ok(_) => {}
            // The account hasn't let this key in yet.
            Err(error) if machine::key_waits(&error) => return Ok(Some((signer, None))),
            Err(error) if machine::key_was_removed(&error) => {
                use_next_key(&signer, &paths.machine, output)?;
                return Ok(Some((next_machine_signer(&signer, output)?, None)));
            }
            Err(error) if machine::account_was_deleted(&error) => {
                let next = deletion_cli::clear_for_login(&signer, paths, output)?;
                return Ok(Some((next, None)));
            }
            Err(machine::Error::VaultKeyGone) => {
                let (_, next) = replace_lost_key(&signer, paths, output)?;
                return Ok(Some((next, None)));
            }
            Err(error) => return Err(error.into()),
        }
        let account_name = new_computer::name_with(client, &own, &signer).await;
        let id = signer.credential_id();
        return match pair_login::other_half(&join, id, &own.account, None) {
            Ok(()) => {
                if run
                    .shows_unaccepted(&own.account, account_name.as_deref())
                    .await?
                {
                    return Ok(None);
                }
                Ok(Some((signer, Some((own.account, account_name)))))
            }
            Err(
                PairError::OtherHalfMissing(_)
                | PairError::Machine(machine::Error::ConnectedDevicesElsewhere),
            ) => Err(Refusal::InOtherAccount {
                account: Some(own.account),
                account_name,
            }
            .into()),
            Err(error) => Err(error.into()),
        };
    }
}

/// Finishes a sign-in that was approved in the meantime, as `--resume` does. False means that it
/// only left this computer as it is now.
async fn finish_sign_in(
    client: &AccountClient,
    paths: &Paths,
    run: &NewComputer<'_>,
    signer: &VaultSigner,
    join: &ConnectedDevices,
    output: &Output,
) -> Result<bool, AppError> {
    let pair = enrollment_state::load(&paths.enrollment)?.is_some_and(|sent| sent.pair.is_some());
    if !pair {
        wait_for_approval(client, signer, &paths.machine, &paths.enrollment, output).await?;
        return Ok(false);
    }
    let registration = enrollment_state::registration_path()?;
    let resumed = resume_pair(
        client,
        join,
        signer,
        paths,
        &registration,
        output,
        None,
        true,
    )
    .await?;
    let Resumed::Finished(account) = resumed else {
        return Ok(false);
    };
    run.show_earlier_sign_in(&account, signer).await?;
    Ok(true)
}

/// `ck account login --pair --resume` for a computer that was added with a code. Connected Devices
/// starts it in the background. `None` means that this computer has no such run any more.
pub async fn finish(
    client: &AccountClient,
    paths: &Paths,
    output: &Output,
) -> Result<Option<String>, AppError> {
    let run = NewComputer::new(client, paths, true)?;
    let Some(id) = run.saved_key_id() else {
        return Ok(None);
    };
    let signer = VaultSigner::from_env()?.for_machine(Some(&id))?;
    Ok(run.finish_quietly(&signer, output).await?)
}

pub async fn accept(base_url: &str, json: bool) -> Result<i32, AppError> {
    let accepted = async {
        let client = AccountClient::new(base_url)?;
        new_computer::accept(&client, json)
            .await
            .map_err(AppError::from)
    }
    .await;
    match accepted {
        Ok(()) => Ok(0),
        Err(error) if json => Output::for_new_computer().finish(Err(in_plain_words(error))),
        Err(error) => Err(in_plain_words(error)),
    }
}
