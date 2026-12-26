use std::io::{self, IsTerminal};

use cortexkit_account_cli::{
    client::{AccountClient, ClientError},
    connected_devices::ConnectedDevices,
    deletion::{self, AppleRevocation, DeletionError, DeletionView, State, TerminalRefusal},
    devices::Session,
    enrollment_state,
    flow::{authenticate, prompt, Authenticated, Binding, FlowError, LoginMethod},
    machine::{self, Machine},
    machine_signer::{MachineSigner, VaultSigner},
    pair_login,
};

use crate::{choose_method, AppError};

pub const DELETE_SUMMARY: &str = "Request or cancel deletion of your account";
pub const DELETE_HELP: &str = "Request deletion of your account with a fresh sign-in and typed confirmation.\n\n\
You normally have 48 hours after notices are delivered to cancel. Run `ck account delete --cancel` on a connected computer, or use the link in your notice email. An account that has never had a device, computer or stored data can be deleted at once. After deletion starts, the account and its hosted backups are erased.\n\n\
Use `ck account status` to see the current state. Cancelling uses this computer's connection and does not ask you to sign in again.";
pub const FORGET_SUMMARY: &str = "Clear a deleted account from this computer";
pub const FORGET_HELP: &str = "Clear the local account files and proven deleted computer key from this computer, also if it was still waiting to join that account.\n\n\
Requires a terminal, typed confirmation, and confirmation from the account service that this computer's account was deleted. Other vault credentials and local data are not removed. After forgetting, use `ck account login` to sign in again.";

fn require_terminal(verb: &str) -> Result<(), AppError> {
    #[cfg(feature = "test-seam")]
    if std::env::var_os("CK_ACCOUNT_TEST_ASSUME_TTY").is_some() {
        return Ok(());
    }
    if io::stdin().is_terminal() && io::stdout().is_terminal() {
        Ok(())
    } else {
        Err(AppError::Usage(format!(
            "`ck account {verb}` requires a terminal for both input and output."
        )))
    }
}

fn print_view(view: &DeletionView) {
    for line in view.lines() {
        println!("{line}");
    }
}

pub async fn request(
    client: &AccountClient,
    method: Option<LoginMethod>,
    email: Option<&str>,
    no_browser: bool,
) -> Result<(), AppError> {
    require_terminal("delete")?;
    println!("Account deletion normally waits 48 hours after notices go out, and you can cancel with `ck account delete --cancel`. After the wait, your account and its hosted backups are erased; if the account has never had a device, computer or stored data, it can be deleted at once.");
    if prompt("Type delete to continue: ")? != "delete" {
        return Err(AppError::Usage(
            "Account deletion was not confirmed.".into(),
        ));
    }
    deletion::check_route(client).await?;
    let method = choose_method(method, "Sign-in method")?;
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
    let first = match deletion::post(client, &token, &attestation).await {
        Err(error) if error.lost_reply() => deletion::post(client, &token, &attestation).await?,
        result => result?,
    };
    drop(attestation);

    if first.status == State::Erasing || first.apple_revocation != AppleRevocation::Offered {
        print_view(&first.deletion);
        return Ok(());
    }
    if !prompt("Sign in with Apple to remove the Apple link automatically? [y/N]: ")?
        .eq_ignore_ascii_case("y")
    {
        print_view(&first.deletion);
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
            print_view(&first.deletion);
            println!("Apple sign-in did not finish. The last email explains how to remove CortexKit in your Apple ID settings.");
            return Ok(());
        }
    };
    let result = deletion::post(client, &token, &apple).await;
    drop(apple);
    let (view, revocation) = match result {
        Ok(attached) => (Some(attached.deletion), Some(attached.apple_revocation)),
        Err(error) if error.lost_reply() => match deletion::read_person(client, &token).await {
            Ok(current) => (current.deletion, Some(current.apple_revocation)),
            Err(DeletionError::AccountDeleted) => return Err(DeletionError::AccountDeleted.into()),
            Err(_) => (None, None),
        },
        Err(error) => {
            if !matches!(error, DeletionError::AccountDeleted) {
                print_view(&first.deletion);
                println!(
                    "The last email explains how to remove CortexKit in your Apple ID settings."
                );
            }
            return Err(error.into());
        }
    };
    let view = view.as_ref().unwrap_or(&first.deletion);
    print_view(view);
    if view.state == State::Pending {
        match revocation {
            Some(AppleRevocation::Ready) => println!("The Apple link will be removed automatically when deletion starts."),
            Some(AppleRevocation::Offered) => println!("The Apple link was not attached. Running `ck account delete` again offers the Apple step again."),
            _ => println!("The Apple step could not be confirmed. The last email explains how to remove CortexKit in your Apple ID settings."),
        }
    }
    Ok(())
}

pub async fn cancel(client: &AccountClient) -> Result<(), AppError> {
    let session = Session::load()?;
    let token = session
        .machine
        .exchange(client, &session.signer, machine::ACCOUNT_AUD)
        .await?;
    let view = deletion::computer(client, &token, true)
        .await?
        .ok_or(DeletionError::NotFound)?;
    print_view(&view);
    Ok(())
}

pub async fn forget(client: &AccountClient) -> Result<(), AppError> {
    require_terminal("forget")?;
    let path = machine::state_path()?;
    let enrollment_path = enrollment_state::path()?;
    // Asking the service can renew a waiting request's token and save it. Without the lock,
    // that could put back a request that another program has just finished or replaced.
    let _transition = enrollment_state::TransitionLock::acquire(&enrollment_path)?;
    let saved = match Machine::load(&path) {
        Ok(saved) => saved,
        Err(machine::Error::NotEnrolled) => return Err(AppError::ForgetRefused),
        Err(error) => return Err(error.into()),
    };
    let signer = VaultSigner::from_env()?.for_machine(saved.vault_key_id.as_deref())?;
    if !signer.is_key(&saved.public_key_hex)? {
        return Err(AppError::ForgetRefused);
    }
    let inventory = signer.machine_inventory()?;
    let id = signer.credential_id();
    if !inventory.iter().any(|entry| entry == id) {
        return Err(AppError::ForgetRefused);
    }
    // Earlier computer keys left in the vault after a key replacement have no saved
    // server account or key IDs, so only the saved key can make a token exchange and
    // be proved deleted. A computer that never got a key ID proves it with its unfinished
    // request instead.
    let deleted = if saved.key_id.is_some() {
        matches!(
            saved.exchange(client, &signer, machine::ACCOUNT_AUD).await,
            Err(machine::Error::Client(ClientError::Terminal(
                TerminalRefusal::Deleted
            )))
        )
    } else {
        saved
            .unfinished_request_was_deleted(client, &signer, &enrollment_path)
            .await?
    };
    if !deleted {
        return Err(AppError::ForgetRefused);
    }

    println!("This removes the local account files and this vault record: {id}. Other vault records and local data are not removed.");
    if prompt("Type forget to continue: ")? != "forget" {
        return Err(AppError::Usage(
            "Clearing the local account was not confirmed.".into(),
        ));
    }
    // Connected Devices keeps its own record of an unfinished join and refuses a new one
    // while it has it. The account's files are cleared also if Connected Devices is stopped.
    if let Ok(Some(pending)) = enrollment_state::load(&enrollment_path) {
        if enrollment_state::belongs_to(&pending, &saved) {
            pair_login::stop_join(&ConnectedDevices::default(), &pending);
        }
    }
    if !signer.is_key(&saved.public_key_hex)? || !deletion::remove_account_files(&path, &saved)? {
        return Err(AppError::ForgetRefused);
    }
    let removed = signer.remove_machine_record();
    for kept in inventory
        .iter()
        .filter(|entry| entry.as_str() != id || removed.is_err())
    {
        println!("Kept vault record {kept}. To remove it yourself: ck auth remove --id {kept}");
    }
    removed?;
    println!("Cleared the deleted account from this computer.");
    Ok(())
}
