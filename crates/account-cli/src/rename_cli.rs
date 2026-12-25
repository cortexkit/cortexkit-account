use cortexkit_account_cli::{
    approval::refusal_next_step,
    client::{refusal_text, AccountClient, ClientError},
    connected_devices::{ConnectedDevices, StepError},
    deletion::TerminalRefusal,
    devices::{DevicesError, Session},
    machine::{self, Error as MachineError},
    machine_signer::VaultSigner,
};

const RETRY: &str = "run the same `ck account rename` command again to finish";

pub async fn run(base_url: &str, name: &str) -> Result<i32, MachineError> {
    let name = &machine::nfc_name(name);
    if machine::label_hash(name).is_err() {
        println!(
            "Account: name refused; use 1 to 64 UTF-8 bytes without control characters or '|'."
        );
        println!("Connected Devices: not attempted because the name is invalid.");
        return Ok(3);
    }

    // Check that ck-auth is safely installed beside ck-account before an absent
    // machine.json can hide an installation problem.
    let signer = VaultSigner::from_env()?;
    let account = match rename_account(base_url, name, signer).await {
        Ok(()) => {
            println!("Account: renamed to {name}");
            if machine::save_computer_name(name).is_err() {
                println!(
                    "The name could not be saved on this computer, so after a new sign-in it will use the system's name."
                );
            }
            0
        }
        Err(error) => {
            if let Some(terminal) = TerminalRefusal::from_error(&error) {
                println!("{terminal}");
                return Ok(terminal.exit_code());
            }
            report_account_failure(error)
        }
    };
    let devices = match ConnectedDevices::default().rename(name) {
        Ok(()) => {
            println!("Connected Devices: renamed");
            0
        }
        Err(StepError::Terminal(terminal)) => {
            println!("{terminal}");
            return Ok(terminal.exit_code());
        }
        Err(error) => report_device_failure(error),
    };

    Ok(match (account, devices) {
        (3, _) | (_, 3) => 3,
        (_, 4) => 4,
        (0, 0) => 0,
        _ => 1,
    })
}

async fn rename_account(
    base_url: &str,
    name: &str,
    signer: VaultSigner,
) -> Result<(), DevicesError> {
    let client = AccountClient::new(base_url)?;
    let session = Session::load_with_signer(signer)?;
    let jwt = session
        .machine
        .exchange(&client, &session.signer, machine::ACCOUNT_AUD)
        .await?;
    client.rename_machine(name, &jwt).await?;
    Ok(())
}

fn report_account_failure(error: DevicesError) -> i32 {
    let (exit, message) = match error {
        DevicesError::Client(ClientError::Api { status, code })
        | DevicesError::Machine(MachineError::Client(ClientError::Api { status, code })) => {
            let reason = match code.as_str() {
                "invalid_request" => Some(
                    "Use a name with 1 to 64 UTF-8 bytes and no control characters or '|'.",
                ),
                "auth_failed" => Some(
                    "The account service couldn't authenticate this computer. Run `ck account login` first.",
                ),
                "machine_revoked" | "machine_not_found" => Some(
                    "This computer is no longer enrolled. Run `ck account login` first.",
                ),
                "label_invalid" => refusal_text(&code),
                _ => refusal_next_step(&code),
            };
            let status_number = status.as_u16();
            // Only echo a code we recognize; an arbitrary error string might contain secrets.
            let message = match reason {
                Some(reason) => format!("{reason} ({code}, HTTP {status_number})"),
                None => {
                    format!("the account service didn't accept the update (HTTP {status_number})")
                }
            };
            (if status.is_client_error() { 3 } else { 1 }, message)
        }
        _ => (1, error.to_string()),
    };
    println!(
        "Account: couldn't rename this computer: {}; {RETRY}.",
        one_line(&message)
    );
    exit
}

fn report_device_failure(error: StepError) -> i32 {
    match error {
        StepError::Terminal(terminal) => terminal.exit_code(),
        StepError::Refused { message, .. } => {
            println!("Connected Devices: rename refused: {}", one_line(&message));
            3
        }
        StepError::Unavailable { message, .. } => {
            println!(
                "Connected Devices: unavailable: {}; {RETRY}.",
                one_line(&message)
            );
            4
        }
        StepError::Failed { message, .. } => {
            println!(
                "Connected Devices: couldn't rename this computer: {}; {RETRY}.",
                one_line(&message)
            );
            1
        }
        StepError::Invalid => {
            println!("Connected Devices: couldn't read the rename result; {RETRY}.");
            1
        }
    }
}

fn one_line(message: &str) -> String {
    message.replace(char::is_control, " ")
}
