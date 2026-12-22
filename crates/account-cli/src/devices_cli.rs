//! `ck account devices`: the command surface over the device-approval route client.

use clap::Subcommand;

use cortexkit_account_cli::{
    client::AccountClient,
    devices::{describe, Devices, DevicesError, LiveTerminal},
    flow::LoginMethod,
};

#[derive(Subcommand)]
pub enum Command {
    /// Show waiting requests, this computer's notices and the computers in your account.
    List,
    /// Approve a waiting device. Takes the request's exact id and the 12-digit code.
    Approve {
        /// The enrollment id from `ck account devices list`.
        enrollment_id: String,
    },
    /// Cancel a waiting device request. Cancellation is final.
    Cancel {
        /// The enrollment id from `ck account devices list`.
        enrollment_id: String,
    },
    /// Remove a computer by its exact name or key ID. Removing another computer needs a fresh sign-in.
    Remove {
        /// A name or key ID from `ck account devices list`, or this computer's public key.
        device: String,
        /// Use this sign-in method to confirm. Otherwise, choose from your account's methods.
        #[arg(long, value_enum)]
        method: Option<LoginMethod>,
    },
    /// Cancel a pending device removal.
    RemovalCancel {
        /// The removal id from `ck account devices list`.
        removal_id: String,
    },
}

pub async fn run(
    command: Command,
    client: &AccountClient,
    base_url: &str,
    no_browser: bool,
    paste: bool,
) -> Result<(), DevicesError> {
    let devices = Devices {
        client,
        base_url,
        no_browser,
        paste,
    };
    let terminal = LiveTerminal;
    let result = match command {
        Command::List => devices.list(&terminal).await,
        Command::Approve { enrollment_id } => devices.approve(&enrollment_id, &terminal).await,
        Command::Cancel { enrollment_id } => devices.cancel(&enrollment_id).await,
        Command::Remove { device, method } => devices.remove(&device, method).await,
        Command::RemovalCancel { removal_id } => devices.removal_cancel(&removal_id).await,
    };
    if let Err(error) = &result {
        if let Some(step) = describe(error) {
            eprintln!("{step}");
        }
    }
    result
}
