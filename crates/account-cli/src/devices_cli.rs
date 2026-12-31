//! `ck account devices`: the command surface over the device-approval route client.

use clap::Subcommand;

use cortexkit_account_cli::{
    client::AccountClient,
    devices::{describe, Devices, DevicesError, LiveTerminal},
    flow::LoginMethod,
};

#[derive(Subcommand)]
pub enum Command {
    /// Show the computers in your account, what is waiting, and what changed recently.
    #[command(
        long_about = "Show the computers in your account, then what is waiting or in progress, then what changed recently. When known, the Connected Devices name comes first. If the account name is different, it appears in parentheses.\n\nFinished removals are shown for 7 days and other finished changes for 30 days.\n\nWith --json, print one read-only report of active account computers. The account name is `name`. When known, the Connected Devices name is `connected_name`. This report never prompts, finishes a sign-in or acknowledges notices. It cannot be used with --all."
    )]
    List {
        /// Also show finished removals and notices of any age, one line for each.
        #[arg(long)]
        all: bool,
        /// Print the active computers as a single JSON document, without prompts.
        #[arg(long, conflicts_with = "all")]
        json: bool,
    },
    /// Say on this computer that the account it was added to with a code is the right one.
    #[command(
        long_about = "Say on this computer that the account it was added to with a code is the right one. Until then it works with none of your other computers. It asks nothing, and repeating it does no harm.\n\nWith --json, it prints one JSON object per line: `accepted` as soon as it counts, then `done` with `account`, `account_name`, `accepted`, `works_with` (`name` and `connected` of each computer) and `waits_until_ms`. `done` comes when every computer is connected, at the latest after 20 seconds, and at once if this computer has to wait for a time. Or it prints `refused` with `code` and `message`: `not_in_account` means that this computer isn't in the account any more."
    )]
    Accept {
        /// Print one JSON object per line, for an app.
        #[arg(long)]
        json: bool,
    },
    /// Approve a waiting device. Takes the request's exact id and the 12-digit code.
    Approve {
        /// The enrollment id from `ck account devices list`.
        enrollment_id: String,
    },
    /// Cancel a device request, or withdraw the one that this computer waits with. This is final.
    #[command(
        long_about = "Cancel the request of a device that wants to join your account. This is final. It also works after the request was approved, as long as the device isn't in yet. A device that is in already has to be removed: with `ck account devices remove` from your account, with `ck callosum devices remove` from Connected Devices.\n\nOn a computer that waits for approval itself, run it without an id to withdraw that computer's own request, also if only its Connected Devices waits. It asks once."
    )]
    Cancel {
        /// The enrollment id from `ck account devices list`. Not needed to withdraw this
        /// computer's own request.
        enrollment_id: Option<String>,
    },
    /// Remove a computer by its exact name or key ID. Removing another computer needs a fresh sign-in.
    ///
    /// Either name from `ck account devices list` works. If more than one computer matches, use a key ID.
    ///
    /// To remove this very computer, use `this-computer` or its key ID. A name that turns out
    /// to be this computer asks first, and without a terminal it is refused.
    /// If none of your other devices can approve a new one, `this-computer` and its key ID ask
    /// first, too, and without a terminal they are refused.
    ///
    /// Removing this very computer takes only its account key. Connected Devices stays signed
    /// in here; to remove that, too, run `ck callosum devices remove this-computer`.
    Remove {
        /// Either name or the key ID from `ck account devices list`, `this-computer`, or this computer's
        /// public key.
        device: String,
        #[arg(
            long,
            value_enum,
            hide_possible_values = true,
            help = "Use this sign-in method to confirm: github, google, apple or passkey. Email also works if the account service can remove a computer with one sign-in. Otherwise, choose from your account's methods."
        )]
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
    relay_base_url: &str,
    no_browser: bool,
    paste: bool,
) -> Result<(), DevicesError> {
    let devices = Devices {
        client,
        base_url,
        relay_base_url,
        no_browser,
        paste,
    };
    let terminal = LiveTerminal;
    let removing = matches!(command, Command::Remove { .. });
    let result = match command {
        Command::List { all, json: false } => devices.list(&terminal, all).await,
        Command::List { json: true, .. } => unreachable!("JSON list uses its own reporter"),
        Command::Accept { .. } => unreachable!("accept reports its own errors"),
        Command::Approve { enrollment_id } => devices.approve(&enrollment_id, &terminal).await,
        Command::Cancel { enrollment_id } => {
            devices
                .cancel_or_withdraw(enrollment_id.as_deref(), &terminal)
                .await
        }
        Command::Remove { device, method } => devices.remove(&device, method, &terminal).await,
        Command::RemovalCancel { removal_id } => devices.removal_cancel(&removal_id).await,
    };
    if let Err(error) = &result {
        if let Some(step) = describe(error) {
            cortexkit_cli_output::errln!("{step}");
        }
        if removing && matches!(error, DevicesError::Output(_)) {
            cortexkit_cli_output::errln!("Nothing was removed.");
        }
    }
    result
}
