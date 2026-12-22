use clap::Subcommand;
use serde::Serialize;

use cortexkit_account_cli::{
    flow::LoginMethod,
    relay::{self, Config, ConnectOptions, Progress, Relay},
};

#[derive(Subcommand)]
pub enum Command {
    /// Unbind an installation for every machine on the account. Requires fresh human approval; incoming unbound events drop, not pause.
    Unbind {
        installation_id: u64,
        /// Use paste hand-back instead of loopback for the human approval.
        #[arg(long)]
        paste: bool,
        /// Use this sign-in method to confirm. Otherwise, choose from your account's methods.
        #[arg(long, value_enum)]
        method: Option<LoginMethod>,
    },
    /// Connect a relay event source to this machine.
    Connect {
        /// Event source: github or github-apps.
        source: String,
        /// Replace this machine's credential, then revoke its previous credential.
        #[arg(long)]
        rotate: bool,
        /// Open GitHub authorization even when already connected (github only).
        #[arg(long)]
        add_repositories: bool,
        /// Abandon an unfinished GitHub authorization and start a new one (github only).
        #[arg(long)]
        restart: bool,
        /// Emit a machine-readable outcome instead of progress lines.
        #[arg(long)]
        json: bool,
    },
    /// Show whether events from a relay source can reach this machine.
    Status {
        /// Event source: github or github-apps.
        #[arg(default_value = "github")]
        source: String,
        /// Emit a machine-readable outcome instead of progress lines.
        #[arg(long)]
        json: bool,
    },
    /// Disconnect a relay event source from this machine without uninstalling any GitHub Apps.
    Disconnect {
        /// Event source: github or github-apps.
        source: String,
        /// Emit a machine-readable outcome instead of progress lines.
        #[arg(long)]
        json: bool,
    },
}

pub async fn run(
    command: Command,
    base_url: &str,
    account_base_url: &str,
    no_browser: bool,
) -> Result<(), relay::Error> {
    let json = match &command {
        Command::Unbind { .. } => false,
        Command::Connect { json, .. }
        | Command::Status { json, .. }
        | Command::Disconnect { json, .. } => *json,
    };
    let mut events = Vec::new();
    let mut progress = |event: Progress| {
        if !json {
            match &event {
                Progress::Message { message } => {
                    println!("{message}")
                }
            }
        }
        events.push(event);
    };
    let result = async {
        let mut config = Config::from_env()?;
        config.base_url = base_url.into();
        config.account_base_url = account_base_url.into();
        config.open_browser = Box::new(move |url| {
            let opened = !no_browser && cortexkit_account_cli::flow::try_open_browser(url);
            if !opened {
                if json {
                    eprintln!("Open this URL manually: {url}");
                } else {
                    println!("Open this URL manually: {url}");
                }
            }
            opened
        });
        let relay = Relay::new(config)?;
        match command {
            Command::Unbind {
                installation_id,
                paste,
                method,
            } => {
                relay
                    .unbind(installation_id, paste, no_browser, method)
                    .await?;
                output(
                    json,
                    "Installation unbound for every machine.",
                    &serde_json::json!({"unbound":true}),
                )
            }
            Command::Connect {
                source,
                rotate,
                add_repositories,
                restart,
                ..
            } => {
                let outcome = relay
                    .connect(
                        &source,
                        ConnectOptions {
                            rotate,
                            add_repositories,
                            restart,
                        },
                        &mut progress,
                    )
                    .await?;
                output(json, &outcome.message, &outcome)
            }
            Command::Status { source, .. } => {
                let outcome = relay.status(&source, &mut progress).await?;
                let plexus =
                    cortexkit_account_cli::plexus_relay::status_for_source(&outcome.source).await;
                if let Some(message) = plexus.detail_line() {
                    progress(Progress::Message { message });
                }
                let outcome = outcome.with_plexus(plexus);
                output(json, &outcome.message, &outcome)
            }
            Command::Disconnect { source, .. } => {
                let outcome = relay.disconnect(&source, &mut progress).await?;
                output(json, &outcome.message, &outcome)
            }
        }
    }
    .await;
    match result {
        Ok(outcome) => {
            if json {
                println!(
                    "{}",
                    serde_json::json!({"ok":true,"outcome":outcome,"progress":events})
                );
            }
            Ok(())
        }
        Err(error) => {
            if json {
                println!(
                    "{}",
                    serde_json::json!({"ok":false,"error":error,"message":error.to_string(),"progress":events})
                );
            }
            Err(error)
        }
    }
}

fn output(
    json: bool,
    message: &str,
    outcome: &impl Serialize,
) -> Result<serde_json::Value, relay::Error> {
    if !json {
        println!("{message}");
    }
    serde_json::to_value(outcome).map_err(|_| relay::Error::InvalidResponse)
}
