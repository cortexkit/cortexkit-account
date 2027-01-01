use std::io::{self, Write};

use clap::Subcommand;
use cortexkit_cli_output::{errln, write_all, Report};
use serde::Serialize;

use cortexkit_account_cli::{
    flow::LoginMethod,
    plexus_relay,
    relay::{self, Config, ConnectOptions, ConnectionState, OldConnection, Progress, Relay},
};

use crate::{relay_connect_output, AppError};

const STATUS_SUMMARY: &str = "Show whether events from a relay source can reach your computers";
const STATUS_HELP: &str = "Show whether events from a relay source can reach your computers. The Credential Vault can make a key that stays on this computer. Older computers can still use a shared key. One computer at a time receives the events.

--json keeps one JSON object on stdout: {ok: true, outcome, progress} on success, or {ok: false, error, message, progress} on failure with the usual nonzero exit code. error is one of the codes that relay connect --help lists.
In outcome, state is connected, needs_attention or not_connected: the app uses it to tell connected from not connected (connected also when another computer made the shared connection or receives the events now, and watched_by_other_computer is then true if one receives them; needs_attention means part of the connection needs attention; not_connected also when the GitHub App is still installed at GitHub). Optional own_key and shared_key tell whether this computer has those keys; disconnected is present and true when events are switched off for the account. Run relay connect again to switch them on. outcome.installations is the array of GitHub installations reported for the account (installation_id, account_login, repository_count, and binding_gen if present); installation_count and repository_count remain the totals.";

const DISCONNECT_SUMMARY: &str =
    "Disconnect a relay event source from your computers without uninstalling any GitHub Apps";
const DISCONNECT_HELP: &str = "Switch off a relay event source on all your computers, without uninstalling any GitHub Apps. GitHub goes on sending events to CortexKit until you uninstall the GitHub App in your GitHub settings. Run relay connect to switch it on again.

--json keeps one JSON object on stdout: {ok: true, outcome, progress} on success, or {ok: false, error, message, progress} on failure with the usual nonzero exit code. error is one of the codes that relay connect --help lists.
After a successful disconnect, outcome.state is not_connected. outcome.installations is the GitHub installations that still exist on GitHub; none of your computers receives their events any more. With an older relay and vault, only this computer and the computers that share their keys with it stop receiving events. If the relay can't switch the source off and this computer has newer vault software, the command exits 4 without removing any keys. Each installation has installation_id, account_login, repository_count, and binding_gen if present. outcome.old_connection is there only if this computer made a connection earlier that this account can't end: in_another_account means that it may still work in another CortexKit account, until this computer is removed there.";

#[derive(Subcommand)]
pub enum Command {
    /// Unbind an installation for every machine on the account. Requires fresh human approval; incoming unbound events drop, not pause.
    Unbind {
        installation_id: u64,
        /// Use paste hand-back instead of loopback for the human approval.
        #[arg(long)]
        paste: bool,
        /// Use this sign-in method to confirm: github, google, apple or passkey. Otherwise, choose
        /// from your account's methods.
        #[arg(long, value_enum, hide_possible_values = true)]
        method: Option<LoginMethod>,
    },
    #[command(about = relay_connect_output::CONNECT_SUMMARY, long_about = relay_connect_output::CONNECT_HELP)]
    Connect {
        /// Event source: github or github-apps.
        source: String,
        /// Replace this computer's own key and any shared key it made that is still in use.
        #[arg(long)]
        rotate: bool,
        /// Open GitHub authorization even when already connected (github only).
        #[arg(long)]
        add_repositories: bool,
        /// Abandon an unfinished GitHub authorization and start a new one (github only).
        #[arg(long)]
        restart: bool,
        /// Stream one flushed JSON object per line (link, waiting, resumed, saving, done/refused) without opening a browser.
        #[arg(long)]
        json: bool,
    },
    #[command(about = STATUS_SUMMARY, long_about = STATUS_HELP)]
    Status {
        /// Event source: github or github-apps.
        #[arg(default_value = "github")]
        source: String,
        /// Emit one JSON object with outcome.state and outcome.installations.
        #[arg(long)]
        json: bool,
    },
    #[command(about = DISCONNECT_SUMMARY, long_about = DISCONNECT_HELP)]
    Disconnect {
        /// Event source: github or github-apps.
        source: String,
        /// Emit one JSON object with outcome.state and outcome.installations.
        #[arg(long)]
        json: bool,
    },
}

pub async fn run(
    command: Command,
    base_url: &str,
    account_base_url: &str,
    no_browser: bool,
) -> Result<i32, AppError> {
    if let Command::Connect {
        source,
        rotate,
        add_repositories,
        restart,
        json: true,
    } = &command
    {
        return Ok(relay_connect_output::connect_json(
            source,
            *rotate,
            *add_repositories,
            *restart,
            base_url,
            account_base_url,
        )
        .await?);
    }
    let json = match &command {
        Command::Unbind { .. } => false,
        Command::Connect { json, .. }
        | Command::Status { json, .. }
        | Command::Disconnect { json, .. } => *json,
    };
    let mut events = Vec::new();
    let mut report =
        matches!(&command, Command::Status { json: false, .. }).then(|| Report::new(io::stdout()));
    let mut report_error = None;
    let mut progress = |event: Progress| {
        if let Progress::Message { message } = &event {
            if json {
                events.push(event);
            } else if let Some(report) = &mut report {
                if report_error.is_none() {
                    report_error = writeln!(report, "{message}").err();
                }
            } else {
                println!("{message}");
            }
        }
    };
    let result = async {
        let mut config = Config::from_env()?;
        config.base_url = base_url.into();
        config.account_base_url = account_base_url.into();
        config.open_browser = Box::new(move |url| {
            let opened = !no_browser && cortexkit_account_cli::flow::try_open_browser(url);
            if !opened {
                println!("Open this URL manually: {url}");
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
                write_all(b"Installation unbound for every machine.\n")?;
                Ok(None)
            }
            Command::Connect {
                source,
                rotate,
                add_repositories,
                restart,
                ..
            } => {
                let mut notice_delivery = None;
                let outcome = relay
                    .connect_with_notice(
                        &source,
                        ConnectOptions {
                            rotate,
                            add_repositories,
                            restart,
                            saved: plexus_relay::saved_connection(&source).await,
                        },
                        &mut progress,
                        |message| {
                            let delivery = write_all(format!("{message}\n").as_bytes());
                            let delivered = delivery.is_ok();
                            notice_delivery = Some(delivery);
                            delivered
                        },
                    )
                    .await?;
                let showed_notice = notice_delivery.is_some();
                if let Some(delivery) = notice_delivery {
                    delivery?;
                }
                let shown = output(json, &outcome.message, &outcome)?;
                warn_of_old_connection(json, outcome.old_connection, &outcome.source)?;
                if !json
                    && !showed_notice
                    && outcome.source == "github"
                    && matches!(outcome.state, ConnectionState::AlreadyConnected)
                {
                    write_all(b"To connect another GitHub account or an organization, run `ck account relay connect github --add-repositories`.\n")?;
                }
                Ok(shown)
            }
            Command::Status { source, .. } => {
                let outcome = relay.status(&source, &mut progress).await?;
                let plexus = plexus_relay::status_for_source(&outcome.source).await;
                if let Some(message) = plexus.detail_line() {
                    progress(Progress::Message { message });
                }
                let outcome = outcome.with_plexus(plexus);
                if json {
                    output(true, &outcome.message, &outcome)
                } else {
                    progress(Progress::Message {
                        message: outcome.message,
                    });
                    Ok(None)
                }
            }
            Command::Disconnect { source, .. } => {
                let outcome = relay.disconnect(&source, &mut progress).await?;
                let shown = output(json, &outcome.message, &outcome)?;
                warn_of_old_connection(json, outcome.old_connection, &outcome.source)?;
                Ok(shown)
            }
        }
    }
    .await;
    let report_error = report_error.or_else(|| report.and_then(|mut report| report.flush().err()));
    match result {
        Ok(outcome) => {
            if let Some(error) = report_error {
                return Err(error.into());
            }
            if let Some(outcome) = outcome {
                write_json(serde_json::json!({"ok":true,"outcome":outcome,"progress":events}))?;
            }
            Ok(0)
        }
        Err(error) => {
            let json_error = match &error {
                AppError::Relay(error) if json => write_json(serde_json::json!({
                    "ok": false,
                    "error": relay::connect_refusal_code(error),
                    "message": error.to_string(),
                    "progress": events,
                }))
                .err(),
                _ => None,
            };
            if let Some(delivery) = report_error.or(json_error) {
                errln!("ck account: {}", AppError::Output(delivery));
            }
            Err(error)
        }
    }
}

/// With --json, the outcome's own member says it.
fn warn_of_old_connection(json: bool, old: Option<OldConnection>, source: &str) -> io::Result<()> {
    if let Some(old) = old.filter(|_| !json) {
        write_all(format!("{}\n", old.warning(source)).as_bytes())?;
    }
    Ok(())
}

/// Prints the result as text, or gives back its JSON for the one object that --json prints.
fn output(
    json: bool,
    message: &str,
    outcome: &impl Serialize,
) -> Result<Option<serde_json::Value>, AppError> {
    if !json {
        write_all(format!("{message}\n").as_bytes())?;
        return Ok(None);
    }
    serde_json::to_value(outcome)
        .map(Some)
        .map_err(|_| relay::Error::InvalidResponse.into())
}

fn write_json(value: serde_json::Value) -> io::Result<()> {
    write_all(format!("{value}\n").as_bytes())
}
