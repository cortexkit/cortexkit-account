#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
compile_error!("ck-account supports macOS, Linux and Windows");

mod deletion_cli;
mod devices_cli;
mod json_line;
mod login_output;
mod new_computer_cli;
mod publisher_cli;
mod relay_cli;
mod relay_connect_output;
mod rename_cli;

#[cfg(test)]
#[path = "../tests/command_examples/mod.rs"]
mod command_examples;

use std::{
    cell::Cell,
    io::{self, IsTerminal, Write},
    path::{Path, PathBuf},
};

use clap::{CommandFactory, Parser, Subcommand};
use cortexkit_cli_output::{errln, write_all, Report};
use serde_json::json;
use thiserror::Error;
use zeroize::Zeroizing;

use cortexkit_account_cli::{
    client::{
        AccountClient, ClientError, LinkPrepare, LinkResult, Pause, ACCOUNT_ORIGIN, RELAY_ORIGIN,
    },
    connected_devices::{
        ConnectedDevices, JoinSteps, SharedPermissions, SharedPermissionsError, StepError,
    },
    cooldown,
    deletion::{self, DeletionError, TerminalRefusal},
    devices::{Devices, Terminal},
    first_computer::{AppSignIn, FirstError, InputError},
    flow::{
        authenticate, decode_link_claims, prompt, Authenticated, Binding, FlowError, LoginMethod,
    },
    join_enroll, line_causes, login_choice,
    machine::{self, EnrollmentProgress, Handoff, Machine, Start},
    machine_identity,
    machine_signer::{machine_key_number, MachineSigner, VaultSigner},
    pair_login,
    proof::{ProofAction, ProofError, ProofKey},
    relay,
    secret_file::{
        check_names_file, check_secret_output, default_jwt_path, write_secret_atomic, OutputPair,
        SecretFileError,
    },
    status,
};

// One summary per command, shared by clap's command list and the status command's
// help. Users reach this binary as `ck account`, so every usage line and hint names
// that command, never the `ck-account` file.
const STATUS_SUMMARY: &str = "Show the signed-in account and this computer";
const STATUS_LONG: &str = "Show the signed-in account and this computer.\n\n\
In a terminal, also check whether Connected Devices is signed in to the same account.\n\n\
With --json, prints one object with this shape (null fields remain present):\n\
{\"signed_in\": bool, \"account_id\": string|null, \"methods\": [{\"kind\",\"label\"}]|null, \"computer\": {\"label\",\"key_id\",\"created_at_ms\",\"last_used_at_ms\",\"revoked\": bool}|null, \"deletion\": object|null, \"reachable\": bool, \"error\": {\"code\",\"message\"}|null}.\n\
Times are Unix milliseconds or null when no live key record was read. A removed\n\
computer, a service failure, or files or a vault that can't be read print an error\n\
object and exit 1. A computer without an account key and without a request prints\n\
signed_in=false and exits 0. A saved enrollment that has not finished\n\
also exits 0 with signed_in=false and a joining object: account_id, state (waiting,\n\
approved, cancelled or unknown), and by_itself_at_ms when automatic approval has a time.\n\
For a waiting or approved pair request, status asks Connected Devices once. If it\n\
refuses the join, joining also includes causes and a message with the next step.\n\
If only deletion status is unavailable, the\n\
account details are still shown and the command exits 0. A deletion request shows when\n\
it can start and how to cancel, or why it was cancelled. A deleted account\n\
prints signed_in=false and exits 5. `ck account login` clears it and signs in anew,\n\
and `ck account forget` only clears it.";
const LOGIN_SUMMARY: &str =
    "Enroll this machine with GitHub, Google, Apple, Passkey or Email for persistent account access";
const RENAME_SUMMARY: &str = "Rename this computer on your account and in Connected Devices";
const RENAME_LONG: &str = "Rename this computer on your account and in Connected Devices. \
No approval is needed. This computer keeps this name when it signs in again.\n\n\
The name must be 1 to 64 UTF-8 bytes without control characters or '|'. \
If only one update succeeds, run the same command again to finish.\n\n\
Exits 0 when both updates succeed, 3 if either is refused, 4 if Connected Devices \
is unavailable and neither is refused, or 1 for other failures.";
const LINK_SUMMARY: &str =
    "Add another way to sign in to your account, or merge a second account into it";
const DEVICES_SUMMARY: &str = "Review device requests, removals and this computer's notices";
const RELAY_SUMMARY: &str = "Connect a relay event source, check its status, or disconnect it";
const HUMAN_TOKEN_SUMMARY: &str =
    "Sign in once and write a short-lived token, plus the sign-in context for enrolling a computer";

#[derive(Parser)]
#[command(
    name = "ck account",
    bin_name = "ck account",
    about = "CortexKit account",
    disable_help_subcommand = true
)]
struct Cli {
    /// Account-service origin. HTTP is accepted only on loopback for tests.
    #[cfg(feature = "test-seam")]
    #[arg(long, default_value = ACCOUNT_ORIGIN, global = true)]
    base_url: String,
    /// Webhook relay origin. HTTP is accepted only on loopback for tests.
    #[cfg(feature = "test-seam")]
    #[arg(long, default_value = RELAY_ORIGIN, global = true)]
    relay_base_url: String,
    /// Print browser links instead of opening them. For `login`, `devices remove` and
    /// `relay unbind`, the page returns to this computer. To open their link on another
    /// device, add --paste. All other links work on any device.
    #[arg(long, global = true)]
    no_browser: bool,
    /// Type the code from the browser page here. The page then doesn't return to this
    /// computer. Only for `login`, `devices remove` and `relay unbind`.
    #[arg(long, global = true)]
    paste: bool,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    #[command(about = STATUS_SUMMARY, long_about = STATUS_LONG)]
    Status {
        /// Print the stable JSON status object instead of human-readable text.
        #[arg(long)]
        json: bool,
    },
    #[command(about = deletion_cli::DELETE_SUMMARY, long_about = deletion_cli::DELETE_HELP)]
    Delete {
        /// Cancel a pending deletion using this computer's connection.
        #[arg(long, conflicts_with_all = ["method", "email"])]
        cancel: bool,
        /// Sign-in method for requesting deletion. Prompts when omitted.
        #[arg(long, value_enum)]
        method: Option<LoginMethod>,
        /// Address to sign in with, for the email method.
        #[arg(long)]
        email: Option<String>,
    },
    #[command(about = deletion_cli::FORGET_SUMMARY, long_about = deletion_cli::FORGET_HELP)]
    Forget,
    #[command(about = LOGIN_SUMMARY, long_about = login_output::HELP)]
    Login {
        /// Print the supported computer and confirmation methods as one JSON line, without signing in.
        /// With --new, ask the account service whether a new computer may show a code, too.
        #[arg(long, conflicts_with_all = ["method", "paste", "no_browser", "account", "pair", "no_pair", "finish", "json", "signed_in", "sign_in", "resume", "name"])]
        methods: bool,
        /// In a terminal, omit this option to choose a sign-in method. Without a terminal, use
        /// github (default), google, apple, passkey or email.
        #[arg(long, value_enum, hide_possible_values = true)]
        method: Option<LoginMethod>,
        /// Print the sign-in link without opening a browser, and paste the completion
        /// code instead of using a local redirect.
        #[arg(long)]
        paste: bool,
        /// Expected sign-in: GitHub login (optional @), verified email from Email, Apple or Google,
        /// or account identifier (ULID). Only the ULID matches for passkey or a sign-in without a verified email or GitHub login.
        /// A match skips confirmation; required when stdin or stdout is not a terminal.
        #[arg(long)]
        account: Option<String>,
        /// Also join this computer to Connected Devices in the same sign-in, so one
        /// approval adds both. If one of the two is signed in here already, only the other one
        /// is added.
        #[arg(long)]
        pair: bool,
        /// Sign in without offering to connect this computer to your other devices.
        #[arg(long, conflicts_with = "pair")]
        no_pair: bool,
        #[arg(long, hide = true, conflicts_with_all = ["pair", "json", "account", "method", "resume"])]
        finish: bool,
        /// With --pair, stream JSON lines without opening a browser. Connected Devices output goes to stderr.
        #[arg(long, requires = "pair")]
        json: bool,
        /// With --pair --json, for an app that has just signed the person in: read that
        /// sign-in from stdin and add this computer with it, if it is the account's first.
        #[arg(long, requires_all = ["pair", "json"], conflicts_with = "account")]
        signed_in: bool,
        /// With --pair --json, for an app that opens the sign-in page itself: sign in without
        /// naming the account before, and report who signed in. The app opens `open` from the link line.
        #[arg(long, requires_all = ["pair", "json"], conflicts_with_all = ["account", "signed_in", "resume", "paste", "no_pair"])]
        sign_in: bool,
        /// With --pair, only go on with a request that this computer already made, and
        /// refuse if there is none. Never starts a new sign-in.
        #[arg(long, requires = "pair", conflicts_with_all = ["method", "paste", "signed_in"])]
        resume: bool,
        /// With --pair --json, show a code that one of your devices scans. It allows this computer,
        /// and nobody signs in here.
        #[arg(long, requires_all = ["pair", "json"], conflicts_with_all = ["account", "signed_in", "sign_in", "resume", "paste", "no_pair", "method", "finish"])]
        new: bool,
        /// With --new, what your other devices call this computer: at most 64 bytes, without |.
        #[arg(long, requires = "new")]
        name: Option<String>,
    },
    #[command(about = publisher_cli::SUMMARY, long_about = publisher_cli::HELP)]
    PublisherKey(publisher_cli::Command),
    #[command(about = RENAME_SUMMARY, long_about = RENAME_LONG)]
    Rename {
        /// New name. Quote it if it contains spaces.
        name: String,
    },
    #[command(about = LINK_SUMMARY)]
    Link {
        #[arg(long, value_enum)]
        primary: Option<LoginMethod>,
        #[arg(long, value_enum)]
        secondary: Option<LoginMethod>,
        #[arg(long)]
        primary_email: Option<String>,
        #[arg(long)]
        secondary_email: Option<String>,
        #[arg(long, value_parser = output_path)]
        output: Option<PathBuf>,
        #[command(subcommand)]
        command: Option<LinkCommand>,
    },
    #[command(about = DEVICES_SUMMARY)]
    Devices {
        #[command(subcommand)]
        command: devices_cli::Command,
    },
    #[command(about = RELAY_SUMMARY)]
    Relay {
        #[command(subcommand)]
        command: relay_cli::Command,
    },
    /// Some services, such as adding a device to the rendezvous roster or enrolling a
    /// computer on an enforced account, accept only material from a person who just
    /// signed in, never a machine-minted one, so that a stolen machine key can't do them.
    /// This runs one ordinary sign-in and writes that token to a file for the other tool
    /// to read, and, when asked, the matching sign-in context for enrolling a computer.
    /// It needs no vault and no machine key. Both files expire quickly: the token after
    /// 15 minutes, and the sign-in context after five.
    #[command(name = "human-token", about = HUMAN_TOKEN_SUMMARY)]
    HumanToken {
        #[arg(long, value_enum, default_value_t = LoginMethod::Github)]
        method: LoginMethod,
        /// Address to sign in with, for the email method.
        #[arg(long)]
        email: Option<String>,
        /// File to write the token to (owner-only). Stdout is refused.
        #[arg(long, value_parser = output_path)]
        output: PathBuf,
        /// File to write this sign-in's context to (owner-only), for enrolling a computer
        /// on an account that requires device approval. Both outputs must share one folder.
        /// Stdout is refused.
        #[arg(long, value_parser = output_path)]
        signin_context_output: Option<PathBuf>,
    },
}

/// `ck account link cancel` vetoes a held account merge with this computer's key.
#[derive(Subcommand)]
enum LinkCommand {
    /// Veto a held account merge. The merge id comes from the link command's output.
    Cancel {
        /// The held merge's id.
        merge_id: String,
    },
}

fn output_path(raw: &str) -> Result<PathBuf, String> {
    if raw == "-" {
        return Err("JWT output must be a file, not stdout".into());
    }
    let path = PathBuf::from(raw);
    check_names_file(&path).map_err(|error| error.to_string())?;
    Ok(path)
}

enum StandaloneReply {
    Required(&'static str),
    Version(String),
}

// The dispatcher needs a single headline within two seconds for `ck-account --ck-domain`.
// Answer standalone probes before parsing, without config, a session or network access.
fn standalone_reply(arg: &str) -> Option<StandaloneReply> {
    match arg {
        "--ck-domain" => Some(StandaloneReply::Required(
            "CortexKit account: login, link, relay connect\n",
        )),
        "--causes" => Some(StandaloneReply::Required(include_str!(
            "../../../causes-account.json"
        ))),
        "--version" | "-V" => Some(StandaloneReply::Version(format!(
            "ck-account {} ({})\n",
            env!("CARGO_PKG_VERSION"),
            option_env!("CK_BUILD_REV").unwrap_or("unknown")
        ))),
        _ => None,
    }
}

async fn run_command() -> Result<i32, AppError> {
    let mut args = std::env::args_os().skip(1);
    if let (Some(arg), None) = (args.next(), args.next()) {
        if let Some(reply) = arg.to_str().and_then(standalone_reply) {
            match reply {
                StandaloneReply::Required(text) => write_all(text.as_bytes())?,
                StandaloneReply::Version(text) => {
                    let mut report = Report::new(io::stdout().lock());
                    report.write_all(text.as_bytes())?;
                    report.flush()?;
                }
            }
            return Ok(0);
        }
    }
    match Cli::try_parse() {
        Ok(cli) => run(cli).await,
        Err(error) if error.use_stderr() => {
            // Keep Clap's usage text, coloring and exit code.
            let _ = error.print();
            Ok(error.exit_code())
        }
        Err(help) => {
            // Clap renders help with terminal-aware coloring, but its exit method
            // ignores every write error, not just a closed pipe.
            match help.print().and_then(|()| io::stdout().lock().flush()) {
                Ok(()) => Ok(help.exit_code()),
                Err(error) if error.kind() == io::ErrorKind::BrokenPipe => Ok(help.exit_code()),
                Err(error) => Err(error.into()),
            }
        }
    }
}

#[tokio::main]
async fn main() {
    match run_command().await {
        Ok(0) => {}
        Ok(code) => std::process::exit(code),
        Err(error) => {
            errln!("ck account: {}", error_text(&error));
            if let Some(pause) = Pause::from_error(&error) {
                errln!("ck account: {pause}");
            }
            std::process::exit(exit_code(&error));
        }
    }
}

/// The sentence for `error`. A refusal because the account is being deleted reads the same for
/// every command, except where a new sign-in met it: nothing of that account is saved here yet,
/// so the usual advice to clear it would lead nowhere.
fn error_text(error: &AppError) -> String {
    use pair_login::PairError;
    let met_at_sign_in = matches!(
        error,
        AppError::Machine(machine::Error::AccountGone(_))
            | AppError::Machine(machine::Error::RequestAccountGone(_))
            | AppError::Pair(PairError::AccountGone(_))
    );
    if let AppError::FirstComputer(ClientError::Terminal(gone @ TerminalRefusal::Deleted)) = error {
        return PairError::AccountGone(*gone).to_string();
    }
    if matches!(error, AppError::NewComputer(_)) {
        return error.to_string();
    }
    match TerminalRefusal::from_error(error) {
        Some(terminal) if !met_at_sign_in => terminal.to_string(),
        _ => error.to_string(),
    }
}

/// The seconds after which the service wants to be asked again, for an app.
fn retry_after_s(error: &AppError) -> Option<u64> {
    match refusal_of(error) {
        Some(ClientError::EnrollmentCooldown(seconds) | ClientError::RateLimited(seconds)) => {
            *seconds
        }
        _ => match error {
            AppError::NewComputer(refusal) => refusal.retry_after_s(),
            error => Pause::from_error(error).map(|pause| pause.0),
        },
    }
}

/// Exit codes `ck setup` reads after `ck account login --pair`: 3 when the request
/// ended and a new run starts a new one (an approving device cancelled it, or Connected
/// Devices refused its half) or when Connected Devices is in an account already
/// and the account key can't be added there, or isn't in the account that the key is in,
/// or when another computer has taken this one's place,
/// 4 when Connected Devices was unavailable: before any sign-in started, or at the very end,
/// when the account key is saved already and only its own half couldn't be confirmed.
/// Every other failure is 1, and running the command again
/// finishes a request that is still in flight.
///
/// 3 is also the exit code if Connected Devices alone says that the join is over
/// (`join_ended`, `join_refused`). The request is then still saved, the message says so, and a
/// new run goes on with it instead of starting a new one.
fn exit_code(error: &AppError) -> i32 {
    if let Some(terminal) = TerminalRefusal::from_error(error) {
        return terminal.exit_code();
    }
    match error {
        AppError::Deletion(error) => error.exit_code(),
        AppError::ForgetRefused => deletion::EXIT_FORGET_REFUSED,
        AppError::NewComputer(refusal) => refusal.exit_code(),
        AppError::LoginRefusal(login_output::Refusal::CancelledBeforeItWaited) => 3,
        AppError::Relay(relay::Error::DisconnectUnavailable { .. }) => 4,
        AppError::Relay(error) if error.terminal().is_some() => {
            error.terminal().expect("terminal refusal").exit_code()
        }
        AppError::Machine(
            machine::Error::EnrollmentCancelled
            | machine::Error::EnrollmentDeclined
            | machine::Error::EnrollmentMissing
            | machine::Error::JoinEnded { .. }
            | machine::Error::JoinRefused { .. }
            | machine::Error::OtherHalfEnded
            | machine::Error::ConnectedDevicesElsewhere
            | machine::Error::InOtherAccount { .. },
        ) => 3,
        AppError::Pair(
            pair_login::PairError::AlreadyJoined { .. }
            | pair_login::PairError::WaitsForAnother
            | pair_login::PairError::OtherHalfMissing(_)
            | pair_login::PairError::AccountNotNamed
            | pair_login::PairError::DeviceReplaced
            | pair_login::PairError::OwnRequestWaits
            | pair_login::PairError::RequestOver
            | pair_login::PairError::SignInNotTaken(_)
            | pair_login::PairError::AnswerNotProven
            | pair_login::PairError::Machine(machine::Error::ConnectedDevicesElsewhere),
        ) => 3,
        AppError::Pair(pair_login::PairError::Step(StepError::Refused { .. })) => 3,
        AppError::Pair(
            pair_login::PairError::Step(StepError::Unavailable { .. })
            | pair_login::PairError::ServiceBusy,
        ) => 4,
        _ => 1,
    }
}

async fn run(cli: Cli) -> Result<i32, AppError> {
    #[cfg(feature = "test-seam")]
    let (base_url, relay_base_url) = (cli.base_url.as_str(), cli.relay_base_url.as_str());
    #[cfg(not(feature = "test-seam"))]
    let (base_url, relay_base_url) = (ACCOUNT_ORIGIN, RELAY_ORIGIN);
    let command = match cli.command {
        Some(Command::Rename { name }) => return Ok(rename_cli::run(base_url, &name).await?),
        Some(Command::PublisherKey(command)) => {
            if command.json {
                return publisher_cli::run_json(command, base_url, cli.paste).await;
            }
            if cli.paste {
                return Err(AppError::Usage(
                    "Publisher key sign-in does not use a local redirect; run without --paste."
                        .into(),
                ));
            }
            publisher_cli::run(command, base_url, cli.no_browser).await?;
            return Ok(0);
        }
        Some(Command::Login {
            methods: true, new, ..
        }) => {
            // Clap checks the login options, but it does not detect conflicts with
            // the browser options parsed by the parent command.
            let browser_flag = if cli.paste {
                Some("--paste")
            } else if cli.no_browser {
                Some("--no-browser")
            } else {
                None
            };
            if let Some(flag) = browser_flag {
                let error = Cli::command().error(
                    clap::error::ErrorKind::ArgumentConflict,
                    format!("the argument '--methods' cannot be used with '{flag}'"),
                );
                let _ = error.print();
                return Ok(error.exit_code());
            }
            // Apps wait only a second for the plain line, so only `--new` uses the network.
            let new_computer = new && cortexkit_account_cli::new_computer::open_to_all().await;
            write_all(login_choice::methods_json_line(new_computer).as_bytes())?;
            return Ok(0);
        }
        Some(Command::Login { finish: true, .. }) => {
            return Ok(cortexkit_account_cli::login_finish::run(base_url).await);
        }
        Some(Command::Login {
            new: true, name, ..
        }) => {
            if cli.paste {
                let error = Cli::command().error(
                    clap::error::ErrorKind::ArgumentConflict,
                    "the argument '--new' cannot be used with '--paste'",
                );
                let _ = error.print();
                return Ok(error.exit_code());
            }
            return new_computer_cli::run(base_url, name.as_deref()).await;
        }
        Some(Command::Login {
            method,
            paste,
            account,
            pair,
            no_pair,
            json,
            signed_in,
            sign_in,
            resume,
            finish: false,
            methods: false,
            new: false,
            name: _,
        }) => {
            let output = login_output::Output::new(json).for_sign_in(sign_in);
            let options = LoginOptions {
                method,
                paste: paste || (json && cli.paste),
                // A screenless terminal already gets a pasted code. Don't offer a
                // browser here or wait for Enter before showing the link.
                no_browser: cli.no_browser || (!json && machine::headless()),
                expected_account: account.as_deref(),
                pair,
                no_pair,
                signed_in,
                resume,
                output: &output,
            };
            let result = async {
                let client = AccountClient::new(base_url)?;
                login(&client, options).await
            }
            .await;
            if let (Ok(account), Ok(path)) = (&result, machine::state_path()) {
                cooldown::signed_in(&path, account);
            }
            if result.is_ok()
                && !pair
                && !resume
                && !output.was_offered_pairing()
                && login_choice::interactive(json)
            {
                output.human_line(format_args!("{}", login_choice::PAIR_TIP));
            }
            return output.finish(result);
        }
        Some(Command::Devices {
            command: devices_cli::Command::List { json: true, .. },
        }) => return Ok(cortexkit_account_cli::devices_list_json::run(base_url).await?),
        Some(Command::Devices {
            command: devices_cli::Command::Leave { json },
        }) => return Ok(cortexkit_account_cli::devices_leave::run(base_url, json).await?),
        Some(Command::Devices {
            command: devices_cli::Command::Accept { json },
        }) => return new_computer_cli::accept(base_url, json).await,
        Some(command) => command,
        None => return Ok(status::run(&AccountClient::new(base_url)?, false, true).await?),
    };
    let client = AccountClient::new(base_url)?;
    match command {
        Command::Rename { .. } => unreachable!("rename reports its own account client errors"),
        Command::PublisherKey(_) => {
            unreachable!("publisher-key checks the catalog before signing in")
        }
        Command::Status { json } => {
            return Ok(status::run(&client, json, false).await?);
        }
        Command::Delete { cancel: true, .. } => deletion_cli::cancel(&client).await?,
        Command::Delete { method, email, .. } => {
            deletion_cli::request(&client, method, email.as_deref(), cli.no_browser).await?;
        }
        Command::Forget => deletion_cli::forget(&client).await?,
        Command::Relay { command } => {
            return relay_cli::run(command, relay_base_url, base_url, cli.no_browser).await;
        }
        Command::HumanToken {
            method,
            email,
            output,
            signin_context_output,
        } => {
            if let Some(path) = &signin_context_output {
                OutputPair::prepare(&output, path)?;
            } else {
                check_secret_output(&output)?;
            }
            let signed_in =
                ordinary_sign_in(&client, method, email.as_deref(), cli.no_browser).await?;
            human_token(signed_in, &output, signin_context_output.as_deref())?;
        }
        Command::Login { .. } => unreachable!("login reports its own account client errors"),
        Command::Devices { command } => {
            devices_cli::run(
                command,
                &client,
                base_url,
                relay_base_url,
                cli.no_browser,
                cli.paste,
            )
            .await?;
        }
        Command::Link {
            command: Some(LinkCommand::Cancel { merge_id }),
            ..
        } => {
            let devices = Devices {
                client: &client,
                base_url,
                relay_base_url,
                no_browser: cli.no_browser,
                paste: cli.paste,
            };
            devices.merge_cancel(&merge_id).await?;
        }
        Command::Link {
            command: None,
            primary,
            secondary,
            primary_email,
            secondary_email,
            output,
        } => {
            let explicit_output = output.is_some();
            let output = output.map_or_else(default_jwt_path, Ok)?;
            check_secret_output(&output)?;
            let primary = choose_method(primary, "How do you sign in to your account now?")?;
            let secondary = choose_method(secondary, "Which way to sign in do you want to add?")?;
            if primary == secondary {
                return Err(AppError::Usage(
                    "Choose two different ways to sign in: the one you use now, and the one to add."
                        .into(),
                ));
            }
            for line in link_lines(primary, secondary) {
                println!("{line}");
            }
            require_link_confirmation("Type LINK to begin: ")?;

            let key = ProofKey::generate();
            let prepared: LinkPrepare = client
                .post(
                    "/v1/account/link/prepare",
                    &json!({
                        "secondary_method": secondary.as_str(),
                        "client_pubkey": key.public_key_base64url(),
                    }),
                )
                .await?;
            let authorization = authenticate(
                &client,
                primary,
                primary_email.as_deref(),
                false,
                Binding::Primary {
                    link_handle: &prepared.link_handle,
                },
                cli.no_browser,
            )
            .await?
            .token;
            let authorization_claims = decode_link_claims(&authorization)?;
            let link_token = authenticate(
                &client,
                secondary,
                secondary_email.as_deref(),
                false,
                Binding::Secondary {
                    link_handle: &prepared.link_handle,
                    authorization: &authorization,
                    key: &key,
                    claims: &authorization_claims,
                },
                cli.no_browser,
            )
            .await?
            .token;
            let link_claims = decode_link_claims(&link_token)?;
            println!(
                "Ready to add {}{} to the account you open with {}{}.",
                way(&cortexkit_account_cli::display::label(
                    &link_claims.secondary_method,
                    16,
                    &[&link_token, &authorization]
                )),
                display_email(
                    link_claims.secondary_email.as_deref(),
                    &[&link_token, &authorization]
                ),
                way(link_claims
                    .primary_method
                    .as_deref()
                    .filter(|method| method.parse::<LoginMethod>().is_ok())
                    .unwrap_or(primary.as_str())),
                display_email(
                    link_claims.primary_email.as_deref(),
                    &[&link_token, &authorization]
                ),
            );
            require_link_confirmation("Type LINK again to add it: ")?;

            let commit_proof = key.sign(
                ProofAction::MergeCommit,
                &link_claims.jti,
                &link_claims.link_handle,
                &link_claims.secondary_method,
            )?;
            #[derive(serde::Serialize)]
            struct LinkCommit<'a> {
                link_token: &'a str,
                client_nonce: &'a str,
                client_signature: &'a str,
            }
            let body = LinkCommit {
                link_token: &link_token,
                client_nonce: &commit_proof.client_nonce,
                client_signature: &commit_proof.client_signature,
            };
            let send = || client.post::<LinkResult, _>("/v1/account/link", &body);
            let first = send().await;
            let result = if link_reply_unclear(&first) {
                errln!("The answer got lost on the way. Asking for it again.");
                // The service recognizes the original operation by the same token
                // and proof; generating another proof would change the request.
                repeated_link_reply(send().await)?
            } else {
                first?
            };
            if let ("pending", Some(waiting)) = (result.status.as_str(), &result.merge) {
                let lines = cortexkit_account_cli::notice::waiting_link_lines(
                    waiting,
                    primary.as_str(),
                    secondary.as_str(),
                )
                .map_err(cortexkit_account_cli::devices::DevicesError::from)?;
                println!("\n{}", lines.join("\n"));
                if explicit_output {
                    println!("No session was written, because the accounts aren't linked yet.");
                }
                return Ok(0);
            }
            let result = link_committed(result)?;
            let token = result.account_jwt.as_ref().ok_or_else(|| {
                AppError::Usage("the link reply carried no account session".into())
            })?;
            write_secret_atomic(&output, token.as_bytes()).map_err(AppError::LinkOutput)?;
            let secrets = [link_token.as_str(), authorization.as_str(), token.as_str()];
            let label = |value| cortexkit_account_cli::display::label(value, 64, &secrets);
            println!(
                "You can now sign in to your account with {}, too. Account {} (operation {}).",
                way(&label(&result.secondary_method)),
                label(&result.account_id),
                label(&result.operation_id)
            );
            // Adding a way that opens this account already ends no other one.
            if result.absorbed_account_id != result.account_id {
                println!(
                    "The separate account {} that it opened is gone.",
                    label(&result.absorbed_account_id)
                );
            }
            println!("Account JWT written securely to {}", output.display());
        }
    }
    Ok(0)
}

struct LoginOptions<'a> {
    method: Option<LoginMethod>,
    paste: bool,
    no_browser: bool,
    expected_account: Option<&'a str>,
    pair: bool,
    no_pair: bool,
    signed_in: bool,
    resume: bool,
    output: &'a login_output::Output,
}

/// Enrolls this computer, or picks up the request it left waiting.
async fn login(
    client: &AccountClient,
    LoginOptions {
        method,
        paste,
        no_browser,
        expected_account,
        pair,
        no_pair,
        signed_in,
        resume,
        output,
    }: LoginOptions<'_>,
) -> Result<String, AppError> {
    use login_output::Refusal;
    if paste && output.is_json() {
        return Err(Refusal::PasteRequiresInput.into());
    }
    if method.is_some_and(|method| !login_choice::enrolls_computers(method)) {
        return Err(Refusal::UnsupportedMethod.into());
    }
    let mut app_sign_in = signed_in.then(AppSignIn::from_stdin).transpose()?;
    let app_account = app_sign_in.as_ref().map(|s| s.account().to_owned());
    let expected_account = app_account.as_deref().or(expected_account);
    let path = machine::state_path()?;
    use cortexkit_account_cli::enrollment_state;
    let enrollment_path = enrollment_state::path()?;
    let paths = machine::Paths {
        machine: path.clone(),
        enrollment: enrollment_path.clone(),
    };
    let _transition = enrollment_state::TransitionLock::acquire(&enrollment_path)?;
    if resume {
        if let Some(account) = new_computer_cli::finish(client, &paths, output).await? {
            return Ok(account);
        }
    }
    let remaining_cooldown = cooldown::remaining(&path, expected_account);
    let mut signer = VaultSigner::from_env()?;
    let join = ConnectedDevices::default();
    let registration_path = enrollment_state::registration_path()?;
    // A computer-pair request in flight is finished before anything else, with or
    // without --pair, so a plain login never starts a second request beside it. One
    // that can never finish is dropped, and this run goes on to a new sign-in, unless somebody
    // cancelled it: the person hears of that before anything starts again.
    let mut got_new_key = false;
    // Set if the account key of such a request works, but its Connected Devices half is over.
    let mut lost_other_half = false;
    let mut previous_account = None;
    // Set once the account of an earlier request turned out to be deleted.
    let mut new_signer = None;
    let resumed = resume_pair(
        client,
        &join,
        &signer,
        &paths,
        &registration_path,
        output,
        expected_account,
        pair,
    )
    .await;
    let mut fresh_sign_in = matches!(resumed, Ok(Resumed::Nothing));
    let resumed = match resumed {
        Err(error) if vault_key_is_gone(&error) && !resume => {
            (previous_account, _) = replace_lost_key(&signer, &paths, output)?;
            Resumed::Nothing
        }
        resumed => resumed?,
    };
    let started_again = match resumed {
        Resumed::Nothing => false,
        Resumed::Finished(account) => return Ok(account),
        Resumed::OnlyAccountKey => {
            if !pair {
                output.human_line(format_args!("{}", machine::Error::OtherHalfEnded));
            }
            lost_other_half = true;
            false
        }
        Resumed::StartAgain(ended) => {
            if ended == pair_login::Ended::Unknown {
                output.human_line(format_args!("{FIRST_TRY_UNKNOWN}"));
            }
            match ended {
                _ if resume => {}
                pair_login::Ended::NotReceived => output.human_line(format_args!(
                    "The first try to join this computer didn't get through. Starting a new sign-in."
                )),
                pair_login::Ended::Unknown => {
                    output.human_line(format_args!("Starting a new sign-in."));
                }
                // The run ends with that below.
                pair_login::Ended::Cancelled => {}
                pair_login::Ended::KeyRetired => output.human_line(format_args!("{NEW_KEY}")),
                // Said below, once the account is cleared.
                pair_login::Ended::AccountDeleted => {}
            }
            if ended == pair_login::Ended::AccountDeleted {
                new_signer = Some(deletion_cli::clear_for_login(&signer, &paths, output)?);
                if resume {
                    return Err(machine::Error::RequestAccountGone(TerminalRefusal::Deleted).into());
                }
                output.human_line(format_args!("{NEW_KEY}"));
            }
            if matches!(
                ended,
                pair_login::Ended::Cancelled | pair_login::Ended::KeyRetired
            ) {
                // A cancelled computer may have been active before it was removed.
                let saved = Machine::load(&path)?.vault_key_id;
                let old = signer.for_machine(saved.as_deref())?;
                use_next_key(&old, &path, output)?;
                if ended == pair_login::Ended::Cancelled {
                    retired_key_line(output, old.credential_id());
                }
                got_new_key = ended == pair_login::Ended::KeyRetired;
            }
            // Only now, so that the next sign-in already has the key it needs.
            if ended == pair_login::Ended::Cancelled {
                return Err(Refusal::CancelledBeforeItWaited.into());
            }
            if resume {
                return Err(Refusal::NothingToResume.into());
            }
            true
        }
    };
    let mut both_halves = BothHalves {
        client,
        join: &join,
        path: &path,
        output,
        method,
        paste,
        no_browser,
        pair,
        resume,
        signed_in_now: Cell::new(false),
        shared_permissions: SharedPermissions::new(&join),
    };
    let existing = match Machine::load(&path) {
        Ok(mut state) => {
            signer = signer.for_machine(state.vault_key_id.as_deref())?;
            fresh_sign_in &= state.key_id.is_none() && state.enrollment_jti.is_none();
            if state.key_id.is_none() && state.enrollment_jti.is_none() {
                None
            } else if state.key_id.is_none() {
                // A saved tuple means this key's reply was lost; recovering it either
                // yields the active key or the pending request it shares.
                match state
                    .recover_for_login(client, &signer, &path, &enrollment_path, expected_account)
                    .await
                {
                    Ok(outcome) => {
                        if let machine::EnrollmentOutcome::Pending(pending) = outcome {
                            output.resumed()?;
                            output.human_line(format_args!(
                                "This computer's request is still waiting for approval ({}).",
                                pending.approval_fingerprint
                            ));
                            let account =
                                wait_for_approval(client, &signer, &path, &enrollment_path, output)
                                    .await?;
                            return both_halves.check(account, &signer).await;
                        }
                        Some(state)
                    }
                    Err(machine::Error::Client(ClientError::Api {
                        status: reqwest::StatusCode::NOT_FOUND,
                        code,
                        ..
                    })) if code == "enrollment_not_found" => {
                        // The sign-in stopped before the account got the key. Without this, it
                        // would be called unfinished for ever, also when no new one follows.
                        if enrollment_state::load(&enrollment_path)?.is_none() {
                            state.enrollment_jti = None;
                            state.save(&path)?;
                        }
                        None
                    }
                    Err(error) if machine::key_was_removed(&error) => {
                        previous_account = Some(state.account.clone());
                        signer = next_machine_signer(&signer, output)?;
                        None
                    }
                    Err(error) if machine::account_was_deleted(&error) && !resume => {
                        signer = deletion_cli::clear_for_login(&signer, &paths, output)?;
                        output.human_line(format_args!("{NEW_KEY}"));
                        None
                    }
                    Err(machine::Error::VaultKeyGone) if !resume => {
                        (previous_account, signer) = replace_lost_key(&signer, &paths, output)?;
                        None
                    }
                    Err(e) => return Err(e.into()),
                }
            } else {
                Some(state)
            }
        }
        Err(machine::Error::NotEnrolled) => {
            signer = match new_signer {
                Some(new) => new,
                None => signer.for_machine(None)?,
            };
            None
        }
        Err(e) => return Err(e.into()),
    };
    if let Some(state) = existing.as_ref() {
        match state
            .exchange_for_login(client, &signer, machine::ACCOUNT_AUD, expected_account)
            .await
        {
            Ok(_) => {
                // A previous collection may have stopped after saving machine.json.
                // A successful exchange confirms that its matching request is done.
                if let Some(pending) = enrollment_state::load(&enrollment_path)?.filter(|pending| {
                    pending.pair.is_none() && enrollment_state::belongs_to(pending, state)
                }) {
                    enrollment_state::clear(&enrollment_path, &pending)?;
                }
                let account = match both_halves.check(state.account.clone(), &signer).await {
                    Err(AppError::Pair(pair_login::PairError::OtherHalfMissing(_)))
                        if resume && !lost_other_half =>
                    {
                        return Err(Refusal::NothingToResume.into());
                    }
                    account => account?,
                };
                if !both_halves.signed_in_now.get() {
                    output.human_line(format_args!(
                        "This computer is already in your account {account}."
                    ));
                }
                return Ok(account);
            }
            Err(error) if machine::key_waits(&error) => {
                machine_identity::require_saved_account(expected_account, &state.account)?;
                output.resumed()?;
                // The key is stored but the account has not approved it yet.
                let stored = cortexkit_account_cli::enrollment_state::load(&enrollment_path)?;
                if stored.is_none() {
                    return Err(Refusal::MissingEnrollmentToken.into());
                }
                let account =
                    wait_for_approval(client, &signer, &path, &enrollment_path, output).await?;
                return both_halves.check(account, &signer).await;
            }
            Err(error) if machine::key_was_removed(&error) => {
                previous_account = Some(state.account.clone());
                signer = next_machine_signer(&signer, output)?;
            }
            Err(error) if machine::account_was_deleted(&error) && !resume => {
                signer = deletion_cli::clear_for_login(&signer, &paths, output)?;
                output.human_line(format_args!("{NEW_KEY}"));
            }
            Err(machine::Error::VaultKeyGone) if !resume => {
                (previous_account, signer) = replace_lost_key(&signer, &paths, output)?;
            }
            Err(e) => return Err(e.into()),
        }
    }
    if resume {
        return Err(Refusal::NothingToResume.into());
    }
    let interactive = login_choice::interactive(output.is_json());
    if let Some(seconds) = remaining_cooldown.filter(|_| interactive) {
        use cortexkit_account_cli::client::{cooldown_end, EARLIER_REQUEST_ENDED};
        let end = cooldown_end(Some(seconds), true);
        let answer = prompt(&format!(
            "{EARLIER_REQUEST_ENDED} That account accepts a new one {end}. You can sign in to another one now. Go on? [y/N] "
        ))?;
        if !answer.eq_ignore_ascii_case("y") && !answer.eq_ignore_ascii_case("yes") {
            return Err(AppError::LoginNotChosen);
        }
    }
    // The account and the approving devices show this computer by its name, so the
    // person never types one: a name given on this computer first, else the system's
    // name. A name the account cannot store refuses before any sign-in starts, and
    // is not echoed, because it may hold terminal controls. An earlier request keeps the
    // name it was made with, so everything above goes on without today's name.
    let label = machine::saved_computer_name()
        .or_else(machine::system_name)
        .ok_or(Refusal::MissingMachineName)?;
    if machine::label_hash(&label).is_err() {
        return Err(Refusal::InvalidMachineName.into());
    }
    let label = label.as_str();
    // Somebody has to say which account this computer joins: `--account` now, or a person at
    // the terminal after the sign-in. With neither, the sign-in could only be refused at its
    // end, so it doesn't start. With `--sign-in` the person says it by signing in on the page
    // that only the app's browser can have.
    let for_app = output.is_for_sign_in();
    if expected_account.is_none() && !interactive && !for_app {
        return Err(machine::Error::NeedsAccount.into());
    }
    // The page can let the person pick another way than the one that this run asks for by
    // default. Only a way that the person chose here has to be the one of the result.
    let expected_method = |chosen| (!for_app || method.is_some()).then_some(chosen);
    let recorded_account = match Machine::load(&path) {
        Ok(state) => Some(state.account),
        Err(machine::Error::NotEnrolled) => None,
        Err(error) => return Err(error.into()),
    };
    // Only a new sign-in gets here: resuming a request and an enrolled computer have
    // already returned without asking. The checks of saved state above may already
    // have run, but the questions come before any new key, Connected Devices staging,
    // enrollment request or browser launch, so cancelling starts no new enrollment.
    let login_choice::SignIn {
        method,
        paste,
        no_browser,
        ask_before_opening,
    } = login_choice::choose(
        login_choice::Requested {
            method,
            paste,
            no_browser,
        },
        interactive,
        &mut login_choice::LiveTerminal,
    )
    .map_err(|error| match error {
        FlowError::SignInNotChosen => AppError::LoginNotChosen,
        error => error.into(),
    })?;
    // The menu and --method use the same enrollment methods for both kinds of login.
    let mut may_fall_back = false;
    if interactive
        && !pair
        && !no_pair
        && fresh_sign_in
        && matches!(enrollment_state::load(&enrollment_path), Ok(None))
        && matches!(
            enrollment_state::load_registration(&registration_path),
            Ok(None)
        )
        && pair_login::can_offer_pairing()
    {
        if let Some(answer) = login_choice::offer_pairing()? {
            output.offered_pairing();
            may_fall_back = answer;
        }
    }
    let mut pair = pair || may_fall_back;
    both_halves.pair = pair;
    // Set once Connected Devices says that it is in an account already. The run then adds
    // only the vault key, and only to that account.
    let mut connected_devices_account: Option<String> = None;
    let mut showed_email_approval = false;
    let mut material_wait = pair_login::MaterialWait::new(output);
    loop {
        if app_sign_in.is_none() && method == LoginMethod::Email && !showed_email_approval {
            output.human_line(format_args!("\n{}", login_choice::EMAIL_APPROVAL));
            showed_email_approval = true;
        }
        let result: Result<String, AppError> = async {
            let public = signer.ensure_key(|| output.vault_may_ask())?;
            let mut staged = None;
            if pair && connected_devices_account.is_none() {
                let fetched = async {
                    output.vault_may_ask();
                    signer.grant_connected_devices_read()?;
                    // Stage the keys before opening the browser or sending the app's sign-in.
                    let id = signer.credential_id();
                    let sign_in = app_sign_in.as_ref();
                    let keys = if enrollment_state::load_registration(&registration_path)?.is_some() {
                        pair_login::Staged::fetch_beside_saved(&join, id, &public, &mut material_wait, sign_in).await?
                    } else {
                        pair_login::Staged::fetch_anew(&join, id, &public, &mut material_wait, sign_in)
                            .await
                            .inspect_err(|error| {
                                // An invalid reply can come from keys that were just staged.
                                if may_fall_back && matches!(error, pair_login::PairError::Step(StepError::Invalid)) {
                                    let _ = join.cancel();
                                }
                            })?
                    };
                    let rendezvous = keys.rendezvous().inspect_err(|_| {
                        if may_fall_back {
                            let _ = join.cancel();
                        }
                    })?;
                    Ok::<_, AppError>((keys, rendezvous))
                }.await;
                match fetched {
                    Ok(keys) => staged = Some(keys),
                    // The app's sign-in is only for an account's first computer, so it can't
                    // add a key to the account that Connected Devices is in.
                    Err(AppError::Pair(pair_login::PairError::AlreadyJoined {
                        account: Some(account),
                    })) if !signed_in => {
                        // Said before the browser opens: a sign-in to another account would be refused
                        // only after the person has gone through all of it.
                        output.human_line(format_args!("Connected Devices on this computer is already in an account, so only its account key is added. Sign in to that same account. To join another one, press Ctrl-C, run `ck callosum devices remove this-computer`, then sign in here again."));
                        connected_devices_account = Some(account);
                    }
                    Err(error) if may_fall_back => {
                        let reason = cortexkit_account_cli::display::text(&error_text(&error), 512);
                        output.human_line(format_args!("{reason} Continuing without Connected Devices."));
                        pair = false;
                        both_halves.pair = false;
                    }
                    Err(error) => return Err(error),
                }
            }
            // Once the sign-in goes to the account, even a retry with a new key stays paired.
            may_fall_back = false;
            if let Some((staged, rendezvous)) = staged {
                // Until the registration may have reached the account, a failure leaves nothing
                // there, so Connected Devices drops the keys it staged for this attempt.
                let signed_up = async {
                    let (flow_id, completed) = if let Some(sign_in) = &app_sign_in {
                        both_halves.confirm_shared_permissions(sign_in.account()).await?;
                        let completed = sign_in.join(client, &public, label).await.inspect_err(|error| {
                            if let FirstError::Service(refusal) = error {
                                cooldown::remember_refusal(&path, Some(sign_in.account()), refusal);
                            }
                        })?;
                        (completed.flow_id()?, completed)
                    } else {
                        let handoff = browser_handoff(output, paste)?;
                        let mut body = json!({
                            "method": method.as_str(),
                            "ed25519_pubkey_hex": public,
                            "label": label,
                            "replaces": null,
                            "platform": machine::build_platform(),
                            "pair": true,
                        });
                        handoff.sign_in_fields(&mut body);
                        let start = start_enrollment(client, &body, &path, expected_account).await?;
                        let hand_back = output
                            .receive(handoff, client, &start, no_browser, ask_before_opening)
                            .await?;
                        let completed = machine::complete_enrollment(
                            client,
                            &signer,
                            &public,
                            &start.flow_id,
                            &hand_back,
                            &path,
                            &machine_identity::Confirmation {
                                confirmer: output,
                                expected_account,
                                previous_account: previous_account.as_deref(),
                                recorded_account: recorded_account.as_deref(),
                                expected_method: expected_method(method),
                                connected_devices_account: None,
                                shared_permissions: Some(&both_halves.shared_permissions),
                                for_app,
                            },
                        )
                        .await
                        .map_err(|error| match error {
                            machine::Error::SharedPermissions(error) => AppError::from(error),
                            error => error.into(),
                        })?;
                        both_halves.confirm_shared_permissions(completed.account()).await?;
                        (start.flow_id, completed)
                    };
                    pair_login::register(
                        client,
                        &rendezvous,
                        &join,
                        &signer,
                        &public,
                        label,
                        &staged,
                        pair_login::SignedIn {
                            flow_id: &flow_id,
                            completed,
                        },
                        &paths,
                        &registration_path,
                    )
                    .await?;
                    Ok::<(), AppError>(())
                }
                .await;
                if let Err(error) = signed_up {
                    let committed =
                        matches!(&error, AppError::Pair(error) if error.may_be_committed());
                    let error = replace_refused_key(error, &signer, &path, pair, output);
                    // A request from an earlier run that may have arrived is still saved here
                    // until a new one replaces it. The account gives it back only to the same keys.
                    let earlier = !matches!(
                        enrollment_state::load_registration(&registration_path),
                        Ok(None)
                    );
                    // Another computer has taken this one's place. The staged keys stay, so
                    // that the next sign-in can use them.
                    let replaced =
                        matches!(&error, AppError::Pair(pair_login::PairError::DeviceReplaced));
                    if !committed && !earlier && !replaced {
                        let _ = join.cancel();
                    }
                    return Err(match error {
                        // Not while an earlier request is saved, because that one can still wait.
                        AppError::Pair(error)
                            if started_again && !earlier && error.is_auth_failed() =>
                        {
                            pair_login::PairError::RefusedAgain.into()
                        }
                        error => error,
                    });
                }
                // The wait for approval can take days, so the app's sign-in is dropped first.
                app_sign_in = None;
                let mut state = Machine::load(&path)?;
                match state
                    .wait_for_join(client, &signer, &enrollment_path, output, &join)
                    .await
                {
                    // As after an earlier request: Connected Devices can have joined in another
                    // way meanwhile.
                    Err(machine::Error::OtherHalfEnded) => {
                        return both_halves.check(state.account, &signer).await
                    }
                    result => result?,
                }
                if previous_account.as_deref() == Some(state.account.as_str()) {
                    output.human_line(format_args!("{BACK_IN_THE_ACCOUNT}"));
                }
                Ok(state.account)
            } else {
                let outcome = async {
                    let handoff = browser_handoff(output, paste)?;
                    let mut body = json!({
                        "method": method.as_str(),
                        "ed25519_pubkey_hex": public,
                        "label": label,
                        "replaces": null,
                        "platform": machine::build_platform(),
                    });
                    handoff.sign_in_fields(&mut body);
                    let start = start_enrollment(
                        client, &body, &path, connected_devices_account.as_deref().or(expected_account),
                    ).await?;
                    let hand_back = output
                        .receive(handoff, client, &start, no_browser, ask_before_opening)
                        .await?;
                    let outcome = machine::enroll(
                        client,
                        &signer,
                        &public,
                        label,
                        &start,
                        &hand_back,
                        &paths,
                        &machine_identity::Confirmation {
                            confirmer: output,
                            expected_account,
                            previous_account: previous_account.as_deref(),
                            recorded_account: recorded_account.as_deref(),
                            expected_method: expected_method(method),
                            connected_devices_account: connected_devices_account.as_deref(),
                            shared_permissions: None,
                            for_app,
                        },
                    )
                    .await?;
                    Ok::<_, AppError>(outcome)
                }
                .await
                .map_err(|error| replace_refused_key(error, &signer, &path, pair, output))?;
                match outcome {
                    machine::EnrollmentOutcome::Active(state) => {
                        output.human_line(format_args!(
                            "Machine enrolled for account {}. \
                     Ordinary commands will not ask you to log in again.",
                            state.account
                        ));
                        // Connected Devices can have left its account since it was asked, and
                        // without an answer now nobody knows. The account key stays saved.
                        both_halves.check(state.account, &signer).await
                    }
                    machine::EnrollmentOutcome::Pending(_) => {
                        let account =
                            wait_for_approval(client, &signer, &path, &enrollment_path, output)
                                .await?;
                        both_halves.check(account, &signer).await
                    }
                }
            }
        }
        .await;
        match result {
            // Either answer to the app's sign-in can say this: the one to its first request,
            // or the one to the registration, if another computer was faster in between.
            // The browser way then goes on with the same key.
            Err(error)
                if app_sign_in.is_some()
                    && refusal_of(&error).is_some_and(pair_login::not_first_computer) =>
            {
                app_sign_in = None;
            }
            // A browser sign-in is bound to its key, so the new key needs one of its own.
            // The app's sign-in is not, and serves the new key too if it lives long enough.
            Err(AppError::KeyRetired(_)) if !got_new_key => {
                output.human_line(format_args!("{NEW_KEY}"));
                signer = signer.next_machine()?;
                got_new_key = true;
                app_sign_in = app_sign_in.filter(AppSignIn::lasts_for_another_key);
            }
            result => return result,
        }
    }
}

async fn start_enrollment(
    client: &AccountClient,
    body: &serde_json::Value,
    path: &Path,
    account: Option<&str>,
) -> Result<Start, ClientError> {
    client
        .post("/v1/machine/enroll/start", body)
        .await
        .inspect_err(|error| {
            cooldown::remember_refusal(path, account, error);
        })
}

/// The end of a run with --pair, once this computer's account key works: `done` means that
/// Connected Devices is in the same account, too.
struct BothHalves<'a> {
    client: &'a AccountClient,
    join: &'a ConnectedDevices,
    path: &'a std::path::Path,
    output: &'a login_output::Output,
    method: Option<LoginMethod>,
    paste: bool,
    no_browser: bool,
    pair: bool,
    resume: bool,
    /// Set once this run has signed in Connected Devices and said so.
    signed_in_now: Cell<bool>,
    shared_permissions: SharedPermissions<'a>,
}

impl BothHalves<'_> {
    /// Ask once per account before opening a request. Continuing a saved request, even one whose
    /// registration reply was lost, does not open a new request and does not ask again.
    async fn confirm_shared_permissions(&self, account: &str) -> Result<(), AppError> {
        self.shared_permissions
            .confirm(account, self.output.is_json())
            .await
            .map_err(AppError::from)
    }

    /// Without a person, a missing Connected Devices ends the run, because an app relies on
    /// these answers. With one, this run signs it in. The account key is never touched.
    async fn check(&self, account: String, signer: &VaultSigner) -> Result<String, AppError> {
        if !self.pair {
            return Ok(account);
        }
        let joined_with = Machine::load(self.path)?.signin_method;
        let id = signer.credential_id();
        if !login_choice::interactive(self.output.is_json()) {
            pair_login::other_half(self.join, id, &account, joined_with.as_deref())?;
            return Ok(account);
        }
        let saved = join_enroll::path()?;
        let waiting = match join_enroll::standing(self.join, id, &account, &saved)? {
            join_enroll::Standing::Joined => return Ok(account),
            join_enroll::Standing::Waits(request) => Some(request),
            join_enroll::Standing::Missing { was_over } => {
                // An older Connected Devices can't take the sign-in, so the person reads how to
                // do it by hand before signing in for nothing. --resume never starts a sign-in.
                if self.resume || !join_enroll::is_supported(self.join)? {
                    let steps = pair_login::sign_in_the_other_half(joined_with.as_deref());
                    return Err(pair_login::PairError::OtherHalfMissing(steps).into());
                }
                if was_over {
                    self.output.human_line(format_args!("{LAST_REQUEST_OVER}"));
                }
                self.output.human_line(format_args!("{ONE_MORE_SIGN_IN}"));
                self.sign_in(&account, joined_with.as_deref(), &saved)
                    .await?
            }
        };
        if let Some(request) = waiting {
            let waiting_for = self.approve_connected_devices(&request).await?;
            join_enroll::wait(
                self.join,
                &account,
                &request,
                &saved,
                self.output,
                waiting_for,
            )
            .await?;
        }
        self.output
            .enrollment_progress(EnrollmentProgress::Approved { pair: true })?;
        self.signed_in_now.set(true);
        Ok(account)
    }

    async fn approve_connected_devices(
        &self,
        request: &join_enroll::Request,
    ) -> Result<join_enroll::WaitFor, AppError> {
        use cortexkit_account_cli::{approval::ApprovalError, devices::DevicesError};
        use join_enroll::WaitFor::{Approval, Connection};
        use machine::Error::{
            ApprovalVerificationDeclined, ApprovalVerificationUnavailable, VaultLocked,
        };

        let (message, waiting_for) = match request.approve_here(self.client, self.output).await {
            Ok(true) => ("Allowed. Connected Devices connects now.", Connection),
            Ok(false) => return Ok(Approval),
            Err(DevicesError::CodeMismatch) => ("The request that waits in your account doesn't match the one of this computer, so nothing was allowed here.", Approval),
            Err(DevicesError::Approval(ApprovalError::Machine(ApprovalVerificationDeclined))) => ("You didn't allow it here, so the request stays open.", Approval),
            Err(DevicesError::Approval(ApprovalError::Machine(ApprovalVerificationUnavailable))) => ("The Credential Vault couldn't confirm here that it's you, so nothing was allowed. To try again, press Ctrl-C and run the command once more, or allow it on another device.", Approval),
            Err(DevicesError::Machine(VaultLocked) | DevicesError::Approval(ApprovalError::Machine(VaultLocked))) => return Err(VaultLocked.into()),
            Err(DevicesError::OperationUnconfirmed) => ("The account's answer didn't arrive, so this checks by itself whether it was allowed.", Connection),
            Err(error) => {
                let reason = error_text(&error.into());
                self.output.human_line(format_args!("It couldn't be allowed here: {reason}"));
                return Ok(Approval);
            }
        };
        self.output.human_line(format_args!("{message}"));
        Ok(waiting_for)
    }

    /// One ordinary sign-in, whose two secrets go only to Connected Devices and are wiped when
    /// this returns, before a wait that can take days.
    async fn sign_in(
        &self,
        account: &str,
        joined_with: Option<&str>,
        saved: &std::path::Path,
    ) -> Result<Option<join_enroll::Request>, AppError> {
        let terminal = &mut login_choice::LiveTerminal;
        let no_browser = login_choice::returning_no_browser(self.paste, self.no_browser, terminal)?;
        let method = login_choice::once_more(self.method, joined_with, terminal)?;
        let Authenticated {
            token,
            signin_context,
            ..
        } = ordinary_sign_in(self.client, method, None, no_browser).await?;
        let context = signin_context.ok_or(AppError::MissingSigninContext)?;
        join_enroll::check_sign_in_account(account, &token)?;
        self.confirm_shared_permissions(account).await?;
        Ok(join_enroll::enroll(
            self.join, account, &token, &context, saved,
        )?)
    }
}

const ONE_MORE_SIGN_IN: &str = "This computer is in your account, but its Connected Devices isn't signed in. One more sign-in to the same account finishes it.";
const LAST_REQUEST_OVER: &str = "The last request to sign in Connected Devices is over without an approval. Another device can have refused it.";

/// The sign-in of a person that isn't bound to a purpose. It yields the account token and the
/// sign-in context, which together let a device join the account.
async fn ordinary_sign_in(
    client: &AccountClient,
    method: LoginMethod,
    email: Option<&str>,
    no_browser: bool,
) -> Result<Authenticated, FlowError> {
    authenticate(client, method, email, false, Binding::Ordinary, no_browser).await
}

/// A computer that was removed from the account has to be paired anew with the others.
const BACK_IN_THE_ACCOUNT: &str = "This computer is back in your account. Pair it again with your other computers: `ck callosum pair --computer <name>`, or on the Devices page of Alfonso.";

/// How the browser hands back the completion code. An app that reads JSON lines can't
/// paste one.
fn browser_handoff(output: &login_output::Output, paste: bool) -> Result<Handoff, machine::Error> {
    if output.is_json() {
        Handoff::loopback()
    } else {
        Handoff::new(paste)
    }
}

/// After a day nobody can say any more what became of a request without an answer.
const FIRST_TRY_UNKNOWN: &str = "It isn't known whether this computer's first try to join arrived. If it did, signing in to the same account goes on with it.";

const LOST_KEY: &str = "This computer's account key isn't in the Credential Vault any more, for example after a fresh start of CortexKit or with a restored vault. This computer gets a new key, so please sign in once more.";
// The account can have linked the lost key with this computer's Connected Devices. Removing that
// entry then removes the linked device, too.
const OLD_ENTRY_STAYS: &str = "Its old entry stays in your account. Leave it there while Connected Devices is signed in on this computer, because removing it can sign that out, too. Otherwise look for it afterwards with `ck account devices list`, and remove it.";
const OLD_REQUEST_STAYS: &str = "Its earlier request may still wait in your account. Look for it afterwards with `ck account devices list`, and cancel it.";
const NEW_KEY: &str = "This computer gets a new key, so please sign in once more.";

/// The account service's refusal inside an error of a sign-in, if it is one.
fn refusal_of(error: &AppError) -> Option<&ClientError> {
    match error {
        AppError::Client(refusal)
        | AppError::FirstComputer(refusal)
        | AppError::Machine(machine::Error::Client(refusal))
        | AppError::Pair(pair_login::PairError::Machine(machine::Error::Client(refusal))) => {
            Some(refusal)
        }
        _ => None,
    }
}

/// What the check for an earlier computer-pair request found.
enum Resumed {
    Nothing,
    /// The pair is finished, for this account.
    Finished(String),
    /// Its Connected Devices half is over. The account key works and is saved, so this is now
    /// a computer that lacks Connected Devices.
    OnlyAccountKey,
    /// The request could never finish and is dropped, so a new sign-in is needed.
    StartAgain(pair_login::Ended),
}

/// Finishes a computer-pair request this computer already started: resends a
/// registration whose reply was lost (the server answers the same bytes for 24 hours),
/// then waits on the stored pair, handing over its Connected Devices half.
#[allow(clippy::too_many_arguments)]
async fn resume_pair(
    client: &AccountClient,
    join: &ConnectedDevices,
    signer: &VaultSigner,
    paths: &machine::Paths,
    registration_path: &std::path::Path,
    output: &login_output::Output,
    expected_account: Option<&str>,
    pair: bool,
) -> Result<Resumed, AppError> {
    use cortexkit_account_cli::enrollment_state;
    // Validate the saved destination before clearing a journal or resending its credentials.
    let registration = enrollment_state::load_registration(registration_path)?
        .map(|saved| pair_login::Rendezvous::new(&saved.rendezvous_origin).map(|rdv| (saved, rdv)))
        .transpose()?;
    let pending = enrollment_state::load(&paths.enrollment)?;
    let origin = client.url("/")?.origin().ascii_serialization();
    // A pair request is saved for a computer without a key and without a recovery ID. So one of
    // them, or a request without a pair, comes from a later sign-in without --pair. That one
    // replaced the pair request if the account has answered it, and if both are for the same
    // account and key. A saved request of another account or key is left alone, and a computer that
    // has or waits with an account key of its own doesn't need it.
    let registration = match (registration, Machine::load(&paths.machine)) {
        // `ck account forget` leaves the requests of other accounts, and no record of its own.
        (Some(_), Err(machine::Error::NotEnrolled))
            if pending.as_ref().is_none_or(|p| p.pair.is_none()) =>
        {
            return Ok(Resumed::Nothing);
        }
        (Some((saved, rendezvous)), Ok(state)) => {
            let own = saved.service_origin == origin
                && enrollment_state::registration_belongs_to(
                    &saved,
                    &state.account,
                    &state.public_key_hex,
                );
            let later_waits = pending.as_ref().is_some_and(|later| {
                // Older versions saved no origin.
                later.pair.is_none()
                    && later
                        .service_origin
                        .as_deref()
                        .is_none_or(|saved| saved == origin)
                    && enrollment_state::belongs_to(later, &state)
            });
            if later_waits || (pending.is_none() && state.key_id.is_some()) {
                if own {
                    enrollment_state::clear_registration(registration_path, &saved)?;
                }
                None
            } else if own && pending.is_none() && state.enrollment_jti.is_some() {
                // The later sign-in got no answer. The login asks for that one first.
                return Ok(Resumed::Nothing);
            } else {
                Some((saved, rendezvous))
            }
        }
        (registration, _) => registration,
    };
    if registration.is_none() && pending.as_ref().is_none_or(|p| p.pair.is_none()) {
        return Ok(Resumed::Nothing);
    }
    // This comes before the check of --account: nothing is sent for a request that is
    // too old, and the new sign-in checks the account it was given. The account can have accepted
    // the request all the same, so it stays saved until the new sign-in has replaced it.
    if let (Some((registration, _)), None) = (&registration, &pending) {
        if registration.is_too_late() {
            return Ok(Resumed::StartAgain(pair_login::Ended::Unknown));
        }
    }
    let mut state = Machine::load(&paths.machine)?;
    if let Err(other) = machine_identity::require_saved_account(expected_account, &state.account) {
        // Somebody who comes back after a deletion names the new account. The request for the
        // deleted one can never finish, so it doesn't stand in the way.
        if state
            .asked_to_join_a_deleted_account(client, &paths.enrollment)
            .await?
        {
            return Ok(Resumed::StartAgain(pair_login::Ended::AccountDeleted));
        }
        return Err(other.into());
    }
    let signer = signer.for_machine(state.vault_key_id.as_deref())?;
    if let Some(pending) = &pending {
        pending.check_origin(client)?;
        if pending.pair.is_none() || !enrollment_state::belongs_to(pending, &state) {
            return Err(machine::Error::EnrollmentIdentityMismatch.into());
        }
    }
    if registration.as_ref().is_some_and(|(registration, _)| {
        !enrollment_state::registration_belongs_to(
            registration,
            &state.account,
            &state.public_key_hex,
        ) || registration.service_origin != origin
    }) {
        return Err(machine::Error::EnrollmentIdentityMismatch.into());
    }
    match signer.is_key(&state.public_key_hex) {
        Ok(false) | Err(machine::Error::VaultKeyGone) => {
            // Replacing a lost key keeps the old account. Read its request first, while it
            // still identifies the Connected Devices join and can prove that account is gone.
            if state
                .asked_to_join_a_deleted_account(client, &paths.enrollment)
                .await?
            {
                return Ok(Resumed::StartAgain(pair_login::Ended::AccountDeleted));
            }
            return Err(machine::Error::VaultKeyGone.into());
        }
        // A resend needs its vault key now. A wait only needs it at the end.
        Err(error) if registration.is_some() => return Err(error.into()),
        _ => {}
    }
    if let Some((registration, rendezvous)) = registration {
        if let Some(pending) = pending {
            if pending
                .pair
                .and_then(|pair| pair.registration_id)
                .as_deref()
                != Some(registration.write_id.as_str())
            {
                return Err(machine::Error::EnrollmentIdentityMismatch.into());
            }
            // The matching pending generation proves the registration reply is durable.
            enrollment_state::clear_registration(registration_path, &registration)?;
            output.resumed()?;
        } else {
            output.human_line(format_args!(
                "Finishing the join request this computer sent earlier."
            ));
            let sent = pair_login::send_registration(
                client,
                &rendezvous,
                join,
                &registration,
                paths,
                registration_path,
            )
            .await;
            if let Ok(pair_login::Resent::StartAgain(ended)) = sent {
                return Ok(Resumed::StartAgain(ended));
            }
            output.resumed()?;
            if let Err(error) = sent {
                return Err(replace_refused_key(
                    error.into(),
                    &signer,
                    &paths.machine,
                    pair,
                    output,
                ));
            }
            // The reply can name another sign-in method than this run loaded.
            state = Machine::load(&paths.machine)?;
        }
    } else {
        output.resumed()?;
    }
    match state
        .wait_for_join(client, &signer, &paths.enrollment, output, join)
        .await
    {
        Ok(()) => Ok(Resumed::Finished(state.account)),
        Err(machine::Error::OtherHalfEnded) => Ok(Resumed::OnlyAccountKey),
        Err(machine::Error::RequestAccountGone(_)) => {
            Ok(Resumed::StartAgain(pair_login::Ended::AccountDeleted))
        }
        // An exchange with the collected key can also confirm the deletion. The request is
        // still saved so cleanup knows which Connected Devices join to stop.
        Err(error) if machine::account_was_deleted(&error) && state.key_id.is_some() => {
            Ok(Resumed::StartAgain(pair_login::Ended::AccountDeleted))
        }
        // The request is gone and its key is saved, as for any removed computer.
        Err(error) if machine::key_was_removed(&error) && state.key_id.is_some() => {
            Ok(Resumed::Nothing)
        }
        Err(error) => Err(error.into()),
    }
}

/// If the service refused this vault key because an account has or had it, makes the next
/// sign-in use a new key. The service also refuses the keys of removed computers, so
/// removing the old entry, as the error asks, would not help with the same key. Failing to
/// prepare the new key only means that the next run meets the same refusal and tries again.
/// Other errors are returned unchanged.
fn replace_refused_key(
    error: AppError,
    signer: &VaultSigner,
    path: &std::path::Path,
    pair: bool,
    output: &login_output::Output,
) -> AppError {
    // The route for an app's sign-in doesn't prove whether a key is known, so it never
    // reports a key as taken or retired; only the registration after it does.
    if matches!(error, AppError::FirstComputer(_)) {
        return error;
    }
    let refusal = refusal_of(&error);
    let error = if refusal.is_some_and(pair_login::key_taken) {
        AppError::KeyTaken { pair }
    } else if refusal.is_some_and(pair_login::key_retired) {
        AppError::KeyRetired(Box::new(error))
    } else if matches!(
        error,
        AppError::Pair(pair_login::PairError::AlreadyOnAccount)
    ) {
        error
    } else {
        return error;
    };
    let _ = use_next_key(signer, path, output);
    error
}

/// Creates the vault key after `current`, if needed, and records it as this computer's
/// key for the next sign-in. The current key stays in the vault. Without saved machine
/// state there is nothing to record: a sign-in then uses the newest key in the vault.
/// The account has settled the current key, so a request that is still saved for it is over. A
/// request with another key isn't.
fn use_next_key(
    current: &VaultSigner,
    path: &std::path::Path,
    output: &login_output::Output,
) -> Result<(), AppError> {
    use cortexkit_account_cli::enrollment_state;
    let registration_path = enrollment_state::registration_path()?;
    if let Some(saved) = enrollment_state::load_registration(&registration_path)? {
        if current.is_key(&saved.machine_ed25519_pubkey_hex)? {
            enrollment_state::clear_registration(&registration_path, &saved)?;
        }
    }
    save_next_key(current, path, output)
}

/// Whether the vault answered that it doesn't have this computer's account key.
fn vault_key_is_gone(error: &AppError) -> bool {
    use pair_login::PairError;
    matches!(
        error,
        AppError::Machine(machine::Error::VaultKeyGone)
            | AppError::Pair(PairError::Machine(machine::Error::VaultKeyGone))
    )
}

/// Goes on when the vault doesn't have this computer's account key any more. Nobody can use
/// what was saved for that key without it, so that is cleared, and this computer gets a new
/// key. Returns the account that this computer was in, but not one that it only waited for, and
/// the signer with the new key.
fn replace_lost_key(
    signer: &VaultSigner,
    paths: &machine::Paths,
    output: &login_output::Output,
) -> Result<(Option<String>, VaultSigner), AppError> {
    use cortexkit_account_cli::enrollment_state;
    let state = Machine::load(&paths.machine)?;
    if let Some(pending) = enrollment_state::load(&paths.enrollment)?
        .filter(|pending| enrollment_state::belongs_to(pending, &state))
    {
        enrollment_state::clear(&paths.enrollment, &pending)?;
    }
    let registration_path = enrollment_state::registration_path()?;
    if let Some(sent) = enrollment_state::load_registration(&registration_path)?.filter(|sent| {
        enrollment_state::registration_belongs_to(sent, &state.account, &state.public_key_hex)
    }) {
        enrollment_state::clear_registration(&registration_path, &sent)?;
    }
    join_enroll::forget(&state.account);
    let last = last_machine_key(signer, state.vault_key_id.as_deref())?;
    save_next_key(&last, &paths.machine, output)?;
    let was_in = state.key_id.is_some();
    output.human_line(format_args!(
        "{LOST_KEY} {}",
        if was_in {
            OLD_ENTRY_STAYS
        } else {
            OLD_REQUEST_STAYS
        }
    ));
    Ok((was_in.then_some(state.account), last.next_machine()?))
}

/// The last key that this computer had, by its record (`saved`) and by the vault. A restored vault
/// has the keys of an earlier time, maybe of another computer. A new key comes after all of them,
/// because the account service may know those already.
fn last_machine_key(signer: &VaultSigner, saved: Option<&str>) -> Result<VaultSigner, AppError> {
    let saved = signer.for_machine(saved)?;
    let latest = signer.for_machine(None)?;
    let newer =
        machine_key_number(latest.credential_id())? > machine_key_number(saved.credential_id())?;
    Ok(if newer { latest } else { saved })
}

/// Creates the vault key after `current`, if needed, and records it as this computer's key.
fn save_next_key(
    current: &VaultSigner,
    path: &std::path::Path,
    output: &login_output::Output,
) -> Result<(), AppError> {
    let next = current.next_machine()?;
    let public = next.ensure_key(|| output.vault_may_ask())?;
    let mut state = match Machine::load(path) {
        Err(machine::Error::NotEnrolled) => return Ok(()),
        loaded => loaded?,
    };
    state.public_key_hex = public;
    state.vault_key_id = Some(next.credential_id().into());
    state.key_id = None;
    state.enrollment_jti = None;
    state.save(path)?;
    Ok(())
}

async fn wait_for_approval(
    client: &AccountClient,
    signer: &VaultSigner,
    path: &std::path::Path,
    enrollment_path: &std::path::Path,
    output: &login_output::Output,
) -> Result<String, AppError> {
    let mut state = Machine::load(path)?;
    state
        .wait_for_approval(client, signer, enrollment_path, output)
        .await?;
    Ok(state.account)
}

fn link_reply_unclear(reply: &Result<LinkResult, ClientError>) -> bool {
    match reply {
        Ok(result) => match result.status.as_str() {
            "committed" => result.operation_id.is_empty(),
            "pending" => result.merge.is_none(),
            "cancelled" => false,
            _ => true,
        },
        Err(
            ClientError::Transport(_)
            | ClientError::MalformedResponse(_)
            | ClientError::ResponseTooLarge,
        ) => true,
        Err(ClientError::Api { status, code, .. }) => {
            status.is_server_error() || code == "http_error"
        }
        Err(_) => false,
    }
}

fn repeated_link_reply(reply: Result<LinkResult, ClientError>) -> Result<LinkResult, AppError> {
    use reqwest::StatusCode;

    // Only list refusals that prove that the earlier send did not commit. An expired
    // or used credential on the second send alone cannot tell us what happened first.
    const CLEAR_REFUSALS: &[(StatusCode, &str)] = &[
        (StatusCode::UNAUTHORIZED, "auth_failed"),
        (StatusCode::CONFLICT, "account_in_use"),
    ];
    if link_reply_unclear(&reply) {
        return Err(AppError::LinkReplyLost);
    }
    match reply {
        Ok(result) if result.status != "cancelled" => Ok(result),
        Err(error) if matches!(&error, ClientError::Api { status, code, .. } if CLEAR_REFUSALS.contains(&(*status, code.as_str()))) => {
            Err(error.into())
        }
        _ => Err(AppError::LinkReplyLost),
    }
}

/// The committed link result, once it is known to carry a live session. The merge is
/// recorded either way, so a reply without a usable session is refused before anything
/// says the merge succeeded, and the person is told what happened and what to do next.
fn link_committed(mut result: LinkResult) -> Result<LinkResult, AppError> {
    if result.status == "cancelled" {
        return Err(AppError::Usage(
            "This link was cancelled, so the two accounts stay separate. If you didn't cancel it, somebody with one of your devices or your email did.".into(),
        ));
    }
    if result.status != "committed" || result.operation_id.is_empty() {
        return Err(AppError::Usage(
            "The account service did not confirm the merge.".into(),
        ));
    }
    match result.error_code.take() {
        None if result.account_jwt.is_some() => Ok(result),
        // The primary account stopped being active between the two sign-ins, so the server
        // records the merge but issues no session for it.
        Some(code) if code == "primary_not_active" => Err(AppError::Usage(
            "The link was recorded, but the primary account is not active, so no session was saved. Sign in to the primary account again once it is active.".into(),
        )),
        // The link token expired before the result was read, and the server never extends
        // a merge authorization into a new sign-in.
        Some(code) if code == "fresh_login_required" => Err(AppError::Usage(
            "The link was recorded, but the link token expired before the reply arrived, so no session was saved. Run `ck account human-token --output <path>` for a fresh human sign-in; the merge is already recorded.".into(),
        )),
        Some(_) => Err(AppError::Usage(
            "The link was recorded, but the account service refused to issue a session.".into(),
        )),
        None => Err(AppError::Usage(
            "The link was recorded, but the reply carried no account session, so no session was saved. Run `ck account human-token --output <path>` for a fresh human sign-in; the merge is already recorded.".into(),
        )),
    }
}

/// Writes the token, and the sign-in context when one was asked for. The context is
/// sealed to this exact token, so the person is told to enroll now rather than keep the
/// pair around: they expire in five minutes.
fn human_token(
    signed_in: Authenticated,
    output: &Path,
    signin_context_output: Option<&Path>,
) -> Result<(), AppError> {
    let Authenticated {
        token,
        signin_context,
        ..
    } = signed_in;
    let Some(context_output) = signin_context_output else {
        return Ok(persist(token, output)?);
    };
    let Some(context) = signin_context else {
        return Err(AppError::MissingSigninContext);
    };
    OutputPair::prepare(output, context_output)?.publish(token.as_bytes(), context.as_bytes())?;
    println!("Account JWT written securely to {}", output.display());
    println!(
        "Sign-in context written securely to {}",
        context_output.display()
    );
    println!(
        "Enroll this computer now; the context stays valid for five minutes. Pass both files to `ck callosum enroll --account-file ... --signin-context-file ...`."
    );
    Ok(())
}

fn persist(token: Zeroizing<String>, path: &Path) -> Result<(), SecretFileError> {
    write_secret_atomic(path, token.as_bytes())?;
    println!("Account JWT written securely to {}", path.display());
    Ok(())
}

fn next_machine_signer(
    signer: &VaultSigner,
    output: &login_output::Output,
) -> Result<VaultSigner, AppError> {
    retired_key_line(output, signer.credential_id());
    Ok(signer.next_machine()?)
}

fn retired_key_line(output: &login_output::Output, id: &str) {
    output.human_line(format_args!("The old machine key is retired. To remove its vault record yourself: ck auth remove --id {id}"));
}

fn choose_method(value: Option<LoginMethod>, label: &str) -> Result<LoginMethod, AppError> {
    if let Some(method) = value {
        return Ok(method);
    }
    println!("{label}:");
    for (index, method) in [
        LoginMethod::Github,
        LoginMethod::Google,
        LoginMethod::Email,
        LoginMethod::Apple,
        LoginMethod::Passkey,
    ]
    .iter()
    .enumerate()
    {
        println!("  {}. {}", index + 1, method.as_str());
    }
    let selected = prompt("Select 1-5: ")?;
    match selected.as_str() {
        "1" => Ok(LoginMethod::Github),
        "2" => Ok(LoginMethod::Google),
        "3" => Ok(LoginMethod::Email),
        "4" => Ok(LoginMethod::Apple),
        "5" => Ok(LoginMethod::Passkey),
        _ => Err(AppError::Usage("method selection must be 1-5".into())),
    }
}

/// A way to sign in, as it reads after "with".
fn way(method: &str) -> String {
    match method {
        "email" => "an emailed code".into(),
        "passkey" => "a passkey".into(),
        other => cortexkit_account_cli::notice::signin_label(other),
    }
}

/// What a person reads before they add a way to sign in. Whoever only wants that needs no
/// words about merging, but the new way may open an account of its own, and that one ends.
fn link_lines(now: LoginMethod, added: LoginMethod) -> Vec<String> {
    let (now, new) = (way(now.as_str()), way(added.as_str()));
    let mut lines = vec![format!(
        "This adds {new} to the account that you open with {now}. You sign in with both now, one after the other."
    )];
    if added == LoginMethod::Passkey {
        lines.push("You can add only a passkey that already opens a CortexKit account. Making a new one for this account isn't possible yet.".into());
    }
    lines.push("If the new way already opens another CortexKit account, the two become one: the other account is deleted, and its computers have to join again. If the other account holds more, such as a backup, nothing is changed.".into());
    lines.push("It can't be undone.".into());
    lines
}

fn require_link_confirmation(label: &str) -> Result<(), AppError> {
    #[cfg(feature = "test-seam")]
    let test_terminal = std::env::var_os("CK_ACCOUNT_TEST_ASSUME_TTY").is_some();
    #[cfg(not(feature = "test-seam"))]
    let test_terminal = false;
    if !io::stdin().is_terminal() && !test_terminal {
        return Err(AppError::LinkRequiresTty);
    }
    if prompt(label)? != "LINK" {
        return Err(AppError::LinkNotConfirmed);
    }
    Ok(())
}

fn display_email(email: Option<&str>, secrets: &[&str]) -> String {
    email
        .map(|value| {
            format!(
                " ({})",
                cortexkit_account_cli::display::label(value, 254, secrets)
            )
        })
        .unwrap_or_default()
}

#[derive(Debug, Error)]
enum AppError {
    #[error("The output could not be written: {0}")]
    Output(#[from] io::Error),
    #[error(transparent)]
    LoginRefusal(#[from] login_output::Refusal),
    #[error(transparent)]
    Deletion(#[from] DeletionError),
    #[error("This computer's account was not confirmed deleted. To stop using an active account here, run `ck account devices remove <this-computer-key-id>`.")]
    ForgetRefused,
    #[error(transparent)]
    Machine(#[from] machine::Error),
    #[error(transparent)]
    Pair(#[from] pair_login::PairError),
    #[error(transparent)]
    NewComputer(#[from] cortexkit_account_cli::new_computer::Refusal),
    #[error(transparent)]
    PublisherKey(#[from] publisher_cli::Error),
    #[error(transparent)]
    Relay(#[from] cortexkit_account_cli::relay::Error),
    #[error(transparent)]
    Client(#[from] ClientError),
    #[error(transparent)]
    Flow(#[from] FlowError),
    #[error(transparent)]
    Proof(#[from] ProofError),
    #[error(transparent)]
    SecretFile(#[from] SecretFileError),
    #[error(transparent)]
    Devices(#[from] cortexkit_account_cli::devices::DevicesError),
    #[error("the account service sent no sign-in context; enforced enrollment will be refused")]
    MissingSigninContext,
    #[error("This computer's key already belongs to a CortexKit account. If this computer is still in another account, remove it there. Then run `ck account login{}` again.", if *.pair { " --pair" } else { "" })]
    KeyTaken { pair: bool },
    #[error(transparent)]
    SignInInput(#[from] InputError),
    /// A refusal of an app's sign-in, whose code the stream shows as the service sent it.
    #[error(transparent)]
    FirstComputer(ClientError),
    #[error("{0}")]
    KeyRetired(Box<AppError>),
    #[error("No sign-in option was chosen, so no new sign-in was started. Run `ck account login` again to choose one.")]
    LoginNotChosen,
    #[error("account linking requires an interactive terminal")]
    LinkRequiresTty,
    #[error("account linking was not confirmed")]
    LinkNotConfirmed,
    #[error("The link may have succeeded, but no reply confirmed it. Sign in once and check your account's sign-in methods.")]
    LinkReplyLost,
    #[error("The link succeeded, but the session file could not be saved: {0}. Run `ck account human-token --output <path>` to save a fresh session.")]
    LinkOutput(#[source] SecretFileError),
    #[error("{0}")]
    Usage(String),
}

impl From<FirstError> for AppError {
    fn from(error: FirstError) -> Self {
        match error {
            FirstError::Service(error) => Self::FirstComputer(error),
            FirstError::Reply(error) => Self::Machine(error),
        }
    }
}

impl From<SharedPermissionsError> for AppError {
    fn from(error: SharedPermissionsError) -> Self {
        match error {
            SharedPermissionsError::Declined => {
                login_output::Refusal::SharedPermissionsDeclined.into()
            }
            SharedPermissionsError::Step(error) => pair_login::PairError::Step(error).into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stdout_is_not_a_valid_secret_destination() {
        assert!(output_path("-").is_err());
    }

    #[test]
    fn display_email_is_additive() {
        assert_eq!(
            display_email(Some("a@example.com"), &[]),
            " (a@example.com)"
        );
        assert_eq!(display_email(None, &[]), "");
        assert_eq!(
            display_email(Some("secret.jwt\u{202e}@example.com"), &["secret.jwt"]),
            " ([unavailable])"
        );
    }

    #[test]
    fn committed_links_without_a_session_name_the_human_token_command() {
        for error in [None, Some("fresh_login_required")] {
            let reply: LinkResult = serde_json::from_value(json!({
                "status": "committed", "operation_id": "01ARZ3NDEKTSV4RRFFQ69G5FAV",
                "account_id": "01ARZ3NDEKTSV4RRFFQ69G5FAW", "absorbed_account_id": "01ARZ3NDEKTSV4RRFFQ69G5FAX",
                "primary_method": "github", "secondary_method": "email", "account_jwt": null, "error_code": error,
            })).unwrap();
            let message = link_committed(reply).unwrap_err().to_string();
            assert!(
                message.contains("ck account human-token --output <path>"),
                "{message}"
            );
            assert!(message.contains("merge is already recorded"), "{message}");
            assert!(!message.contains("ck account login"), "{message}");
        }
    }
}
