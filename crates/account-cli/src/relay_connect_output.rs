//! `ck account relay connect <source> --json` writes one flushed JSON object per line,
//! like `ck account login --pair --json`, so a desktop app can open GitHub's page as soon
//! as it exists and then show the result:
//! - `link`: `url`, `sensitive: true`. The caller opens this page. With `--json` this
//!   program never opens a browser and never writes the URL to stderr. `link` is
//!   written and flushed before the first poll of the new attempt. Never log `link`.
//! - `waiting`: `for` is `"github"`. When a `pending` poll carries a `reason` matching
//!   `[a-z_]{1,64}` that differs from the previous poll's reason (or is the first reason
//!   on a pending poll), `reason` is included. For example, `missing_code` means the person
//!   came back from GitHub without finishing and can open the same link again.
//!   Consecutive repeats are not repeated.
//!   A poll that reports `binding_pending` also gives its known cause from `--causes`.
//! - `resumed`: an earlier saved attempt is picked up, followed by `waiting`. There is
//!   no new `link` for it because its URL is not saved; the caller offers `--restart`.
//!   If the saved attempt is gone on the service (`attempt_not_found`), a new attempt
//!   starts with `link` and `waiting` when there is no working connection. Otherwise,
//!   a plain connect reports the working connection and leaves the ended attempt for
//!   the terminal command to explain.
//! - `saving`: GitHub authorization is done and this machine's relay credential is being
//!   stored in the vault. Omitted when no mint/store is needed (already-connected with a
//!   live vault credential and grant, or `--add-repositories` that reuses the vault credential).
//!   If Service Connections says that the relay refuses the saved credential, a new one is
//!   stored even though the connection looks complete.
//! - `done`: last line on success. `state` is `connected` or `already_connected`,
//!   `installations` is the outcome's `installations` array (`installation_id`,
//!   `account_login`, `repository_count`, and `binding_gen` when present), and
//!   `repositories` is the total repository count across those installations (the same
//!   count `relay status` reports as `repository_count`, known from the status/attempt
//!   replies without another call). `old_connection` is there only if this computer made a
//!   connection earlier that this account can't end: `in_another_account` means that it may
//!   still work in another CortexKit account, until this computer is removed there.
//! - `refused`: last line on failure. `code` is one of the stable codes below and
//!   `message` is the sentence a person sees today (`relay::Error` display text, keeping
//!   its line break escaped in JSON and stripping other terminal control characters).
//!   `causes` is present when the refusal has a known cause from `--causes`.
//!   Exit codes are today's: 5 for `account_deleted`, 6 for `account_deletion_pending`,
//!   1 for every other `refused`. `account_login_required` (from `no_session`) means this
//!   computer is not enrolled/signed in to the account, so the app offers `ck account login`.
//!
//! For `github-apps`, no browser step happens: `saving` (when storing) then `done`/`refused`.
//! `relay status <source> --json` and `relay disconnect <source> --json` keep their single
//! `{ok, outcome, progress}` object (and `{ok: false, ...}` on failure). `status`'s `outcome`
//! has `state` (`connected`, `needs_attention`, `not_connected`) and `installations`;
//! `disconnect`'s `outcome` has `state` (`not_connected` after success) and `installations`,
//! which after a disconnect are the GitHub installations that still exist on GitHub. The relay
//! normally switches off events on all computers, but older relays and vaults can only disconnect
//! computers that share their keys. Disconnect never uninstalls GitHub Apps.
//!
//! Signals and pipes: Ctrl-C and SIGTERM stop the process by default disposition, just as
//! in pair login; the attempt was saved to `relay.json` before `link`, so the next run
//! resumes it (`--restart` abandons it). Closed stdin is never read and does not stop the
//! attempt. Closed stdout (broken pipe on any line) ends the process immediately with
//! exit code 1, with no panic and no stderr output.
//!
//! Tokens and credentials: account/worker tokens, mint permits, relay credentials and
//! machine keys never appear in any event line. Only `link` carries a sensitive URL.
//!
//! Refusal codes: account_deleted, account_deletion_pending, account_inactive,
//! account_login_required, account_status_unavailable, account_unavailable,
//! add_repositories_unsupported, attempt_not_found, auth_unavailable, binding_pending,
//! busy, cleanup_unconfirmed, consent_unavailable, credential_configuration,
//! credential_limit, credential_unconfirmed, declined, disconnect_unavailable, exchange_disabled, expired,
//! github_not_linked, github_unavailable, helper_error, installation_not_authorized,
//! invalid_response, machine_error, mint_unconfirmed, missing_credentials,
//! relay_refused, relay_security_unavailable, resume_login, source_disconnected, state_error, timed_out,
//! transport_error, unauthorized, unknown_source, unsafe_url, unsupported_source,
//! vault_error.

use std::io;

use cortexkit_account_cli::{
    display, plexus_relay,
    relay::{connect_refusal_code, Config, ConnectOptions, ConnectOutcome, Error, Progress, Relay},
};
use cortexkit_causes::{Group, Started};
use serde_json::{json, Value};

use crate::line_causes;

pub const CONNECT_SUMMARY: &str = "Connect a relay event source to your computers";

pub const CONNECT_HELP: &str = "Connect a relay event source to this computer, or switch it back on for your computers. The Credential Vault makes this computer's own key when supported. Older computers can still use a shared key.

With --json, streams one flushed JSON object per stdout line while it runs, for apps such as the desktop app. Without --json, text output and opening a browser are unchanged.

With --json on relay connect, this program never opens a browser and never prints the authorization URL to stderr: it writes link before the first poll and the caller opens that page. Never log the link event or its URL. Account tokens, relay credentials and machine keys never appear in any line.

Events and their fields (each object has an event field):
  link: url, sensitive: true. Open this page.
  waiting: for (github), plus reason only when a pending poll reports a [a-z_]{1,64} reason for the first time or a changed reason (for example missing_code after the person left GitHub without finishing; the same link still works).
    When the reason is binding_pending, the event also carries its cause from --causes.
  resumed: no additional fields. An earlier saved attempt is picked up and waiting follows. There is no new link because its address is not kept: offer --restart to start again. If the service no longer knows the saved attempt, link and waiting for a new attempt follow when there is no working connection. With a working connection, plain connect reports it without another link; use --add-repositories to start a new request.
  saving: GitHub is done and this machine's relay credential is being stored in the vault. Omitted when the existing vault credential is reused. It also follows when Service Connections says that the saved credential is refused.
  done: state (connected or already_connected), installations (each with installation_id, account_login, repository_count, and binding_gen if present), repositories (total repository count across installations, the same number relay status reports as repository_count), and old_connection only if this computer made a connection earlier that this account can't end (in_another_account: it may still work in another CortexKit account, until this computer is removed there). The last line on success; exit code 0.
  refused: code, message (the text a person sees on failure today), and causes for known causes from --causes. The last line on failure; exit code is the command's usual nonzero exit code (5 for account_deleted, 6 for account_deletion_pending, 1 otherwise).
account_login_required means this computer is not signed in to a CortexKit account; offer ck account login. For github-apps, no browser step happens: saving (when storing) then done or refused.
The last line is always done or refused. Closed stdout ends the program at once with exit code 1 and no panic. Closed stdin is ignored. Ctrl-C or SIGTERM stops the program; the unfinished attempt stays saved so a later run resumes it (unless the person cancels or expires it).

relay status <source> --json and relay disconnect <source> --json keep their single JSON object {ok, outcome, progress} (or {ok: false, error, message, progress} on failure). In outcome, state tells connected, needs_attention or not_connected (not_connected after a successful disconnect), and installations lists the GitHub installations. Disconnect switches off events on all your computers without uninstalling GitHub Apps. An older relay and vault only disconnect computers that share their keys.

Refusal codes: account_deleted, account_deletion_pending, account_inactive,
account_login_required, account_status_unavailable, account_unavailable,
add_repositories_unsupported, attempt_not_found, auth_unavailable, binding_pending,
busy, cleanup_unconfirmed, consent_unavailable, credential_configuration,
credential_limit, credential_unconfirmed, declined, disconnect_unavailable, exchange_disabled, expired,
github_not_linked, github_unavailable, helper_error, installation_not_authorized,
invalid_response, machine_error, mint_unconfirmed, missing_credentials,
relay_refused, relay_security_unavailable, resume_login, source_disconnected, state_error, timed_out,
transport_error, unauthorized, unknown_source, unsafe_url, unsupported_source,
vault_error";

pub async fn connect_json(
    source: &str,
    rotate: bool,
    add_repositories: bool,
    restart: bool,
    base_url: &str,
    account_base_url: &str,
) -> io::Result<i32> {
    let mut started = false;
    let result = async {
        let mut config = Config::from_env()?;
        config.base_url = base_url.into();
        config.account_base_url = account_base_url.into();
        // The caller opens the link from `link`; never launch a browser here.
        // `link` is written and flushed before `open_browser` returns and before
        // the first poll or the `waiting` progress event.
        config.open_browser = Box::new(|url: &reqwest::Url| {
            let value = json!({"event": "link", "url": url.as_str(), "sensitive": true});
            if write_event(&value).is_err() {
                std::process::exit(1);
            }
            false
        });
        let relay = Relay::new(config)?;
        let progress = |event: Progress| {
            if matches!(
                event,
                Progress::Waiting { .. } | Progress::Resumed | Progress::Saving
            ) {
                started = true;
            }
            let value = match event {
                Progress::Waiting { reason } => Some(waiting(reason.as_deref())),
                Progress::Resumed => Some(json!({"event": "resumed"})),
                Progress::Saving => Some(json!({"event": "saving"})),
                Progress::Message { .. } => None,
            };
            if let Some(value) = value {
                if write_event(&value).is_err() {
                    // Stdout is closed: stop now (before polling or minting further)
                    // with an error code, never a broken-pipe panic.
                    std::process::exit(1);
                }
            }
        };
        relay
            .connect(
                source,
                ConnectOptions {
                    rotate,
                    add_repositories,
                    restart,
                    saved: plexus_relay::saved_connection(source).await,
                },
                progress,
            )
            .await
    }
    .await;
    finish(result, started)
}

fn waiting(reason: Option<&str>) -> Value {
    let mut value = json!({"event": "waiting", "for": "github"});
    if let Some(reason) = reason {
        value["reason"] = json!(reason);
        if reason == "binding_pending" {
            // A pending poll for this attempt proves that the connection attempt began.
            line_causes::add(
                &mut value,
                Some(("binding_pending", Group::WAIT, Some(Started::YES))),
            );
        }
    }
    value
}

fn finish(result: Result<ConnectOutcome, Error>, started: bool) -> io::Result<i32> {
    match result {
        Ok(outcome) => {
            let installations = serde_json::to_value(&outcome.installations).unwrap_or(Value::Null);
            let mut value = json!({
                "event": "done",
                "state": outcome.state,
                "installations": installations,
                "repositories": outcome.repository_count,
            });
            if let Some(old) = outcome.old_connection {
                value["old_connection"] = json!(old);
            }
            write_event(&value)?;
            Ok(0)
        }
        Err(error) => {
            let mut value = json!({
                "event": "refused",
                "code": connect_refusal_code(&error),
                "message": message_text(&error),
            });
            line_causes::add(&mut value, refusal_cause(&error, started));
            let code = exit_code(&error);
            write_event(&value)?;
            Ok(code)
        }
    }
}

fn write_event(value: &Value) -> io::Result<()> {
    cortexkit_cli_output::write_all(format!("{value}\n").as_bytes())
}

fn refusal_cause(error: &Error, started: bool) -> Option<line_causes::Fact> {
    let (code, group) = match error {
        Error::AccountDeleted => ("account_deleted", Group::SIGN_IN),
        Error::AccountDeletionPending => ("account_deletion_pending", Group::WAIT),
        Error::Machine { cause, .. } => {
            let (code, group, _) = cause.as_ref()?.fact();
            (code, group)
        }
        // The relay decoder has normalized these reasons; only exact known meanings count.
        Error::Refused { reason, .. }
        | Error::Retryable { reason, .. }
        | Error::AttemptEnded { reason, .. } => match reason.as_str() {
            "binding_pending" => ("binding_pending", Group::WAIT),
            "credential_limit" => ("credential_limit", Group::LIMIT),
            "github_not_linked" => ("github_not_linked", Group::SIGN_IN),
            "github_unavailable" => ("github_unavailable", Group::PROVIDER),
            "installation_not_authorized" => ("installation_not_authorized", Group::PERMISSION),
            _ => return None,
        },
        _ => return None,
    };
    // Without a progress event, this may be the initial status read or a later
    // refusal. Neither proves a lost reply, nor that nothing has changed.
    let started = (started || matches!(error, Error::AttemptEnded { .. })).then_some(Started::YES);
    Some((code, group, started))
}

fn message_text(error: &Error) -> String {
    // Keep '\n' in the string: serde_json escapes it as \n on this single physical line,
    // so a two-sentence message stays readable and stays one JSON object per line.
    error
        .to_string()
        .chars()
        .filter(|ch| *ch == '\n' || !display::unsafe_character(*ch))
        .take(512)
        .collect()
}

fn exit_code(error: &Error) -> i32 {
    error.terminal().map_or(1, |terminal| terminal.exit_code())
}

#[cfg(test)]
mod tests {
    use super::*;
    use cortexkit_account_cli::relay::CONNECT_REFUSAL_CODES;

    fn codes_in(text: &str) -> Vec<String> {
        text.split_once("Refusal codes:")
            .expect("a Refusal codes: block")
            .1
            .split(|ch: char| !(ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '_'))
            .filter(|part| !part.is_empty())
            .map(str::to_owned)
            .collect()
    }

    #[test]
    fn refusal_codes_match_module_doc_and_help() {
        assert_eq!(CONNECT_REFUSAL_CODES.len(), 40);
        assert!(CONNECT_REFUSAL_CODES
            .windows(2)
            .all(|pair| pair[0] < pair[1]));
        let expected: Vec<String> = CONNECT_REFUSAL_CODES
            .iter()
            .map(|s| (*s).to_owned())
            .collect();

        let source = include_str!("relay_connect_output.rs");
        let doc = source
            .lines()
            .take_while(|line| line.starts_with("//!"))
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(codes_in(&doc), expected, "module doc refusal codes");
        assert_eq!(codes_in(CONNECT_HELP), expected, "help refusal codes");
    }
}
