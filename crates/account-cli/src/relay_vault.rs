use std::time::Duration;

use serde::Deserialize;

use crate::{
    helper::Helper,
    helper_io::{
        run_checking_diagnostic, run_vault_command, RunError, VAULT_LOCKED_DIAGNOSTIC,
        VAULT_LOCKED_MESSAGE,
    },
    relay::{Error, Source},
    relay_secret::Secret,
};

const VAULT_FAILED: &str = "ck-auth could not complete the vault operation.";

/// What a `ck-auth` without `relay-key` prints first, with exit code 1 as for most other
/// failures. The first line is from version 0.5.0 on, the second from before.
const UNKNOWN_RELAY_KEY: [&str; 2] = [
    "error: unknown verb 'relay-key'; see `ck auth --help`",
    "error: unknown verb 'relay-key'",
];
const RELAY_KEY_DIAGNOSTICS: [&str; 3] = [
    VAULT_LOCKED_DIAGNOSTIC,
    UNKNOWN_RELAY_KEY[0],
    UNKNOWN_RELAY_KEY[1],
];

#[derive(Clone, Copy)]
pub(crate) enum RelayKeyCommand {
    Status,
    Ensure,
    Replace,
}

#[derive(Deserialize)]
pub(crate) struct RelayKey {
    v: u32,
    source: String,
    pub shared: bool,
    #[serde(flatten)]
    pub state: RelayKeyState,
}

#[derive(Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub(crate) enum RelayKeyState {
    Own { credential_id: String },
    Off,
    SharedOnly { reason: KeyReason },
    None { reason: KeyReason },
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum KeyReason {
    NoAccount,
    NotDeclared,
    NotConnected,
    Limit,
    Unreachable,
    Refused,
    Waiting,
    #[serde(other)]
    Unknown,
}

impl RelayKeyState {
    pub(crate) fn reason(&self) -> Option<KeyReason> {
        match self {
            Self::SharedOnly { reason } | Self::None { reason } => Some(*reason),
            _ => None,
        }
    }
}

pub(crate) struct Vault<'a> {
    pub helper: &'a Helper,
    pub deadline: Option<std::time::Instant>,
}

impl Vault<'_> {
    /// `None` means the command is missing, or Service Connections has not declared own keys.
    pub(crate) fn relay_key(
        &self,
        source: Source,
        command: RelayKeyCommand,
    ) -> Result<Option<RelayKey>, Error> {
        let verb = match command {
            RelayKeyCommand::Status => "status",
            RelayKeyCommand::Ensure => "ensure",
            RelayKeyCommand::Replace => "replace",
        };
        let mut child = self.helper.command()?;
        child.args(["relay-key", source.as_str(), verb, "--json"]);
        // The helper waits up to a minute for the vault; allow time for process startup and reply.
        let reply = run_checking_diagnostic(
            child,
            None,
            Duration::from_secs(65),
            self.deadline,
            &RELAY_KEY_DIAGNOSTICS,
        )
        .map_err(|error| match error {
            RunError::Spawn => Error::AuthUnavailable,
            _ => vault_failure(VAULT_FAILED),
        })?;
        // A locked vault ends with exit code 4, so here `matched` can only mean the unknown command.
        if reply.status.code() == Some(1) && reply.stdout.is_empty() && reply.matched {
            return Ok(None);
        }
        if reply.vault_password_locked() {
            return Err(vault_failure(VAULT_LOCKED_MESSAGE));
        }
        let mut lines = reply.stdout.split(|byte| *byte == b'\n');
        let line = lines.next().unwrap_or_default();
        if lines.next() != Some(&[][..]) || lines.next().is_some() {
            return Err(vault_failure(VAULT_FAILED));
        }
        let key: RelayKey =
            serde_json::from_slice(line).map_err(|_| vault_failure(VAULT_FAILED))?;
        if key.v != 1 || key.source != source.as_str() {
            return Err(vault_failure(VAULT_FAILED));
        }
        match (&key.state, reply.status.code()) {
            (RelayKeyState::Own { .. } | RelayKeyState::Off, Some(0)) => Ok(Some(key)),
            (RelayKeyState::SharedOnly { .. } | RelayKeyState::None { .. }, Some(1 | 4)) => {
                if matches!(key.state.reason(), Some(KeyReason::NotDeclared)) {
                    Ok(None)
                } else {
                    Ok(Some(key))
                }
            }
            _ => Err(vault_failure(VAULT_FAILED)),
        }
    }

    pub fn command(&self, args: &[&str], secret: Option<&Secret>) -> Result<String, Error> {
        let mut command = self.helper.command()?;
        command.args(args);
        let reply = run_vault_command(
            command,
            secret.map(|secret| secret.0.as_bytes()),
            Duration::from_secs(120),
            self.deadline,
        )
        .map_err(|error| match error {
            RunError::Spawn => Error::AuthUnavailable,
            RunError::Input => Error::Payload,
            _ => Error::Vault {
                message: VAULT_FAILED.into(),
            },
        })?;
        if !reply.status.success() {
            return Err(Error::Vault {
                message: if reply.vault_password_locked() {
                    VAULT_LOCKED_MESSAGE
                } else {
                    VAULT_FAILED
                }
                .into(),
            });
        }
        // Only inventory commands return text.
        match args.first().copied() {
            Some("list") => std::str::from_utf8(&reply.stdout)
                .map(str::to_owned)
                .map_err(|_| unrecognizable()),
            Some("grants") => Ok(String::from_utf8_lossy(&reply.stdout).into_owned()),
            _ => Ok(String::new()),
        }
    }

    pub fn put(&self, id: &str, secret: &Secret, replace: bool) -> Result<(), Error> {
        let mut args = vec!["put", "--id", id, "--kind", "opaque", "--payload-file", "-"];
        if replace {
            args.push("--replace");
        }
        self.command(&args, Some(secret))?;
        Ok(())
    }

    pub fn grant(&self, verb: &str, id: &str) -> Result<(), Error> {
        self.command(
            &[
                verb,
                "--principal",
                "reserved:plexus",
                "--selector-kind",
                "exact",
                "--selector",
                id,
                "--operation",
                "read",
            ],
            None,
        )?;
        Ok(())
    }
}

fn vault_failure(message: &str) -> Error {
    Error::Vault {
        message: message.into(),
    }
}

impl Vault<'_> {
    pub fn inventory(&self) -> Result<Vec<String>, Error> {
        parse_inventory(&self.command(&["list", "--json"], None)?)
    }

    pub fn present(&self, id: &str) -> Result<bool, Error> {
        Ok(self.inventory()?.iter().any(|entry| entry == id))
    }

    pub fn granted(&self, id: &str) -> Result<bool, Error> {
        parse_grants(&self.command(&["grants"], None)?, id)
    }

    /// Whether Service Connections may read `id`: by a grant that somebody made, or because
    /// it declares the access itself. An older ck-auth doesn't know declared grants and
    /// refuses the question, so any failure to read them means that there is none.
    pub fn readable(&self, id: &str) -> Result<bool, Error> {
        Ok(self.granted(id)?
            || self
                .command(&["grants", "--declared"], None)
                .is_ok_and(|text| {
                    crate::vault_grants::declared(&text, "plexus", id, "read") == Some(true)
                }))
    }
}

fn unrecognizable() -> Error {
    Error::Vault {
        message: "Could not understand ck-auth inventory. Update ck-auth and try again.".into(),
    }
}

pub(crate) fn parse_inventory(text: &str) -> Result<Vec<String>, Error> {
    let inventory: serde_json::Value = serde_json::from_str(text).map_err(|_| unrecognizable())?;
    if inventory["v"].as_u64() != Some(1) {
        return Err(unrecognizable());
    }
    inventory["credentials"]
        .as_array()
        .ok_or_else(unrecognizable)?
        .iter()
        .map(|entry| {
            let id = entry["id"]
                .as_str()
                .filter(|id| !id.is_empty())
                .ok_or_else(unrecognizable)?;
            // An existing credential occupies its ID in every state, also in one that a
            // newer vault adds.
            match entry["state"].as_str() {
                Some(_) => Ok(id.to_owned()),
                None => Err(unrecognizable()),
            }
        })
        .collect()
}

fn parse_grants(text: &str, id: &str) -> Result<bool, Error> {
    crate::vault_grants::granted(text, "plexus", id, "read").ok_or_else(unrecognizable)
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEADER: &str =
        "KIND      PRINCIPAL  SELECTOR KIND  SELECTOR      OP    REACHES  GRANTED\n";

    #[test]
    fn grants_match_exact_read_only_not_category() {
        let category = format!("{HEADER}reserved  plexus     category       relay:github  read        1  1970-01-01 00:00:00\n");
        assert!(!parse_grants(&category, "relay:github").unwrap());
        let exact = format!("{category}reserved  plexus     exact          relay:github  read        1  1970-01-01 00:00:00\n");
        assert!(parse_grants(&exact, "relay:github").unwrap());
        assert!(!parse_grants("no grants\n", "relay:github").unwrap());
        // Other modules' rows must not make the table unreadable, whatever they hold. The
        // first `token` and the first `account` in REACHES each did.
        let others = "reserved  sample  audience  cortexkit-runners  account_token  token  2026-10-19 15:20:33\n\
             reserved  sample  audience  cortexkit-account  account_identity  account  2026-12-17 09:59:04\n\
             reserved  sample  a future kind of row\n";
        assert!(parse_grants(&format!("{exact}{others}"), "relay:github").unwrap());
        assert!(!parse_grants(&format!("{HEADER}{others}"), "relay:github").unwrap());
        for row in [
            "reserved plexus exact relay:github read 1 1970-01-01",
            "reserved plexus exact relay:github read 1 1970-02-30 00:00:00",
            "reserved plexus exact relay:github read many 1970-01-01 00:00:00",
        ] {
            assert!(parse_grants(&format!("{HEADER}{row}"), "relay:github").is_err());
        }
    }

    #[test]
    fn inventory_reads_credentials_with_plan_start_dates() {
        let text = r#"{
            "v": 1,
            "credentials": [{
                "id": "antigravity:google:example",
                "state": "active",
                "record_version": 402,
                "categories": ["antigravity-native", "llm-provider"],
                "provider": "google",
                "plan_tier": "sample-tier",
                "plan_tier_since_ms": 1735689600000,
                "creator": "reserved:cerebellum"
            }],
            "future_member": {"value": true}
        }"#;
        assert_eq!(
            parse_inventory(text).unwrap(),
            ["antigravity:google:example"]
        );
    }

    #[test]
    fn inventory_includes_ids_in_every_listed_state() {
        let text = r#"{"v":1,"credentials":[
            {"id":"relay:github","state":"active"},
            {"id":"relay:github-other","state":"needs_reauth"},
            {"id":"retired-id","state":"retired"},
            {"id":"corrupt-id","state":"corrupt"},
            {"id":"later-id","state":"a_state_of_a_later_vault"}
        ]}"#;
        let ids = parse_inventory(text).unwrap();
        assert_eq!(
            ids,
            [
                "relay:github",
                "relay:github-other",
                "retired-id",
                "corrupt-id",
                "later-id"
            ]
        );
        assert!(!ids.iter().any(|id| id == "relay:git"));
        assert!(parse_inventory(r#"{"v":1,"credentials":[]}"#)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn inventory_refuses_malformed_or_unsupported_replies() {
        for text in [
            r#"{"v":1,"credentials":["#,
            r#"{"v":2,"credentials":[]}"#,
            r#"{"v":"1","credentials":[]}"#,
            r#"{"credentials":[]}"#,
            r#"{"v":1}"#,
            r#"{"v":1,"credentials":{}}"#,
            r#"{"v":1,"credentials":[["relay:github","active"]]}"#,
            r#"{"v":1,"credentials":[{"state":"active"}]}"#,
            r#"{"v":1,"credentials":[{"id":7,"state":"active"}]}"#,
            r#"{"v":1,"credentials":[{"id":"","state":"active"}]}"#,
            r#"{"v":1,"credentials":[{"id":"relay:github"}]}"#,
            r#"{"v":1,"credentials":[{"id":"relay:github","state":null}]}"#,
        ] {
            let error = parse_inventory(text).unwrap_err();
            assert_eq!(
                error.to_string(),
                "Could not understand ck-auth inventory. Update ck-auth and try again.",
                "{text}"
            );
        }
    }
}
