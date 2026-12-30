use std::{
    collections::HashSet,
    time::{Duration, Instant},
};

use serde::{de::DeserializeOwned, Deserialize};

use crate::{client::RemovalEntry, display, helper::Helper, helper_io, machine};

pub(crate) const TIMEOUT: Duration = Duration::from_secs(5);
pub(crate) const UNKNOWN: &str = "CortexKit can't tell which keys or passwords were on that computer. Change the ones you used there.";

pub(crate) fn fingerprint(entries: &[RemovalEntry]) -> Option<String> {
    let mut keys = entries.iter().filter_map(|entry| match entry {
        RemovalEntry::Rendezvous(key) => Some(key),
        RemovalEntry::Machine(_) => None,
    });
    let key = keys.next()?;
    if keys.next().is_some() {
        return None;
    }
    pairing_fingerprint(key)
}

pub(crate) fn pairing_fingerprint(device_id: &str) -> Option<String> {
    let digest = machine::fingerprint(device_id).ok()?;
    Some(digest[..32].to_owned())
}

pub(crate) struct Check(String);

impl Check {
    pub(crate) fn start(fingerprint: &str, deadline: Instant) -> Option<Self> {
        #[derive(Deserialize)]
        struct Reply {
            check_id: String,
            #[serde(rename = "expires_at_ms")]
            _expires_at_ms: u64,
        }

        let reply: Reply = ask(
            &["copies-check", "--fingerprint", fingerprint],
            Some(deadline),
        )?;
        // Only a canonical check ID may become a helper argument. The vault enforces expiry.
        machine::unhex(&reply.check_id, 16).ok()?;
        Some(Self(reply.check_id))
    }

    pub(crate) fn read(self) -> Option<Checklist> {
        ask(&["copies", "--check", &self.0], None)
    }
}

fn ask<T: DeserializeOwned>(args: &[&str], deadline: Option<Instant>) -> Option<T> {
    let mut command = Helper::Auth.command().ok()?;
    command.arg("secret").args(args).arg("--json");
    let (status, stdout) = helper_io::run_bounded(command, None, TIMEOUT, deadline).ok()?;
    if !status.success() {
        return None;
    }
    serde_json::from_slice(&stdout).ok()
}

#[derive(Deserialize)]
pub(crate) struct Checklist {
    items: Vec<Item>,
    more: bool,
}

#[derive(Deserialize)]
struct Item {
    domain: Domain,
    name: String,
    #[serde(rename = "kind")]
    _kind: String,
    id: Option<String>,
    computer: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Domain {
    Credential,
    Secret,
}

impl Checklist {
    pub(crate) fn report(self) -> Option<String> {
        let mut lines = vec!["Keys and passwords to change".to_owned()];
        let mut seen = HashSet::new();
        for item in self.items {
            // The helper output is bounded already. Keep the full names but strip terminal controls.
            let clean = |value: &str| display::text(value, usize::MAX);
            let name = clean(&item.name);
            if name.trim().is_empty() {
                continue;
            }
            let id = item
                .id
                .as_deref()
                .filter(|id| matches!(item.domain, Domain::Credential) && *id != item.name);
            let line = if let Some(id) = id {
                format!("  {name} ({})", clean(id))
            } else if let Some(computer) = item.computer {
                format!("  {name} (on {})", clean(&computer))
            } else {
                format!("  {name}")
            };
            if seen.insert(line.clone()) {
                lines.push(line);
            }
        }
        if seen.is_empty() {
            return None;
        }
        if self.more {
            lines.push("More keys and passwords matched than are shown here.".into());
        }
        lines.push("This list may be incomplete. Check other computers too.".into());
        lines.push(
            "Change them where they come from. Removing the computer does not erase its copies."
                .into(),
        );
        Some(lines.join("\n"))
    }
}
