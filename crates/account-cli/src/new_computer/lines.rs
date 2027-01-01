//! The lines of `ck account login --pair --json --new` and of `ck account devices accept --json`.
//! Each is one JSON object, flushed at once. A code is wiped from memory after it was written.

use std::io::{self, Write};

use serde::Serialize;

use super::{service::secret_json, steps::Other};
use crate::machine::Error;

#[derive(Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub(super) enum Line<'a> {
    Add {
        digits: &'a str,
        qr: &'a str,
        expires_at_ms: u64,
        sensitive: bool,
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        connect_only: bool,
    },
    Taken,
    /// The next thing is a question on this computer.
    Confirm {
        #[serde(rename = "for", skip_serializing_if = "Option::is_none")]
        about: Option<&'static str>,
    },
    Waiting {
        #[serde(rename = "for")]
        waits_for: &'static str,
        by: Option<&'a str>,
    },
    Resumed,
    Added(Joined<'a>),
    Accepted {
        /// A `confirm` line follows, so the page has to stay.
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        asks: bool,
    },
    Done(Joined<'a>),
    #[serde(rename = "done")]
    DoneAccepting {
        account: &'a str,
        account_name: Option<&'a str>,
        accepted: bool,
        works_with: &'a [Other],
        waits_until_ms: Option<u64>,
        /// The person didn't take this computer's earlier work along into the account.
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        work_stays_apart: bool,
    },
}

#[derive(Clone, Copy, Serialize)]
pub(super) struct Joined<'a> {
    pub(super) account: &'a str,
    pub(super) account_name: Option<&'a str>,
    pub(super) by: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) by_fingerprint: Option<&'a str>,
    pub(super) waits_until_ms: Option<u64>,
    pub(super) works_with: &'a [Other],
    pub(super) accepted: bool,
}

pub(super) fn write(line: &Line<'_>) -> Result<(), Error> {
    let mut bytes = secret_json(line)?;
    bytes.push(b'\n');
    let mut stdout = io::stdout().lock();
    // A whole line goes straight out, so the buffer of the standard library keeps no copy of it.
    stdout.write_all(&bytes)?;
    stdout.flush()?;
    Ok(())
}
