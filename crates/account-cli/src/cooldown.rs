//! A local reminder only. The account service still decides whether a request can be made.

use std::{fs::File, path::Path};

use serde::{Deserialize, Serialize};

use crate::{client::ClientError, machine, secret_file};

const MAX_SECONDS: u64 = 48 * 60 * 60;
/// The account service's pause after any request that ended without a yes.
const CANCELLED_SECONDS: u64 = 24 * 60 * 60;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Note {
    account: Option<String>,
    until_ms: u64,
}

fn path(beside: &Path) -> std::path::PathBuf {
    beside.with_file_name("enrollment-cooldown.json")
}

fn read(file: File, now_ms: u64) -> Option<Note> {
    let bytes = secret_file::read_state(&file, 512).ok()?;
    let note: Note = serde_json::from_slice(&bytes).ok()?;
    let remaining = note.until_ms.checked_sub(now_ms)?;
    (remaining > 0
        && remaining <= MAX_SECONDS * 1000
        && note
            .account
            .as_deref()
            .is_none_or(|id| machine::ulid(id).is_ok()))
    .then_some(note)
}

fn load(path: &Path, now_ms: u64) -> Option<Note> {
    let note = secret_file::with_state_file(path, |file| {
        Ok::<_, secret_file::SecretFileError>(read(file, now_ms))
    })
    .ok()
    .flatten();
    if note.is_none() {
        secret_file::remove_state_if(path, |file| {
            file.ok().and_then(|f| read(f, now_ms)).is_none()
        });
    }
    note
}

fn remember(beside: &Path, account: Option<&str>, seconds: u64, now_ms: u64) {
    let path = path(beside);
    let account = account.filter(|id| machine::ulid(id).is_ok());
    if let Some(until_ms) = seconds
        .checked_mul(1000)
        .and_then(|delay| now_ms.checked_add(delay))
        .filter(|_| (1..=MAX_SECONDS).contains(&seconds))
    {
        let note = Note {
            account: account.map(str::to_owned),
            until_ms,
        };
        if let Ok(bytes) = serde_json::to_vec(&note) {
            let _ = secret_file::write_secret_atomic(&path, &bytes);
        }
    } else {
        // An explicitly ended or implausible wait should not leave a stale reminder.
        clear_matching(&path, account, now_ms);
    }
}

/// The replies that say so don't name the pause: a `retry_after_s` in them is a hint for the
/// next status read.
pub(crate) fn cancelled(beside: &Path, account: &str) {
    let now_ms = machine::now_ms();
    // Reading the same end once more must not make the pause longer.
    if load(&path(beside), now_ms).is_some_and(|note| note.account.as_deref() == Some(account)) {
        return;
    }
    remember(beside, Some(account), CANCELLED_SECONDS, now_ms);
}

pub fn remember_refusal(beside: &Path, account: Option<&str>, error: &ClientError) {
    match (error, account) {
        (ClientError::EnrollmentCooldown(Some(seconds)), _) => {
            remember(beside, account, *seconds, machine::now_ms());
        }
        (
            ClientError::Api {
                status: reqwest::StatusCode::CONFLICT,
                code,
                ..
            },
            Some(account),
        ) if code == "enrollment_cancelled" => {
            cancelled(beside, account);
        }
        _ => {}
    }
}

/// Reads and prunes the reminder even when login cannot ask a question.
pub fn remaining(beside: &Path, expected_account: Option<&str>) -> Option<u64> {
    let now_ms = machine::now_ms();
    let note = load(&path(beside), now_ms)?;
    if let (Some(noted), Some(expected)) = (note.account.as_deref(), expected_account) {
        if noted != expected && machine::ulid(expected).is_ok() {
            return None;
        }
    }
    Some((note.until_ms - now_ms).div_ceil(1000))
}

fn clear_matching(path: &Path, account: Option<&str>, now_ms: u64) {
    secret_file::remove_state_if(path, |file| {
        file.ok()
            .and_then(|file| read(file, now_ms))
            .is_none_or(|note| note.account.as_deref() == account)
    });
}

pub fn signed_in(beside: &Path, account: &str) {
    clear_matching(&path(beside), Some(account), machine::now_ms());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reading_the_same_end_again_does_not_lengthen_the_wait() {
        let folder =
            crate::test_support::private_tempdir_in(&std::env::temp_dir().canonicalize().unwrap());
        let beside = folder.path().join("enrollment.json");
        let account = "01J00000000000000000000000";
        let other = "01J00000000000000000000001";
        remember(&beside, Some(account), 3_600, machine::now_ms());
        let until = |account| {
            load(&path(&beside), machine::now_ms())
                .filter(|note| note.account.as_deref() == Some(account))
                .map(|note| note.until_ms)
        };
        let first = until(account).unwrap();
        cancelled(&beside, account);
        assert_eq!(until(account), Some(first));
        // The end of another account's request replaces the note.
        cancelled(&beside, other);
        assert!(until(other).unwrap() > first);
    }
}
