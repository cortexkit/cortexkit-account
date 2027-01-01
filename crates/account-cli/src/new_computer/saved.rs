//! What this computer keeps of a code that was scanned.
//!
//! Once its last message can have led to an approval, the run is in `enrollment.json`
//! (`enrollment_state.rs`), and whoever comes next goes on from there: another run with a person,
//! or the credential vault in the background. Its bearer stands for this computer until it has
//! joined. After that only the page is left to show again, until somebody accepts the account
//! here. That page has a file of its own, without a secret, because the vault would otherwise go
//! on finishing a computer that is ready.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::{service::Keys, steps::Other};
use crate::{
    connected_devices::Material,
    machine::{self, Error},
    secret_file::{read_state, state_json, with_state_file, write_secret_atomic, MAX_STATE_BYTES},
};

/// A newer version can add members, so unknown ones are ignored.
#[derive(Clone, Deserialize, Serialize)]
pub(crate) struct SavedRun {
    pub(super) request: String,
    #[serde(
        serialize_with = "crate::enrollment_state::secret_text",
        deserialize_with = "crate::enrollment_state::stored_secret"
    )]
    pub(super) bearer: Zeroizing<String>,
    /// This computer's last message. If it didn't get out before the end of the run, the same
    /// bytes are sent again.
    #[serde(
        serialize_with = "crate::enrollment_state::secret_text",
        deserialize_with = "crate::enrollment_state::stored_secret"
    )]
    pub(super) m4: Zeroizing<String>,
    /// The account that the approving device named.
    pub(crate) account: String,
    #[serde(default)]
    pub(super) account_name: Option<String>,
    #[serde(default)]
    pub(super) by: Option<String>,
    #[serde(default)]
    pub(super) by_fingerprint: Option<String>,
    #[serde(default)]
    pub(super) works_with: Vec<Other>,
    #[serde(default)]
    pub(super) waits_until_ms: Option<u64>,
    #[serde(default)]
    pub(super) connect_only: bool,
    /// The name and the keys that were approved. The join has to have the same ones.
    pub(super) name: String,
    pub(super) machine_key_id: String,
    pub(crate) machine_public: String,
    pub(super) material: Material,
    /// This computer knows that it was approved.
    #[serde(default)]
    pub(super) added: bool,
    #[serde(default)]
    pub(super) added_at_ms: Option<u64>,
    /// Its request to join can have been sent.
    #[serde(default)]
    pub(super) joining: bool,
    /// The person takes this computer out of the account again, so nobody joins it with this.
    #[serde(default)]
    pub(super) leaving: bool,
}

impl SavedRun {
    pub(super) fn keys(&self) -> Keys {
        Keys {
            request: self.request.clone(),
            bearer: self.bearer.clone(),
        }
    }

    pub(crate) fn validate(&self) -> Result<(), Error> {
        machine::ulid(&self.request)?;
        machine::ulid(&self.account)?;
        machine::raw_secret(&self.bearer)?;
        machine::label_hash(&self.name)?;
        crate::machine_signer::machine_key_number(&self.machine_key_id)?;
        Ok(())
    }

    pub(super) fn page(&self) -> Page {
        Page {
            request: self.request.clone(),
            account: self.account.clone(),
            account_name: self.account_name.clone(),
            by: self.by.clone(),
            by_fingerprint: self.by_fingerprint.clone(),
            works_with: self.works_with.clone(),
            waits_until_ms: self.waits_until_ms,
            machine_key_id: self.machine_key_id.clone(),
            added_at_ms: self.added_at_ms,
        }
    }
}

/// What the page says about a computer that was added.
#[derive(Clone, Deserialize, Serialize)]
pub(super) struct Page {
    pub(super) request: String,
    pub(super) account: String,
    #[serde(default)]
    pub(super) account_name: Option<String>,
    #[serde(default)]
    pub(super) by: Option<String>,
    #[serde(default)]
    pub(super) by_fingerprint: Option<String>,
    #[serde(default)]
    pub(super) works_with: Vec<Other>,
    #[serde(default)]
    pub(super) waits_until_ms: Option<u64>,
    pub(super) machine_key_id: String,
    #[serde(default)]
    pub(super) added_at_ms: Option<u64>,
}

pub(crate) const PAGE_FILE: &str = "new-computer.json";

pub(super) fn page_path() -> Result<PathBuf, Error> {
    Ok(machine::state_path()?.with_file_name(PAGE_FILE))
}

pub(super) fn save_page(path: &Path, page: &Page) -> Result<(), Error> {
    write_secret_atomic(path, &state_json(page)?)?;
    Ok(())
}

/// One that can't be used counts as none: Connected Devices still knows the account.
pub(super) fn load_page(path: &Path) -> Option<Page> {
    let page = with_state_file(path, |file| -> Result<Page, Error> {
        let bytes = read_state(&file, MAX_STATE_BYTES)?;
        serde_json::from_slice(&bytes).map_err(|_| Error::Invalid)
    })
    .ok()?;
    let usable = machine::ulid(&page.request).is_ok()
        && machine::ulid(&page.account).is_ok()
        && crate::machine_signer::machine_key_number(&page.machine_key_id).is_ok();
    usable.then_some(page)
}

pub(super) fn forget_page(path: &Path) -> Result<(), Error> {
    match std::fs::remove_file(path) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error.into()),
        _ => Ok(()),
    }
}
