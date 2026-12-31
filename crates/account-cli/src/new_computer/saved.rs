//! What this computer keeps once its last message can have led to an approval. A run that ended
//! goes on from here. The file is for this person only, because its bearer stands for the computer
//! until it has joined.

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
pub(super) struct SavedRun {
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
    pub(super) account: String,
    #[serde(default)]
    pub(super) account_name: Option<String>,
    #[serde(default)]
    pub(super) by: Option<String>,
    #[serde(default)]
    pub(super) works_with: Vec<Other>,
    #[serde(default)]
    pub(super) waits_until_ms: Option<u64>,
    #[serde(default)]
    pub(super) connect_only: bool,
    /// The name and the keys that were approved. The join has to have the same ones.
    pub(super) name: String,
    pub(super) machine_key_id: String,
    pub(super) machine_public: String,
    pub(super) material: Material,
    /// This computer knows that it was approved.
    #[serde(default)]
    pub(super) added: bool,
    /// Its request to join can have been sent.
    #[serde(default)]
    pub(super) joining: bool,
    /// Both halves are in the account. The file stays until somebody accepts the account here.
    #[serde(default)]
    pub(super) joined: bool,
}

impl SavedRun {
    pub(super) fn keys(&self) -> Keys {
        Keys {
            request: self.request.clone(),
            bearer: self.bearer.clone(),
        }
    }

    pub(super) fn save(&self, path: &Path) -> Result<(), Error> {
        write_secret_atomic(path, &state_json(self)?)?;
        Ok(())
    }
}

pub(super) fn path() -> Result<PathBuf, Error> {
    Ok(machine::state_path()?.with_file_name("new-computer.json"))
}

/// The saved run. One that can't be used counts as none: a new code replaces it.
pub(super) fn load(path: &Path) -> Option<SavedRun> {
    let saved = with_state_file(path, |file| -> Result<SavedRun, Error> {
        let bytes = Zeroizing::new(read_state(&file, MAX_STATE_BYTES)?);
        serde_json::from_slice(&bytes).map_err(|_| Error::Invalid)
    })
    .ok()?;
    let usable = machine::ulid(&saved.request).is_ok()
        && machine::ulid(&saved.account).is_ok()
        && machine::raw_secret(&saved.bearer).is_ok()
        && machine::label_hash(&saved.name).is_ok()
        && crate::machine_signer::machine_key_number(&saved.machine_key_id).is_ok();
    usable.then_some(saved)
}

pub(super) fn forget(path: &Path) -> Result<(), Error> {
    match std::fs::remove_file(path) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error.into()),
        _ => Ok(()),
    }
}
