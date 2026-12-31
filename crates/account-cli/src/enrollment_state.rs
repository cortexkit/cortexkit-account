//! The pending enrollment this computer is waiting in.
//!
//! `ck account login` stores the enrollment token owner-only next to the machine
//! metadata, together with the immutable enrollment id, account, key id and keys, so a
//! later command collects the same request instead of starting a second ceremony or
//! picking the newest one. The token is deleted once the request is collected or a
//! cancellation is confirmed, and it never reaches a log or a command line.
//!
//! The same file also keeps the run of a computer that is added with a code
//! (`login --pair --json --new`), because the credential vault finishes in the background
//! whatever this file holds. A sign-in that waits stays in the file beside such a run. `load`,
//! `save` and `clear` see only the sign-in and leave the run alone; `load_run`, `save_run` and
//! `forget_run` do the opposite. The file goes when it holds neither.

use std::{
    fs,
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};
use std::sync::Arc;
#[cfg(unix)]
use std::{
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    os::unix::fs::MetadataExt,
};
use zeroize::Zeroizing;

use crate::{
    device_scalar::{validate_hex32, validate_ulid},
    device_transcript::{MachineApprovalFingerprint, PairApprovalFingerprint},
    machine::{Error, Machine},
    new_computer::saved::SavedRun,
    secret_file::{state_json, MAX_STATE_BYTES},
};

pub(crate) fn secret_text<S: serde::Serializer>(
    value: &Zeroizing<String>,
    s: S,
) -> Result<S::Ok, S::Error> {
    s.serialize_str(value)
}

pub(crate) fn stored_secret<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Zeroizing<String>, D::Error> {
    String::deserialize(d).map(Zeroizing::new)
}

// `Debug` is derived over a `Zeroizing` field, which prints as `Zeroizing([REDACTED])`
// on current zeroize versions; the token itself never reaches a log line anyway.
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Pending {
    /// Canonical origin that issued the bearer. Older records have no safe issuer
    /// binding and must be recovered with a proof signed by the enrolling machine key
    /// instead of sending their token.
    #[serde(default)]
    pub service_origin: Option<String>,
    #[serde(skip)]
    pub loaded: Option<Arc<LoadedFile>>,
    /// Windows publication generation; every save assigns a fresh value. Unix
    /// omits this field to preserve its existing serialized state format.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(unix, serde(skip_serializing))]
    pub write_id: Option<String>,
    pub account: String,
    /// The machine key the enrollment will install, which is the local signing key.
    pub device_id: String,
    /// Assigned vault key ID, distinct from the enrollment ID and any Connected Devices ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_machine_key_id: Option<String>,
    pub ed25519_pubkey_hex: String,
    pub approval_fingerprint: String,
    /// The opaque credential; never printed, never passed on a command line.
    #[serde(
        rename = "token",
        serialize_with = "secret_text",
        deserialize_with = "stored_secret"
    )]
    pub enrollment_token: Zeroizing<String>,
    /// Unix milliseconds, from the server when it reports one. A token older than the
    /// documented seven-day lifetime is refreshed before use.
    pub token_expires_at_ms: Option<u64>,
    /// Present when this request also adds the computer's Connected Devices keys: the
    /// approval fingerprint then covers all three keys. Absent for a machine-only
    /// request, which keeps the file format earlier versions wrote.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pair: Option<PairPending>,
}

/// The Connected Devices half of a pending computer-pair request.
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PairPending {
    pub x25519_pubkey_hex: String,
    pub ed25519_pubkey_hex: String,
    /// The exact JSON handed to Connected Devices (`{status, enrollment,
    /// device_enrollment_token}`), kept only until it confirms it saved its half, so a
    /// lost hand-off is retried on the next run. It holds a bearer token.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "optional_secret",
        deserialize_with = "optional_stored_secret"
    )]
    pub handoff: Option<Zeroizing<String>>,
    /// Older journals saved the key ID separately in machine.json.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub vault_collected: bool,
    /// Saved before the account key is asked for. The account can have installed the key
    /// although its answer never came, and then only this request names it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub collect_sent: bool,
    /// Save the collect result and its recovery marker in the same generation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collected_key_id: Option<String>,
    /// If the registration journal survived publication of this record, it must not
    /// be replayed and replace a handoff or collection that already progressed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registration_id: Option<String>,
}

impl PairPending {
    /// Whether the account may have given out this request's account key already.
    pub(crate) fn key_given_out(&self) -> bool {
        self.vault_collected || self.collect_sent || self.collected_key_id.is_some()
    }
}

fn optional_secret<S: serde::Serializer>(
    value: &Option<Zeroizing<String>>,
    s: S,
) -> Result<S::Ok, S::Error> {
    match value {
        Some(value) => s.serialize_some(value.as_str()),
        None => s.serialize_none(),
    }
}

fn optional_stored_secret<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<Zeroizing<String>>, D::Error> {
    Option::<String>::deserialize(d).map(|value| value.map(Zeroizing::new))
}

#[cfg(unix)]
pub struct LoadedFile {
    parent: OwnedFd,
    name: std::ffi::CString,
    _file: fs::File,
    dev: u64,
    ino: u64,
}

#[cfg(windows)]
pub struct LoadedFile {
    parent: crate::secret_file::Parent,
    path: PathBuf,
    write_id: String,
}

impl std::fmt::Debug for Pending {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pending")
            .field("account", &self.account)
            .field("device_id", &self.device_id)
            .field("ed25519_pubkey_hex", &self.ed25519_pubkey_hex)
            .field("approval_fingerprint", &self.approval_fingerprint)
            .field("enrollment_token", &"[REDACTED]")
            .field("token_expires_at_ms", &self.token_expires_at_ms)
            .field(
                "pair",
                &self.pair.as_ref().map(|pair| {
                    (
                        pair.x25519_pubkey_hex.as_str(),
                        pair.ed25519_pubkey_hex.as_str(),
                        pair.handoff.as_ref().map(|_| "[REDACTED]"),
                    )
                }),
            )
            .finish()
    }
}

impl Pending {
    pub fn check_origin(&self, client: &crate::client::AccountClient) -> Result<(), Error> {
        if self.service_origin.as_deref()
            != Some(client.url("/")?.origin().ascii_serialization().as_str())
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }
    pub fn validate(&self) -> Result<(), Error> {
        validate_ulid("account", &self.account).map_err(|_| Error::Invalid)?;
        validate_ulid("device_id", &self.device_id).map_err(|_| Error::Invalid)?;
        validate_hex32("ed25519_pubkey_hex", &self.ed25519_pubkey_hex)
            .map_err(|_| Error::Invalid)?;
        let fingerprint = match &self.pair {
            None => MachineApprovalFingerprint::from_ed25519_hex(&self.ed25519_pubkey_hex)
                .map(|f| f.to_hex()),
            Some(pair) => PairApprovalFingerprint::from_public_keys_hex(
                &self.ed25519_pubkey_hex,
                &pair.x25519_pubkey_hex,
                &pair.ed25519_pubkey_hex,
            )
            .map(|f| f.to_hex()),
        }
        .map_err(|_| Error::Invalid)?;
        let empty_handoff = self
            .pair
            .as_ref()
            .and_then(|pair| pair.handoff.as_ref())
            .is_some_and(|handoff| handoff.is_empty());
        if fingerprint != self.approval_fingerprint
            || self.enrollment_token.is_empty()
            || empty_handoff
        {
            return Err(Error::Invalid);
        }
        if let Some(id) = &self.target_machine_key_id {
            validate_ulid("key_id", id).map_err(|_| Error::Invalid)?;
        }
        if let Some(collected) = self
            .pair
            .as_ref()
            .and_then(|pair| pair.collected_key_id.as_ref())
        {
            validate_ulid("key_id", collected).map_err(|_| Error::Invalid)?;
            if self
                .target_machine_key_id
                .as_ref()
                .is_some_and(|expected| collected != expected)
            {
                return Err(Error::Invalid);
            }
        }
        Ok(())
    }

    pub(crate) fn matches_view(&self, view: &crate::notice::EnrollmentView) -> bool {
        view.validate().is_ok()
            && view.account == self.account
            && view.enrollment_id == self.device_id
            && view.fingerprint == self.approval_fingerprint
            && view.vault_key_hex() == Some(self.ed25519_pubkey_hex.as_str())
            && self
                .target_machine_key_id
                .as_deref()
                .is_none_or(|id| view_machine_key_id(view) == id)
            && match &self.pair {
                None => view.roster == "machine",
                Some(pair) => {
                    view.roster == "pair"
                        && view.device_id == pair.x25519_pubkey_hex
                        && view.ed25519_pubkey_hex == pair.ed25519_pubkey_hex
                }
            }
    }

    /// The account key that the account gave out for this pair, or may have given out if the
    /// answer to the question for it got lost. Only the account service can say whether it works.
    pub(crate) fn key_asked_for(&self) -> Option<&str> {
        let pair = self.pair.as_ref()?;
        pair.collected_key_id.as_deref().or_else(|| {
            self.target_machine_key_id
                .as_deref()
                .filter(|_| pair.collect_sent)
        })
    }

    /// The stored token, replaced by a refreshed one in place.
    pub fn token(&self) -> &str {
        &self.enrollment_token
    }

    pub fn replace_token(&mut self, token: String, expires_at_ms: Option<u64>) {
        self.enrollment_token = Zeroizing::new(token);
        self.token_expires_at_ms = expires_at_ms;
    }

    /// True when the token is close enough to expiry that the next use refreshes it
    /// first: ten percent of the seven-day lifetime, or any age past it.
    pub fn token_nears_expiry(&self, token_lifetime_ms: u64, now_ms: u64) -> bool {
        match self.token_expires_at_ms {
            Some(expires) => now_ms.saturating_add(token_lifetime_ms / 10) >= expires,
            None => false,
        }
    }
}

pub(crate) fn view_machine_key_id(view: &crate::notice::EnrollmentView) -> &str {
    view.machine
        .as_ref()
        .map_or(&view.device_id, |machine| &machine.key_id)
}

/// What the file holds.
#[derive(Default)]
struct Stored {
    pending: Option<Pending>,
    run: Option<SavedRun>,
}

/// The form of the file with a run in it. Without one it is the sign-in alone, as earlier versions
/// wrote it.
#[derive(Serialize)]
struct WithRun<'a> {
    new_computer: &'a SavedRun,
    #[serde(skip_serializing_if = "Option::is_none")]
    sign_in: Option<&'a Pending>,
}

impl Stored {
    /// `None` if there is nothing left to keep.
    fn json(&self) -> Result<Option<Zeroizing<Vec<u8>>>, Error> {
        let json = match (&self.run, &self.pending) {
            (Some(run), sign_in) => state_json(&WithRun {
                new_computer: run,
                sign_in: sign_in.as_ref(),
            }),
            (None, Some(pending)) => state_json(pending),
            (None, None) => return Ok(None),
        };
        json.map(Some).map_err(|_| Error::Invalid)
    }
}

/// The run of a computer that is added with a code, if it was saved.
pub(crate) fn load_run(path: &Path) -> Result<Option<SavedRun>, Error> {
    let Some(bytes) = read_owner_only(path)? else {
        return Ok(None);
    };
    Ok(decode_stored(&bytes)?.run)
}

/// What becomes of a sign-in that waits in the file.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum SignIn {
    Keep,
    Drop,
}

/// Saves the run. Everything in the file changes at once.
pub(crate) fn save_run(path: &Path, run: &SavedRun, sign_in: SignIn) -> Result<(), Error> {
    change(path, |stored| Stored {
        pending: stored.pending.filter(|_| sign_in == SignIn::Keep),
        run: Some(run.clone()),
    })
    .map(|_| ())
}

/// Drops the run. A sign-in that waited beside it is alone in the file again.
pub(crate) fn forget_run(path: &Path) -> Result<(), Error> {
    if load_run(path)?.is_none() {
        return Ok(());
    }
    change(path, |stored| Stored {
        run: None,
        ..stored
    })
    .map(|_| ())
}

pub fn path() -> Result<PathBuf, Error> {
    Ok(crate::machine::state_path()?.with_file_name("enrollment.json"))
}

/// A separate lock lets one login own the state machine while still using the short
/// publication locks for individual enrollment and machine writes.
#[must_use]
pub struct TransitionLock {
    _file: fs::File,
    #[cfg(windows)]
    _parent: crate::secret_file::Parent,
}

impl TransitionLock {
    #[cfg(unix)]
    pub fn acquire(enrollment: &Path) -> Result<Self, Error> {
        let (parent, name) = crate::secret_file::open_parent(
            &enrollment.with_file_name(".enrollment-transition.lock"),
        )?;
        let fd = unsafe {
            libc::openat(
                parent.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDWR
                    | libc::O_CREAT
                    | libc::O_NOFOLLOW
                    | libc::O_NONBLOCK
                    | libc::O_CLOEXEC,
                0o600,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        let file = unsafe { fs::File::from_raw_fd(fd) };
        check_owner(&file)?;
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            let error = std::io::Error::last_os_error();
            return Err(if error.kind() == std::io::ErrorKind::WouldBlock {
                Error::EnrollmentBusy
            } else {
                error.into()
            });
        }
        Ok(Self { _file: file })
    }

    #[cfg(windows)]
    pub fn acquire(enrollment: &Path) -> Result<Self, Error> {
        let path = enrollment.with_file_name(".enrollment-transition.lock");
        let parent = crate::secret_file::Parent::open(&path, true)?;
        let file = crate::secret_file::private_lock(&parent.leaf(&path)?).map_err(|error| {
            if error.raw_os_error() == Some(32) {
                Error::EnrollmentBusy
            } else {
                error.into()
            }
        })?;
        Ok(Self {
            _file: file,
            _parent: parent,
        })
    }
}

/// Reads the stored pending enrollment, or `None` when there is none. A file that is
/// not owner-only, is a symlink, or does not decode is refused, never ignored.
#[cfg(unix)]
pub fn load(path: &Path) -> Result<Option<Pending>, Error> {
    let (parent, name) = match crate::secret_file::open_existing_parent(path) {
        Ok(pair) => pair,
        Err(crate::secret_file::SecretFileError::Io(e))
            if e.kind() == std::io::ErrorKind::NotFound =>
        {
            return Ok(None)
        }
        Err(e) => return Err(e.into()),
    };
    let file = match open_leaf(&parent, &name) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(Error::Io(error)),
    };
    let meta = check_owner(&file)?;
    let Some(mut pending) = read_stored(&file, meta.len())?.pending else {
        return Ok(None);
    };
    pending.validate()?;
    pending.loaded = Some(Arc::new(LoadedFile {
        parent,
        name,
        _file: file,
        dev: meta.dev(),
        ino: meta.ino(),
    }));
    Ok(Some(pending))
}

#[cfg(unix)]
pub(crate) use crate::secret_file::open_leaf;

pub fn save(path: &Path, pending: &Pending) -> Result<(), Error> {
    save_loaded(path, pending).map(|_| ())
}

/// Keep the identity of the file just written, rather than reopening a pathname
/// that another session may already have replaced.
#[cfg(unix)]
pub fn save_loaded(path: &Path, pending: &Pending) -> Result<Pending, Error> {
    pending.validate()?;
    let (parent, name, file) = change(path, |stored| Stored {
        pending: Some(pending.clone()),
        ..stored
    })?
    .ok_or(Error::Invalid)?;
    let meta = file.metadata()?;
    let mut saved = pending.clone();
    saved.loaded = Some(Arc::new(LoadedFile {
        parent,
        name,
        _file: file,
        dev: meta.dev(),
        ino: meta.ino(),
    }));
    Ok(saved)
}

/// Replaces what the file holds, while no other program can change it. A file that can't be read
/// counts as empty, so that it doesn't stop every later sign-in.
#[cfg(unix)]
fn change(
    path: &Path,
    change: impl FnOnce(Stored) -> Stored,
) -> Result<Option<(OwnedFd, std::ffi::CString, fs::File)>, Error> {
    let (parent, name) = crate::secret_file::open_parent(path)?;
    crate::secret_file::lock_parent(&parent)?;
    let stored = open_leaf(&parent, &name)
        .map_err(Error::Io)
        .and_then(|file| {
            let size = check_owner(&file)?.len();
            read_stored(&file, size)
        })
        .unwrap_or_default();
    let Some(body) = change(stored).json()? else {
        match crate::secret_file::unlink_entry(&parent, &name) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                return Err(error.into());
            }
            _ => return Ok(None),
        }
    };
    let file = crate::secret_file::replace_locked(&parent, &name, &body)?;
    crate::secret_file::unlock_parent(&parent)?;
    Ok(Some((parent, name, file)))
}

/// The same on Windows.
#[cfg(windows)]
fn change(
    path: &Path,
    change: impl FnOnce(Stored) -> Stored,
) -> Result<Option<(crate::secret_file::Parent, PathBuf)>, Error> {
    let parent = crate::secret_file::Parent::open(path, true)?;
    let leaf = parent.leaf(path)?;
    let lock = parent.lock()?;
    let stored = crate::secret_file::open_checked(&leaf)
        .map_err(Error::Io)
        .and_then(|file| read_stored(&file, file.metadata()?.len()))
        .unwrap_or_default();
    let Some(body) = change(stored).json()? else {
        match fs::remove_file(&leaf) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                return Err(error.into());
            }
            _ => return Ok(None),
        }
    };
    crate::secret_file::replace_locked(&parent, &leaf, &body)?;
    drop(lock);
    Ok(Some((parent, leaf)))
}

/// Removes only the file loaded by this session. The retained directory prevents
/// ancestor replacement from redirecting cleanup; the writer's directory lock keeps
/// a successor from being installed between the identity check and unlink.
#[cfg(unix)]
pub fn clear(_path: &Path, expected: &Pending) -> Result<(), Error> {
    let loaded = expected.loaded.as_ref().ok_or(Error::Invalid)?;
    let fd = unsafe {
        libc::openat(
            loaded.parent.as_raw_fd(),
            c".".as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let parent = unsafe { OwnedFd::from_raw_fd(fd) };
    crate::secret_file::lock_parent(&parent)?;
    let file = match open_leaf(&parent, &loaded.name) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    let meta = file.metadata()?;
    if meta.dev() != loaded.dev || meta.ino() != loaded.ino {
        return Ok(());
    }
    let stored = read_stored(&file, meta.len())?;
    let Some(current) = &stored.pending else {
        return Ok(());
    };
    if current.account != expected.account
        || current.device_id != expected.device_id
        || current.ed25519_pubkey_hex != expected.ed25519_pubkey_hex
        || current.approval_fingerprint != expected.approval_fingerprint
        || current.service_origin != expected.service_origin
        || current.token() != expected.token()
    {
        return Ok(());
    }
    let left = Stored {
        pending: None,
        ..stored
    };
    match left.json()? {
        Some(body) => {
            crate::secret_file::replace_locked(&parent, &loaded.name, &body)?;
        }
        None => crate::secret_file::unlink_entry(&parent, &loaded.name)?,
    }
    Ok(())
}

#[cfg(windows)]
pub fn load(path: &Path) -> Result<Option<Pending>, Error> {
    let result = (|| {
        let parent = crate::secret_file::Parent::open(path, false)?;
        let _lock = parent.lock()?;
        let path = parent.leaf(path)?;
        let file = crate::secret_file::open_checked(&path)?;
        let Some(mut pending) = read_stored(&file, file.metadata()?.len())?.pending else {
            return Ok(None);
        };
        pending.validate()?;
        let write_id = pending
            .write_id
            .as_ref()
            .filter(|id| {
                id.len() == 32
                    && id
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            })
            .ok_or(Error::Invalid)?
            .clone();
        drop(file);
        pending.loaded = Some(Arc::new(LoadedFile {
            parent,
            path,
            write_id,
        }));
        Ok(Some(pending))
    })();
    match result {
        Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(Error::State(crate::secret_file::SecretFileError::Io(e)))
            if e.kind() == std::io::ErrorKind::NotFound =>
        {
            Ok(None)
        }
        other => other,
    }
}

#[cfg(windows)]
pub fn save_loaded(path: &Path, pending: &Pending) -> Result<Pending, Error> {
    use rand_core::{OsRng, RngCore};
    pending.validate()?;
    let mut random = [0_u8; 16];
    OsRng.fill_bytes(&mut random);
    let write_id: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
    let mut saved = pending.clone();
    saved.write_id = Some(write_id.clone());
    let (parent, path) = change(path, |stored| Stored {
        pending: Some(saved.clone()),
        ..stored
    })?
    .ok_or(Error::Invalid)?;
    saved.loaded = Some(Arc::new(LoadedFile {
        parent,
        path,
        write_id,
    }));
    Ok(saved)
}

/// The parent pins prevent ancestor redirection. Under the publication lock, removal
/// requires the loaded write generation, account, device id, public key, fingerprint,
/// service origin and token to match. A byte-for-byte
/// external restore retains the generation and denotes the same pending enrollment;
/// every CLI save, even of identical content, creates a new generation.
#[cfg(windows)]
pub fn clear(_path: &Path, expected: &Pending) -> Result<(), Error> {
    let loaded = expected.loaded.as_ref().ok_or(Error::Invalid)?;
    let _lock = loaded.parent.lock()?;
    let file = match crate::secret_file::open_checked(&loaded.path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    let stored = read_stored(&file, file.metadata()?.len())?;
    drop(file);
    let Some(current) = &stored.pending else {
        return Ok(());
    };
    if current.write_id.as_deref() == Some(loaded.write_id.as_str())
        && current.account == expected.account
        && current.device_id == expected.device_id
        && current.ed25519_pubkey_hex == expected.ed25519_pubkey_hex
        && current.approval_fingerprint == expected.approval_fingerprint
        && current.service_origin == expected.service_origin
        && current.token() == expected.token()
    {
        let left = Stored {
            pending: None,
            ..stored
        };
        match left.json()? {
            Some(body) => {
                crate::secret_file::replace_locked(&loaded.parent, &loaded.path, &body)?;
            }
            None => fs::remove_file(&loaded.path)?,
        }
    }
    Ok(())
}

/// A computer-pair registration sent but not yet answered, kept owner-only so a lost
/// reply is recovered by resending the same bytes: the server answers a byte-identical
/// retry for 24 hours after it commits, and refuses any other body for that challenge.
/// It is written before the request goes out and removed once the reply is stored.
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PairRegistration {
    pub write_id: String,
    pub saved_at_ms: u64,
    /// Canonical origin of the rendezvous service the body goes to.
    pub rendezvous_origin: String,
    pub service_origin: String,
    pub account: String,
    pub challenge_id: String,
    /// This computer's vault key and the two Connected Devices keys the body proves.
    pub machine_ed25519_pubkey_hex: String,
    pub x25519_pubkey_hex: String,
    pub ed25519_pubkey_hex: String,
    /// The exact request body. It carries the single-use sign-in authorization and the
    /// three proofs, so it is never printed.
    #[serde(serialize_with = "secret_text", deserialize_with = "stored_secret")]
    pub body: Zeroizing<String>,
}

impl std::fmt::Debug for PairRegistration {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PairRegistration")
            .field("saved_at_ms", &self.saved_at_ms)
            .field("rendezvous_origin", &self.rendezvous_origin)
            .field("account", &self.account)
            .field("challenge_id", &self.challenge_id)
            .field("body", &"[REDACTED]")
            .finish()
    }
}

/// How long the server answers a byte-identical retry after it commits.
pub const PAIR_RETRY_WINDOW_MS: u64 = 24 * 60 * 60 * 1000;

impl PairRegistration {
    /// How long ago the request was made, or `None` if the clock was set back since.
    pub(crate) fn age_ms(&self) -> Option<u64> {
        crate::machine::now_ms().checked_sub(self.saved_at_ms)
    }

    /// Whether the server can't be expected to answer a retry any more. A clock that was set
    /// back is no proof of that, so such a request is sent again and the server decides.
    pub fn is_too_late(&self) -> bool {
        self.age_ms().is_some_and(|age| age >= PAIR_RETRY_WINDOW_MS)
    }

    /// Whether the server surely still knows a request that it accepted, so that its refusal of
    /// a repeat proves that it accepted none. The time counts when the refusal is read, because
    /// the 24 hours can end while the repeat is on its way.
    pub(crate) fn repeat_is_recognized(&self) -> bool {
        self.age_ms().is_some_and(|age| age < PAIR_RETRY_WINDOW_MS)
    }
}

pub fn registration_path() -> Result<PathBuf, Error> {
    Ok(crate::machine::state_path()?.with_file_name("pair-registration.json"))
}

pub fn save_registration(
    path: &Path,
    mut registration: PairRegistration,
) -> Result<PairRegistration, Error> {
    registration.write_id = crate::machine::request_id();
    let body = state_json(&registration).map_err(|_| Error::Invalid)?;
    crate::secret_file::write_secret_atomic(path, &body)?;
    Ok(registration)
}

/// Reads the unanswered registration, or `None` when there is none. Like the pending
/// enrollment, a file that is not owner-only or does not decode is refused.
pub fn load_registration(path: &Path) -> Result<Option<PairRegistration>, Error> {
    let Some(bytes) = read_owner_only(path)? else {
        return Ok(None);
    };
    decode_registration(&bytes).map(Some)
}

fn decode_registration(bytes: &[u8]) -> Result<PairRegistration, Error> {
    let registration: PairRegistration =
        serde_json::from_slice(bytes).map_err(|_| Error::Invalid)?;
    validate_ulid("write_id", &registration.write_id).map_err(|_| Error::Invalid)?;
    validate_ulid("account", &registration.account).map_err(|_| Error::Invalid)?;
    validate_ulid("challenge_id", &registration.challenge_id).map_err(|_| Error::Invalid)?;
    if registration.body.is_empty() {
        return Err(Error::Invalid);
    }
    Ok(registration)
}

#[cfg(unix)]
pub fn clear_registration(path: &Path, expected: &PairRegistration) -> Result<(), Error> {
    let (parent, name) = crate::secret_file::open_existing_parent(path)?;
    crate::secret_file::lock_parent(&parent)?;
    let file = match open_leaf(&parent, &name) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    check_owner(&file)?;
    if same_registration(&file, expected)?
        && unsafe { libc::unlinkat(parent.as_raw_fd(), name.as_ptr(), 0) } != 0
    {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

#[cfg(windows)]
pub fn clear_registration(path: &Path, expected: &PairRegistration) -> Result<(), Error> {
    let parent = crate::secret_file::Parent::open(path, false)?;
    let _lock = parent.lock()?;
    let path = parent.leaf(path)?;
    let file = match crate::secret_file::open_checked(&path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    let matches = same_registration(&file, expected)?;
    drop(file);
    if matches {
        fs::remove_file(path)?;
    }
    Ok(())
}

fn same_registration(file: &fs::File, expected: &PairRegistration) -> Result<bool, Error> {
    let current = decode_registration(&read_bounded(file, file.metadata()?.len())?)?;
    Ok(current.write_id == expected.write_id
        && current.account == expected.account
        && current.challenge_id == expected.challenge_id
        && current.rendezvous_origin == expected.rendezvous_origin
        && current.service_origin == expected.service_origin
        && current.body == expected.body)
}

#[cfg(unix)]
fn read_owner_only(path: &Path) -> Result<Option<Zeroizing<Vec<u8>>>, Error> {
    let (parent, name) = match crate::secret_file::open_existing_parent(path) {
        Ok(pair) => pair,
        Err(crate::secret_file::SecretFileError::Io(e))
            if e.kind() == std::io::ErrorKind::NotFound =>
        {
            return Ok(None)
        }
        Err(e) => return Err(e.into()),
    };
    let file = match open_leaf(&parent, &name) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(Error::Io(error)),
    };
    check_owner(&file)?;
    read_bounded(&file, file.metadata()?.len()).map(Some)
}

/// Refuses a file that isn't owner-only, and gives back the metadata it was checked by.
#[cfg(unix)]
fn check_owner(file: &fs::File) -> Result<fs::Metadata, Error> {
    let meta = file.metadata()?;
    if !meta.is_file() || meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o077 != 0 {
        return Err(Error::Invalid);
    }
    Ok(meta)
}

/// Reads a whole saved file at once. `size` is the size the file reports: a buffer made for
/// it never grows, so no part of a token stays behind in memory that was given back.
fn read_bounded(file: impl std::io::Read, size: u64) -> Result<Zeroizing<Vec<u8>>, Error> {
    let limit = MAX_STATE_BYTES as u64;
    let mut bytes = Zeroizing::new(Vec::with_capacity(size.min(limit) as usize + 1));
    std::io::Read::read_to_end(&mut std::io::Read::take(file, limit + 1), &mut bytes)?;
    if bytes.len() > MAX_STATE_BYTES {
        return Err(Error::Invalid);
    }
    Ok(bytes)
}

fn read_stored(file: impl std::io::Read, size: u64) -> Result<Stored, Error> {
    decode_stored(&read_bounded(file, size)?)
}

fn decode_stored(bytes: &[u8]) -> Result<Stored, Error> {
    #[derive(Deserialize)]
    struct Form {
        new_computer: Option<serde::de::IgnoredAny>,
    }
    #[derive(Deserialize)]
    struct WithRun {
        new_computer: SavedRun,
        #[serde(default)]
        sign_in: Option<Pending>,
    }
    let form: Form = serde_json::from_slice(bytes).map_err(|_| Error::Invalid)?;
    if form.new_computer.is_none() {
        let pending = serde_json::from_slice(bytes).map_err(|_| Error::Invalid)?;
        return Ok(Stored {
            pending: Some(pending),
            run: None,
        });
    }
    let both: WithRun = serde_json::from_slice(bytes).map_err(|_| Error::Invalid)?;
    both.new_computer.validate()?;
    Ok(Stored {
        pending: both.sign_in,
        run: Some(both.new_computer),
    })
}

#[cfg(windows)]
fn read_owner_only(path: &Path) -> Result<Option<Zeroizing<Vec<u8>>>, Error> {
    let result = (|| {
        let parent = crate::secret_file::Parent::open(path, false)?;
        let _lock = parent.lock()?;
        let path = parent.leaf(path)?;
        let file = crate::secret_file::open_checked(&path)?;
        read_bounded(&file, file.metadata()?.len()).map(Some)
    })();
    match result {
        Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(Error::State(crate::secret_file::SecretFileError::Io(e)))
            if e.kind() == std::io::ErrorKind::NotFound =>
        {
            Ok(None)
        }
        other => other,
    }
}

/// The stored enrollment belongs to the machine key this computer signs with. A token
/// for another key is stale and must not be collected with this key.
pub fn belongs_to(pending: &Pending, machine: &Machine) -> bool {
    pending.account == machine.account
        && pending.ed25519_pubkey_hex == machine.public_key_hex
        && machine.key_id.as_deref().is_none_or(|id| {
            id == pending
                .target_machine_key_id
                .as_deref()
                .unwrap_or(&pending.device_id)
        })
}

/// The same for a pair request without an answer: it was sent for this account and this account
/// key.
pub fn registration_belongs_to(
    saved: &PairRegistration,
    account: &str,
    public_key_hex: &str,
) -> bool {
    saved.account == account && saved.machine_ed25519_pubkey_hex == public_key_hex
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pending() -> Pending {
        let public = "ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c";
        Pending {
            service_origin: Some("https://account.cortexkit.io".into()),
            loaded: None,
            write_id: None,
            target_machine_key_id: None,
            account: "01ARZ3NDEKTSV4RRFFQ69G5FAV".into(),
            device_id: "01ARZ3NDEKTSV4RRFFQ69G5FAY".into(),
            ed25519_pubkey_hex: public.into(),
            approval_fingerprint: MachineApprovalFingerprint::from_ed25519_hex(public)
                .unwrap()
                .to_hex(),
            enrollment_token: Zeroizing::new("opaque-enrollment-token".into()),
            token_expires_at_ms: Some(2_000_000_000_000),
            pair: None,
        }
    }

    fn dir() -> tempfile::TempDir {
        crate::test_support::private_tempdir_in(&std::env::temp_dir().canonicalize().unwrap())
    }

    #[test]
    fn the_token_never_appears_in_debug_output() {
        let text = format!("{:?}", pending());
        assert!(!text.contains("opaque-enrollment-token"), "{text}");
    }

    #[test]
    fn saved_state_is_owner_only_and_cleared_on_collect() {
        let dir = dir();
        let path = dir.path().join("state/cortexkit/account/enrollment.json");
        save(&path, &pending()).unwrap();
        let loaded = load(&path).unwrap().unwrap();
        assert_eq!(loaded.token(), "opaque-enrollment-token");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        #[cfg(windows)]
        subc_os::windows_acl::test_support::assert_owner_only(&path, false, true);
        clear(&path, &loaded).unwrap();
        assert!(load(&path).unwrap().is_none());
        clear(&path, &loaded).unwrap();
    }

    #[test]
    fn a_fingerprint_that_does_not_match_the_key_is_refused() {
        let mut value = pending();
        value.approval_fingerprint = "ab".repeat(32);
        assert!(value.validate().is_err());
    }

    #[test]
    fn a_pair_request_is_checked_against_its_three_key_fingerprint() {
        let ed = |seed: u8| {
            crate::machine::hex(
                ed25519_dalek::SigningKey::from_bytes(&[seed; 32])
                    .verifying_key()
                    .as_bytes(),
            )
        };
        let x25519 = crate::machine::hex(
            ed25519_dalek::SigningKey::from_bytes(&[9; 32])
                .verifying_key()
                .to_montgomery()
                .as_bytes(),
        );
        let mut value = pending();
        value.pair = Some(PairPending {
            x25519_pubkey_hex: x25519.clone(),
            ed25519_pubkey_hex: ed(8),
            handoff: Some(Zeroizing::new("{\"device_enrollment_token\":\"t\"}".into())),
            vault_collected: false,
            collect_sent: false,
            collected_key_id: None,
            registration_id: None,
        });
        // The machine-only fingerprint no longer describes the request.
        assert!(value.validate().is_err());
        value.approval_fingerprint = PairApprovalFingerprint::from_public_keys_hex(
            &value.ed25519_pubkey_hex,
            &x25519,
            &ed(8),
        )
        .unwrap()
        .to_hex();
        value.validate().unwrap();
        let text = format!("{value:?}");
        assert!(!text.contains("device_enrollment_token"), "{text}");

        let dir = dir();
        let path = dir.path().join("enrollment.json");
        save(&path, &value).unwrap();
        let loaded = load(&path).unwrap().unwrap();
        assert_eq!(
            loaded.pair.unwrap().handoff.unwrap().as_str(),
            "{\"device_enrollment_token\":\"t\"}"
        );
    }

    /// Two opaque values of 4 KiB each, one of them escaped inside the handed-over JSON.
    fn large_pair() -> Pending {
        let ed = |seed: u8| ed25519_dalek::SigningKey::from_bytes(&[seed; 32]).verifying_key();
        let x25519 = crate::machine::hex(ed(9).to_montgomery().as_bytes());
        let ed25519 = crate::machine::hex(ed(8).as_bytes());
        let mut value = pending();
        value.approval_fingerprint = PairApprovalFingerprint::from_public_keys_hex(
            &value.ed25519_pubkey_hex,
            &x25519,
            &ed25519,
        )
        .unwrap()
        .to_hex();
        value.enrollment_token = Zeroizing::new("m".repeat(4096));
        let handoff = serde_json::json!({"device_enrollment_token": "d".repeat(4096)});
        value.pair = Some(PairPending {
            x25519_pubkey_hex: x25519,
            ed25519_pubkey_hex: ed25519,
            handoff: Some(Zeroizing::new(handoff.to_string())),
            vault_collected: false,
            collect_sent: false,
            collected_key_id: None,
            registration_id: None,
        });
        value
    }

    #[test]
    fn whatever_was_saved_can_be_read_and_a_larger_request_replaces_nothing() {
        let dir = dir();
        let path = dir.path().join("enrollment.json");
        let mut value = large_pair();
        save(&path, &value).unwrap();
        let loaded = load(&path).unwrap().unwrap();
        assert_eq!(loaded.token(), value.token());
        assert_eq!(
            loaded.pair.unwrap().handoff.unwrap(),
            *value.pair.as_ref().unwrap().handoff.as_ref().unwrap()
        );

        let room = MAX_STATE_BYTES - fs::metadata(&path).unwrap().len() as usize;
        value.enrollment_token = Zeroizing::new("m".repeat(4096 + room));
        save(&path, &value).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().len(), MAX_STATE_BYTES as u64);
        let loaded = load(&path).unwrap().unwrap();
        let largest = fs::read(&path).unwrap();

        value.enrollment_token = Zeroizing::new("m".repeat(4096 + room + 1));
        assert!(matches!(save(&path, &value), Err(Error::Invalid)));
        assert_eq!(fs::read(&path).unwrap(), largest);
        clear(&path, &loaded).unwrap();
        assert!(!path.exists());
    }

    #[test]
    fn a_registration_past_the_limit_replaces_nothing() {
        let dir = dir();
        let path = dir.path().join("pair-registration.json");
        let registration = |size: usize| PairRegistration {
            write_id: String::new(),
            saved_at_ms: 1,
            rendezvous_origin: "https://rdv.cortexkit.io".into(),
            service_origin: "https://account.cortexkit.io".into(),
            account: "01ARZ3NDEKTSV4RRFFQ69G5FAV".into(),
            challenge_id: "01ARZ3NDEKTSV4RRFFQ69G5FAY".into(),
            machine_ed25519_pubkey_hex: "00".repeat(32),
            x25519_pubkey_hex: "00".repeat(32),
            ed25519_pubkey_hex: "00".repeat(32),
            body: Zeroizing::new("b".repeat(size)),
        };
        save_registration(&path, registration(8192)).unwrap();
        let room = MAX_STATE_BYTES - fs::metadata(&path).unwrap().len() as usize;
        let saved = save_registration(&path, registration(8192 + room)).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().len(), MAX_STATE_BYTES as u64);
        assert!(save_registration(&path, registration(8192 + room + 1)).is_err());
        let loaded = load_registration(&path).unwrap().unwrap();
        assert_eq!(loaded.write_id, saved.write_id);
        clear_registration(&path, &saved).unwrap();
        assert!(!path.exists());
    }

    #[test]
    fn a_saved_request_is_read_in_a_few_large_steps() {
        struct Counting<'a>(&'a [u8], &'a std::cell::Cell<usize>);
        impl std::io::Read for Counting<'_> {
            fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
                self.1.set(self.1.get() + 1);
                std::io::Read::read(&mut self.0, buffer)
            }
        }
        let bytes = serde_json::to_vec(&large_pair()).unwrap();
        let reads = std::cell::Cell::new(0);
        read_stored(Counting(&bytes, &reads), bytes.len() as u64).unwrap();
        // The standard library reads the content in pieces of at least 8 KiB.
        assert!(reads.get() <= 4, "{} reads", reads.get());
        let padded = [bytes.as_slice(), &vec![b' '; MAX_STATE_BYTES]].concat();
        assert!(read_stored(padded.as_slice(), 1).is_err());
        let trailing = [bytes.as_slice(), b"{}"].concat();
        assert!(read_stored(trailing.as_slice(), trailing.len() as u64).is_err());
    }

    #[test]
    fn a_machine_only_request_keeps_the_earlier_file_format() {
        let serialized = serde_json::to_value(pending()).unwrap();
        assert!(serialized.get("pair").is_none());
    }

    #[test]
    fn an_expired_token_is_refreshed_before_use() {
        let value = pending();
        let lifetime = 7 * 24 * 60 * 60 * 1000;
        assert!(!value.token_nears_expiry(lifetime, 1_900_000_000_000));
        assert!(value.token_nears_expiry(lifetime, 2_000_000_000_000 - 1000));
    }

    #[test]
    fn cleanup_preserves_a_successor_even_when_its_contents_match() {
        let dir = dir();
        let path = dir.path().join("enrollment.json");
        let old = save_loaded(&path, &pending()).unwrap();
        save(&path, &pending()).unwrap();
        clear(&path, &old).unwrap();
        assert!(load(&path).unwrap().is_some());
    }

    #[cfg(windows)]
    #[test]
    fn every_save_changes_the_write_generation_and_load_requires_valid_hex() {
        let dir = dir();
        let path = dir.path().join("enrollment.json");
        let first = save_loaded(&path, &pending()).unwrap();
        let second = save_loaded(&path, &first).unwrap();
        assert_ne!(first.write_id, second.write_id);
        assert_eq!(load(&path).unwrap().unwrap().write_id, second.write_id);
        let mut invalid = pending();
        invalid.write_id = Some("not-a-128-bit-lowercase-hex-id".into());
        crate::secret_file::write_secret_atomic(&path, &serde_json::to_vec(&invalid).unwrap())
            .unwrap();
        assert!(load(&path).is_err());
        invalid.write_id = None;
        crate::secret_file::write_secret_atomic(&path, &serde_json::to_vec(&invalid).unwrap())
            .unwrap();
        assert!(load(&path).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn unix_serialization_omits_the_windows_write_generation() {
        let mut value = pending();
        value.write_id = Some("a".repeat(32));
        let serialized = serde_json::to_value(value).unwrap();
        assert!(serialized.get("write_id").is_none());
    }

    #[cfg(windows)]
    #[test]
    fn cleanup_pins_the_loaded_ancestors_against_replacement() {
        let dir = dir();
        let slot = dir.path().join("slot");
        let path = slot.join("nested/enrollment.json");
        let loaded = save_loaded(&path, &pending()).unwrap();
        assert!(fs::rename(&slot, dir.path().join("moved")).is_err());
        clear(&path, &loaded).unwrap();
        assert!(!path.exists());
        drop(loaded);
        fs::rename(slot, dir.path().join("moved")).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn refuses_a_pending_token_with_broad_acl_before_reading_it() {
        let dir = dir();
        let path = dir.path().join("enrollment.json");
        save(&path, &pending()).unwrap();
        subc_os::windows_acl::test_support::apply_sddl(&path, "D:P(A;;FA;;;WD)", false).unwrap();
        assert!(load(&path).is_err());
        assert!(fs::read_to_string(path)
            .unwrap()
            .contains("opaque-enrollment-token"));
    }

    #[cfg(unix)]
    #[test]
    fn cleanup_uses_the_loaded_parent_after_ancestor_replacement() {
        use std::os::unix::fs::symlink;
        let dir = dir();
        let slot = dir.path().join("slot");
        let path = slot.join("cortexkit/account/enrollment.json");
        save(&path, &pending()).unwrap();
        let old = load(&path).unwrap().unwrap();
        let private = dir.path().join("private");
        let sentinel = private.join("cortexkit/account/enrollment.json");
        save(&sentinel, &pending()).unwrap();
        fs::rename(&slot, dir.path().join("slot.saved")).unwrap();
        symlink(&private, &slot).unwrap();
        clear(&path, &old).unwrap();
        assert!(sentinel.exists());
        assert!(!dir
            .path()
            .join("slot.saved/cortexkit/account/enrollment.json")
            .exists());
        assert!(
            load(&path).is_err(),
            "reads must refuse symlink ancestors too"
        );
    }
}
