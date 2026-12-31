//! Windows custody: private creation, pinned ancestors, and serialized publication.
use super::{check_names_file, different_folders, SecretFileError};
use rand_core::{OsRng, RngCore};
use same_file::Handle;
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    os::windows::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Component, Path, PathBuf, Prefix},
};
use subc_os::windows_acl;
use windows_sys::Win32::{
    Storage::FileSystem::GetDriveTypeW,
    System::WindowsProgramming::{DRIVE_NO_ROOT_DIR, DRIVE_REMOTE, DRIVE_UNKNOWN},
};

// Win32 flags are used only through std's safe OpenOptionsExt API.
const OPEN_REPARSE_POINT: u32 = 0x0020_0000;
const BACKUP_SEMANTICS: u32 = 0x0200_0000;
const REPARSE_POINT: u32 = 0x400;
const SHARE_READ_WRITE: u32 = 3;

/// Retaining every ancestor without delete sharing prevents a pathname from being
/// redirected while a write, read, or enrollment cleanup uses it.
pub(crate) struct Parent {
    path: PathBuf,
    _ancestors: Vec<File>,
}

fn local_absolute(path: &Path) -> Result<PathBuf, SecretFileError> {
    for component in path.components() {
        match component {
            Component::ParentDir => return Err(SecretFileError::UnsafeParent),
            Component::Prefix(prefix)
                if matches!(prefix.kind(), Prefix::UNC(..) | Prefix::VerbatimUNC(..)) =>
            {
                return Err(SecretFileError::NonLocalVolume { path: path.into() });
            }
            Component::Prefix(prefix)
                if matches!(prefix.kind(), Prefix::DeviceNS(_) | Prefix::Verbatim(_))
                    || !path.is_absolute() =>
            {
                return Err(SecretFileError::UnsafeParent);
            }
            Component::Normal(name) => {
                let units: Vec<u16> = name.encode_wide().collect();
                // Alternate streams and DOS normalization must not let std's
                // open and the verbatim-path ACL creator name different files.
                let stem = name
                    .to_string_lossy()
                    .split('.')
                    .next()
                    .unwrap_or("")
                    .to_ascii_uppercase();
                if units.iter().any(|u| matches!(*u, 0 | 58))
                    || units.last().is_some_and(|u| matches!(*u, 32 | 46))
                    || matches!(
                        stem.as_str(),
                        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
                    )
                    || (stem.len() == 4
                        && (stem.starts_with("COM") || stem.starts_with("LPT"))
                        && stem.as_bytes()[3].is_ascii_digit())
                {
                    return Err(SecretFileError::UnsafeParent);
                }
            }
            _ => {}
        }
    }
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    // Check the resolved drive even for relative paths or verbatim drive prefixes.
    let letter = match absolute.components().next() {
        Some(Component::Prefix(prefix)) => match prefix.kind() {
            Prefix::Disk(letter) | Prefix::VerbatimDisk(letter) => letter,
            _ => return Err(SecretFileError::NonLocalVolume { path: path.into() }),
        },
        _ => return Err(SecretFileError::UnsafeParent),
    };
    let root = [u16::from(letter), u16::from(b':'), u16::from(b'\\'), 0];
    // SAFETY: root is a NUL-terminated UTF-16 drive root and lives through the call.
    let kind = unsafe { GetDriveTypeW(root.as_ptr()) };
    if matches!(kind, DRIVE_REMOTE | DRIVE_NO_ROOT_DIR | DRIVE_UNKNOWN) {
        return Err(SecretFileError::NonLocalVolume { path: path.into() });
    }
    Ok(absolute)
}

impl Parent {
    pub(crate) fn open(path: &Path, create: bool) -> Result<Self, SecretFileError> {
        Self::open_local(&local_absolute(path)?, create)
    }

    fn open_local(absolute: &Path, create: bool) -> Result<Self, SecretFileError> {
        check_names_file(absolute)?;
        absolute.file_name().ok_or(SecretFileError::MissingParent)?;
        let parent = absolute.parent().ok_or(SecretFileError::MissingParent)?;
        let mut current = PathBuf::new();
        let mut ancestors = Vec::new();
        for component in parent.components() {
            current.push(component);
            // A drive prefix alone is not a directory until its root separator.
            if matches!(component, Component::Prefix(_) | Component::CurDir) {
                continue;
            }
            let mut opened = open_directory(&current);
            if create
                && opened
                    .as_ref()
                    .is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
            {
                windows_acl::create_private_dir(&current)?;
                opened = open_directory(&current);
            }
            ancestors.push(opened?);
        }
        // Missing directories were created private above. An existing directory
        // may be tightened only when it is the default account state directory;
        // a user-chosen output directory must keep its original access controls.
        if create
            && is_default_state_directory(ancestors.last().ok_or(SecretFileError::MissingParent)?)?
        {
            windows_acl::create_private_dir(parent)?;
        }
        windows_acl::verify_private_dir(parent).map_err(|_| {
            SecretFileError::UnsafeWindowsParent {
                path: parent.to_path_buf(),
            }
        })?;
        Ok(Self {
            path: parent.to_path_buf(),
            _ancestors: ancestors,
        })
    }

    pub(crate) fn leaf(&self, path: &Path) -> Result<PathBuf, SecretFileError> {
        Ok(self
            .path
            .join(path.file_name().ok_or(SecretFileError::MissingParent)?))
    }

    pub(crate) fn lock(&self) -> io::Result<File> {
        use std::time::{Duration, Instant};

        let wait = Duration::from_secs(2);
        let started = Instant::now();
        loop {
            match self.try_lock() {
                // Sharing violations mean a cooperating writer holds the lock.
                Err(e) if e.raw_os_error() == Some(32) => {
                    let left = wait.saturating_sub(started.elapsed());
                    if left.is_zero() {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "waiting for the account file lock timed out",
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(10).min(left));
                }
                result => return result,
            }
        }
    }

    pub(crate) fn try_lock(&self) -> io::Result<File> {
        private_lock(&self.path.join(".ck-account-write.lock"))
    }
}

fn is_default_state_directory(directory: &File) -> io::Result<bool> {
    let Ok(state_file) = super::default_jwt_path() else {
        return Ok(false);
    };
    let Ok(state_file) = local_absolute(&state_file) else {
        return Ok(false);
    };
    let Some(state_dir) = state_file.parent() else {
        return Ok(false);
    };
    let mut current = PathBuf::new();
    let mut ancestors = Vec::new();
    // Verify and pin the default path too: a junction in its ancestry must not
    // authorize tightening an unrelated directory that it redirects to.
    for component in state_dir.components() {
        current.push(component);
        if matches!(component, Component::Prefix(_) | Component::CurDir) {
            continue;
        }
        match open_directory(&current) {
            Ok(file) => ancestors.push(file),
            Err(_) => return Ok(false),
        }
    }
    let Some(state) = ancestors.pop() else {
        return Ok(false);
    };
    Ok(Handle::from_file(directory.try_clone()?)? == Handle::from_file(state)?)
}

pub(crate) fn private_lock(path: &Path) -> io::Result<File> {
    match windows_acl::create_private_file(path) {
        Ok(file) => drop(file),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    // The lock entry is persistent: deleting it would let two processes lock
    // different files. No delete sharing also pins its identity until release.
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(0)
        .custom_flags(OPEN_REPARSE_POINT)
        .open(path)?;
    windows_acl::verify_owner_only(&file)?;
    Ok(file)
}

fn open_directory(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .share_mode(SHARE_READ_WRITE)
        .custom_flags(BACKUP_SEMANTICS | OPEN_REPARSE_POINT)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_dir() || meta.file_attributes() & REPARSE_POINT != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "unsafe directory ancestor",
        ));
    }
    Ok(file)
}

/// Open the final entry itself, not the target of a reparse point, then verify
/// the handle before any bytes are read. Existing files are never repaired.
pub(crate) fn open_checked(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(OPEN_REPARSE_POINT)
        .open(path)?;
    windows_acl::verify_owner_only(&file)?;
    Ok(file)
}

fn refuse_destination(path: &Path) -> Result<(), SecretFileError> {
    match open_checked(path) {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(SecretFileError::UnsafeDestination),
    }
}

/// Checks the output before asking someone to sign in. The save must check it again.
pub fn check_secret_output(path: &Path) -> Result<(), SecretFileError> {
    let parent = Parent::open(path, true)?;
    refuse_destination(&parent.leaf(path)?)
}

pub fn write_secret_atomic(path: &Path, secret: &[u8]) -> Result<(), SecretFileError> {
    let parent = Parent::open(path, true)?;
    let destination = parent.leaf(path)?;
    let _lock = parent.lock()?;
    replace_locked(&parent, &destination, secret)
}

/// Replaces a file in a folder that the caller has locked, so that the caller can read the old
/// content first and nobody changes it in between.
pub(crate) fn replace_locked(
    parent: &Parent,
    destination: &Path,
    secret: &[u8],
) -> Result<(), SecretFileError> {
    refuse_destination(destination)?;
    let staged = StagedEntry::write(&parent.path, secret)?;
    windows_acl::verify_private_dir(&parent.path)?;
    refuse_destination(destination)?;
    staged.install(destination)?;
    Ok(())
}

struct StagedEntry(PathBuf);

impl StagedEntry {
    fn write(parent: &Path, secret: &[u8]) -> io::Result<Self> {
        let path = temporary_path(parent);
        let mut file = windows_acl::create_private_file(&path)?;
        let entry = Self(path);
        file.write_all(secret)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        Ok(entry)
    }

    fn backup(parent: &Path, source: &Path) -> io::Result<Self> {
        let path = temporary_path(parent);
        fs::hard_link(source, &path)?;
        Ok(Self(path))
    }

    fn install(self, destination: &Path) -> io::Result<()> {
        cortexkit_lease::durable_replace(&self.0, destination)
    }
}

impl Drop for StagedEntry {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn temporary_path(parent: &Path) -> PathBuf {
    let mut random = [0_u8; 16];
    OsRng.fill_bytes(&mut random);
    let name: String = random.iter().map(|b| format!("{b:02x}")).collect();
    parent.join(format!(".account.jwt.tmp-{name}"))
}

pub struct OutputPair {
    parent: Parent,
    _context_parent: Parent,
    jwt: PathBuf,
    context: PathBuf,
}

impl OutputPair {
    pub fn prepare(jwt: &Path, context: &Path) -> Result<Self, SecretFileError> {
        // Check both volumes before creating either directory.
        let jwt_absolute = local_absolute(jwt)?;
        let context_absolute = local_absolute(context)?;
        let parent = Parent::open_local(&jwt_absolute, true)?;
        let context_parent = Parent::open_local(&context_absolute, true)?;
        // Compare pinned directory identities, not case or short-name spellings.
        let identity = |parent: &Parent| -> io::Result<Handle> {
            let file = parent
                ._ancestors
                .last()
                .expect("validated parent has a directory");
            Handle::from_file(file.try_clone()?)
        };
        if identity(&parent)? != identity(&context_parent)? {
            return Err(different_folders(jwt, context));
        }
        let pair = Self {
            jwt: parent.leaf(jwt)?,
            context: parent.leaf(context)?,
            parent,
            _context_parent: context_parent,
        };
        let _lock = pair.parent.lock()?;
        pair.check_leaves()?;
        Ok(pair)
    }

    fn check_leaves(&self) -> Result<bool, SecretFileError> {
        if self.jwt == self.context {
            return Err(SecretFileError::SameDestination);
        }
        // An empty context reservation lets Windows resolve missing-name aliases
        // using the same case and short-name rules as the first publication.
        let (file, probe) = match open_checked(&self.context) {
            Ok(file) => (file, None),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let file = windows_acl::create_private_file(&self.context)?;
                (file, Some(StagedEntry(self.context.clone())))
            }
            Err(_) => return Err(SecretFileError::UnsafeDestination),
        };
        let context = Handle::from_file(file)?;
        match open_checked(&self.jwt) {
            Ok(file) => {
                if context == Handle::from_file(file)? {
                    return Err(SecretFileError::SameDestination);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(_) => return Err(SecretFileError::UnsafeDestination),
        }
        Ok(probe.is_none())
    }

    pub fn publish(self, jwt: &[u8], context: &[u8]) -> Result<(), SecretFileError> {
        let _lock = self.parent.lock()?;
        let previous = self.check_leaves()?;
        let parent = &self.parent.path;
        let jwt = StagedEntry::write(parent, jwt)?;
        let context = StagedEntry::write(parent, context)?;
        let backup = previous
            .then(|| StagedEntry::backup(parent, &self.context))
            .transpose()?;
        windows_acl::verify_private_dir(parent)?;
        // Each replacement is write-through. Publish the context first so an
        // interruption cannot leave a new JWT alongside its old context.
        context.install(&self.context)?;
        if let Err(publish) = jwt.install(&self.jwt) {
            let rollback = match backup {
                Some(backup) => backup.install(&self.context),
                None => fs::remove_file(&self.context),
            };
            rollback.map_err(|rollback| SecretFileError::PairRollback {
                publish: publish.to_string(),
                rollback,
            })?;
            return Err(publish.into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
