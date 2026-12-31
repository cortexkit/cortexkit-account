use std::{
    env, io,
    io::Read,
    path::{Path, PathBuf},
};

use thiserror::Error;
use zeroize::Zeroizing;

#[cfg(target_os = "macos")]
mod darwin_acl;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::{check_secret_output, write_secret_atomic, OutputPair};
#[cfg(windows)]
pub(crate) use windows::{open_checked, private_lock, replace_locked, Parent};

#[cfg(unix)]
use std::{
    ffi::{CString, OsStr},
    fs::File,
    io::Write,
    mem::MaybeUninit,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::{ffi::OsStrExt, fs::MetadataExt},
    },
    path::Component,
};

#[cfg(unix)]
use rand_core::{OsRng, RngCore};

/// Refuses a path that ends in a separator or in `/.`. `Path::file_name` drops such an
/// ending, so the file of that name would be replaced although the path asks for a folder.
pub fn check_names_file(path: &Path) -> Result<(), SecretFileError> {
    let text = path.as_os_str().as_encoded_bytes();
    let text = text.strip_suffix(b".").unwrap_or(text);
    match text.last() {
        Some(last) if std::path::is_separator(char::from(*last)) => {
            Err(SecretFileError::NamesFolder)
        }
        _ => Ok(()),
    }
}

#[cfg(not(windows))]
pub fn default_jwt_path() -> Result<PathBuf, SecretFileError> {
    if let Some(state) = env::var_os("XDG_STATE_HOME").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(state).join("cortexkit/account/account.jwt"));
    }
    let home = env::var_os("HOME").ok_or(SecretFileError::HomeUnavailable)?;
    Ok(PathBuf::from(home).join(".local/state/cortexkit/account/account.jwt"))
}

#[cfg(windows)]
pub fn default_jwt_path() -> Result<PathBuf, SecretFileError> {
    windows_jwt_path(env::var_os("LOCALAPPDATA"))
}

/// Windows uses `%LOCALAPPDATA%\cortexkit\account\`, never XDG or HOME. The vault's
/// machine.json lookup must match this directory so it can read enrollment state.
#[cfg(windows)]
fn windows_jwt_path(local_appdata: Option<std::ffi::OsString>) -> Result<PathBuf, SecretFileError> {
    let root = local_appdata
        .filter(|v| !v.is_empty())
        .ok_or(SecretFileError::LocalAppDataUnavailable)?;
    Ok(PathBuf::from(root).join("cortexkit/account/account.jwt"))
}

#[cfg(unix)]
/// Checks the output before asking someone to sign in. The save must check it again.
pub fn check_secret_output(path: &Path) -> Result<(), SecretFileError> {
    let (parent, destination) = open_parent(path)?;
    refuse_unsafe_destination(parent.as_raw_fd(), &destination)
}

#[cfg(unix)]
pub fn write_secret_atomic(path: &Path, secret: &[u8]) -> Result<(), SecretFileError> {
    write_secret_atomic_tracked(path, secret).map(|_| ())
}

#[cfg(unix)]
pub(crate) fn write_secret_atomic_tracked(
    path: &Path,
    secret: &[u8],
) -> Result<(OwnedFd, CString, File), SecretFileError> {
    let (parent, destination) = open_parent(path)?;
    lock_parent(&parent)?;
    let file = replace_locked(&parent, &destination, secret)?;
    unlock_parent(&parent)?;
    Ok((parent, destination, file))
}

/// Replaces a file in a folder that the caller has locked, so that the caller can read the old
/// content first and nobody changes it in between.
#[cfg(unix)]
pub(crate) fn replace_locked(
    parent: &OwnedFd,
    destination: &CString,
    secret: &[u8],
) -> Result<File, SecretFileError> {
    refuse_unsafe_destination(parent.as_raw_fd(), destination)?;
    let (staged, file) = StagedEntry::write(parent, secret)?;
    staged.install(destination)?;
    sync_directory(parent).map_err(SecretFileError::DirectorySync)?;
    Ok(file)
}

#[cfg(unix)]
pub(crate) fn unlock_parent(parent: &OwnedFd) -> Result<(), SecretFileError> {
    if unsafe { libc::flock(parent.as_raw_fd(), libc::LOCK_UN) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(())
}

#[cfg(unix)]
fn temporary_name() -> CString {
    let mut random = [0_u8; 16];
    OsRng.fill_bytes(&mut random);
    CString::new(format!(
        ".account.jwt.tmp-{}",
        random
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    ))
    .expect("generated name contains no NUL")
}

#[cfg(unix)]
struct StagedEntry<'a> {
    parent: &'a OwnedFd,
    name: Option<CString>,
}

#[cfg(unix)]
impl<'a> StagedEntry<'a> {
    fn create(parent: &'a OwnedFd, name: CString) -> io::Result<(Self, File)> {
        let file = open_leaf_at(parent, &name, libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL)?;
        Ok((
            Self {
                parent,
                name: Some(name),
            },
            file,
        ))
    }

    fn write(parent: &'a OwnedFd, secret: &[u8]) -> io::Result<(Self, File)> {
        let (entry, mut file) = Self::create(parent, temporary_name())?;
        // A directory's inheritable access-control list can grant read access
        // to newly created files even when their mode is 0600.
        #[cfg(target_os = "macos")]
        darwin_acl::clear_inherited(file.as_raw_fd())?;
        file.write_all(secret)?;
        file.write_all(b"\n")?;
        if unsafe { libc::fchmod(file.as_raw_fd(), 0o600) } != 0 {
            return Err(io::Error::last_os_error());
        }
        file.sync_all()?;
        Ok((entry, file))
    }

    fn backup(parent: &'a OwnedFd, source: &CString) -> io::Result<Self> {
        let name = temporary_name();
        let fd = parent.as_raw_fd();
        if unsafe { libc::linkat(fd, source.as_ptr(), fd, name.as_ptr(), 0) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            parent,
            name: Some(name),
        })
    }

    fn install(mut self, destination: &CString) -> io::Result<()> {
        let fd = self.parent.as_raw_fd();
        let temp_name = self.name.as_ref().expect("staged entry has a name");
        if unsafe { libc::renameat(fd, temp_name.as_ptr(), fd, destination.as_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        self.name = None;
        Ok(())
    }
}

#[cfg(unix)]
impl Drop for StagedEntry<'_> {
    fn drop(&mut self) {
        if let Some(name) = &self.name {
            let _ = unlink_entry(self.parent, name);
        }
    }
}

#[cfg(unix)]
pub(crate) fn unlink_entry(parent: &OwnedFd, name: &CString) -> io::Result<()> {
    if unsafe { libc::unlinkat(parent.as_raw_fd(), name.as_ptr(), 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(unix)]
fn sync_directory(parent: &OwnedFd) -> io::Result<()> {
    if unsafe { libc::fsync(parent.as_raw_fd()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(unix)]
pub(crate) fn open_parent(path: &Path) -> Result<(OwnedFd, CString), SecretFileError> {
    open_parent_impl(path, true)
}

#[cfg(unix)]
pub(crate) fn open_existing_parent(path: &Path) -> Result<(OwnedFd, CString), SecretFileError> {
    open_parent_impl(path, false)
}

#[cfg(unix)]
pub(crate) fn open_leaf(parent: &OwnedFd, name: &CString) -> io::Result<File> {
    open_leaf_at(parent, name, libc::O_RDONLY)
}

#[cfg(unix)]
pub(crate) fn open_state_lock(parent: &OwnedFd, name: &CString) -> io::Result<File> {
    let file = open_leaf_at(parent, name, libc::O_RDWR | libc::O_CREAT)?;
    verify_state_file(&file)?;
    Ok(file)
}

#[cfg(unix)]
fn open_leaf_at(parent: &OwnedFd, name: &CString, flags: i32) -> io::Result<File> {
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            0o600,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

#[cfg(unix)]
fn verify_state_file(file: &File) -> io::Result<()> {
    let meta = file.metadata()?;
    if !meta.is_file() || meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsafe state file",
        ));
    }
    Ok(())
}

/// The most bytes that a saved file about this computer's account may have. Writers and
/// readers share it, so whatever was saved can be read again.
pub(crate) const MAX_STATE_BYTES: usize = 64 * 1024;

/// The JSON to save for `value`. Its size is checked here, before the writer replaces the
/// file that is there now.
pub(crate) fn state_json(value: &impl serde::Serialize) -> io::Result<Zeroizing<Vec<u8>>> {
    let json = Zeroizing::new(serde_json::to_vec(value)?);
    // The writer ends every file with a line break.
    if json.len() + 1 > MAX_STATE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "state file exceeds size limit",
        ));
    }
    Ok(json)
}

/// Verify and bound reads from the opened file, not just its initial reported size.
pub(crate) fn read_state(file: &std::fs::File, cap: usize) -> io::Result<Vec<u8>> {
    #[cfg(unix)]
    verify_state_file(file)?;

    let mut bytes = Vec::new();
    file.take(cap as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > cap {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "state file exceeds size limit",
        ));
    }
    Ok(bytes)
}

pub(crate) fn with_state_file<T, E>(
    path: &std::path::Path,
    read: impl FnOnce(std::fs::File) -> Result<T, E>,
) -> Result<T, E>
where
    E: From<SecretFileError> + From<io::Error>,
{
    #[cfg(unix)]
    let (parent, name) = open_existing_parent(path)?;
    #[cfg(unix)]
    let file = open_leaf(&parent, &name)?;
    #[cfg(windows)]
    let parent = Parent::open(path, false)?;
    #[cfg(windows)]
    let _lock = parent.lock()?;
    #[cfg(windows)]
    let file = open_checked(&parent.leaf(path)?)?;
    read(file)
}

/// Rechecks the leaf under the writer's directory lock before discarding advisory state.
#[cfg(unix)]
pub(crate) fn remove_state_if(path: &Path, remove: impl FnOnce(io::Result<File>) -> bool) {
    if let Ok((parent, name)) = open_existing_parent(path) {
        if lock_parent(&parent).is_ok() && remove(open_leaf(&parent, &name)) {
            let _ = unlink_entry(&parent, &name);
        }
    }
}

#[cfg(windows)]
pub(crate) fn remove_state_if(path: &Path, remove: impl FnOnce(io::Result<std::fs::File>) -> bool) {
    if let Ok(parent) = Parent::open(path, false) {
        if let (Ok(_lock), Ok(leaf)) = (parent.lock(), parent.leaf(path)) {
            if remove(open_checked(&leaf)) {
                let _ = std::fs::remove_file(leaf);
            }
        }
    }
}

#[cfg(unix)]
pub(crate) fn lock_parent(parent: &OwnedFd) -> Result<(), SecretFileError> {
    if unsafe { libc::flock(parent.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

#[cfg(unix)]
fn open_parent_impl(path: &Path, create: bool) -> Result<(OwnedFd, CString), SecretFileError> {
    check_names_file(path)?;
    if path
        .components()
        .any(|component| component == Component::ParentDir)
    {
        return Err(SecretFileError::UnsafeParent);
    }
    let destination = path
        .file_name()
        .filter(|name| !name.is_empty())
        .ok_or(SecretFileError::MissingParent)
        .and_then(component_cstring)?;
    let parent = path.parent().ok_or(SecretFileError::MissingParent)?;
    // Validate the working directory's ancestors for relative paths too.
    let absolute_parent = if parent.is_absolute() {
        parent.to_owned()
    } else {
        env::current_dir()?.join(parent)
    };
    let start_fd = unsafe {
        libc::open(
            c"/".as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if start_fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let mut current = unsafe { OwnedFd::from_raw_fd(start_fd) };

    let mut components = absolute_parent.components().peekable();
    // An absolute path starts at the root, whose metadata must be checked too.
    components.next();
    let mut shared = check_directory(&current, Path::new("/"), components.peek().is_none(), false)?;
    let mut checked_path = PathBuf::from("/");
    while let Some(component) = components.next() {
        let name = match component {
            Component::RootDir | Component::CurDir => continue,
            Component::Normal(name) => component_cstring(name)?,
            Component::ParentDir | Component::Prefix(_) => {
                return Err(SecretFileError::UnsafeParent)
            }
        };
        let mut next = open_directory_at(current.as_raw_fd(), &name);
        if create
            && next
                .as_ref()
                .is_err_and(|error| error.raw_os_error() == Some(libc::ENOENT))
        {
            if unsafe { libc::mkdirat(current.as_raw_fd(), name.as_ptr(), 0o700) } != 0 {
                let error = std::io::Error::last_os_error();
                if error.raw_os_error() != Some(libc::EEXIST) {
                    return Err(error.into());
                }
            }
            next = open_directory_at(current.as_raw_fd(), &name);
        }
        current = next.map_err(|error| {
            if error
                .raw_os_error()
                .is_some_and(|code| code == libc::ELOOP || code == libc::ENOTDIR)
            {
                SecretFileError::UnsafeParent
            } else {
                SecretFileError::Io(error)
            }
        })?;
        checked_path.push(component);
        shared = check_directory(&current, &checked_path, components.peek().is_none(), shared)?;
    }
    Ok((current, destination))
}

#[cfg(unix)]
fn check_directory(
    directory: &OwnedFd,
    path: &Path,
    final_parent: bool,
    under_shared: bool,
) -> Result<bool, SecretFileError> {
    let mut stat = MaybeUninit::<libc::stat>::uninit();
    if unsafe { libc::fstat(directory.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    let stat = unsafe { stat.assume_init() };
    let owned = stat.st_uid == unsafe { libc::geteuid() };
    let mode = stat.st_mode & 0o7777;
    // Root-owned system ancestors (such as / and /home) are trusted, never as
    // the output folder itself. Beneath a sticky shared directory only a private
    // child owned by the caller is safe to traverse.
    let writable_only_by_own_group =
        mode & 0o1022 == 0o020 && owned && crate::private_group::is_private_to_caller(stat.st_gid);
    let shared = mode & 0o022 != 0 && !writable_only_by_own_group;
    let safe = if under_shared {
        owned && mode == 0o700
    } else if final_parent {
        owned && !shared
    } else {
        (owned || stat.st_uid == 0) && (!shared || mode & 0o1000 != 0)
    };
    if !safe {
        return Err(SecretFileError::UnsafeUnixParent { path: path.into() });
    }
    // Linux's POSIX ACL mask is already represented by the group mode bits.
    // macOS extended ACLs can grant write access independently of those bits.
    #[cfg(target_os = "macos")]
    if darwin_acl::allows_mutation(directory.as_raw_fd())? {
        return Err(SecretFileError::UnsafeUnixParent { path: path.into() });
    }
    Ok(shared)
}

#[cfg(unix)]
pub struct OutputPair {
    parent: OwnedFd,
    jwt: CString,
    context: CString,
}

#[cfg(unix)]
impl OutputPair {
    /// Validate the two leaves before sign-in and retain their directory for publication.
    pub fn prepare(jwt: &Path, context: &Path) -> Result<Self, SecretFileError> {
        let (parent, jwt_name) = open_parent(jwt)?;
        let (context_parent, context_name) = open_parent(context)?;
        let a = File::from(parent.try_clone()?).metadata()?;
        let b = File::from(context_parent).metadata()?;
        if (a.dev(), a.ino()) != (b.dev(), b.ino()) {
            return Err(different_folders(jwt, context));
        }
        let pair = Self {
            parent,
            jwt: jwt_name,
            context: context_name,
        };
        lock_parent(&pair.parent)?;
        pair.check_leaves()?;
        if unsafe { libc::flock(pair.parent.as_raw_fd(), libc::LOCK_UN) } != 0 {
            return Err(io::Error::last_os_error().into());
        }
        Ok(pair)
    }

    fn check_leaves(&self) -> Result<bool, SecretFileError> {
        if self.jwt == self.context {
            return Err(SecretFileError::SameDestination);
        }
        let fd = self.parent.as_raw_fd();
        let existing = destination_stat(fd, &self.context)?;
        // Let the filesystem (including case-insensitive APFS) resolve aliases.
        // Probe the context name first because it is the first file installed.
        let _probe = if existing.is_none() {
            Some(StagedEntry::create(&self.parent, self.context.clone())?.0)
        } else {
            None
        };
        let context =
            destination_stat(fd, &self.context)?.ok_or(SecretFileError::UnsafeDestination)?;
        if destination_stat(fd, &self.jwt)?
            .is_some_and(|jwt| (jwt.st_dev, jwt.st_ino) == (context.st_dev, context.st_ino))
        {
            return Err(SecretFileError::SameDestination);
        }
        Ok(existing.is_some())
    }

    pub fn publish(self, jwt: &[u8], context: &[u8]) -> Result<(), SecretFileError> {
        self.publish_with(jwt, context, |staged, name| staged.install(name))
    }

    fn publish_with(
        self,
        jwt: &[u8],
        context: &[u8],
        install_jwt: impl FnOnce(StagedEntry<'_>, &CString) -> io::Result<()>,
    ) -> Result<(), SecretFileError> {
        lock_parent(&self.parent)?;
        let previous = self.check_leaves()?;
        let (jwt, _) = StagedEntry::write(&self.parent, jwt)?;
        let (context, _) = StagedEntry::write(&self.parent, context)?;
        let backup = previous
            .then(|| StagedEntry::backup(&self.parent, &self.context))
            .transpose()?;
        context.install(&self.context)?;

        // Make the context durable first so an interruption cannot expose a new JWT
        // beside an old context. If installing the JWT fails, restore the old context.
        let installation = sync_directory(&self.parent).and_then(|()| install_jwt(jwt, &self.jwt));
        if let Err(publish) = installation {
            let rollback = match backup {
                Some(backup) => backup.install(&self.context),
                None => unlink_entry(&self.parent, &self.context),
            };
            rollback
                .and_then(|()| sync_directory(&self.parent))
                .map_err(|rollback| SecretFileError::PairRollback {
                    publish: publish.to_string(),
                    rollback,
                })?;
            return Err(publish.into());
        }
        drop(backup);
        sync_directory(&self.parent).map_err(SecretFileError::DirectorySync)
    }
}

#[cfg(unix)]
fn open_directory_at(parent_fd: i32, name: &CString) -> Result<OwnedFd, std::io::Error> {
    let fd = unsafe {
        libc::openat(
            parent_fd,
            name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }
}

#[cfg(unix)]
fn refuse_unsafe_destination(parent_fd: i32, name: &CString) -> Result<(), SecretFileError> {
    destination_stat(parent_fd, name).map(|_| ())
}

#[cfg(unix)]
fn destination_stat(parent_fd: i32, name: &CString) -> Result<Option<libc::stat>, SecretFileError> {
    let mut stat = MaybeUninit::<libc::stat>::uninit();
    let rc = unsafe {
        libc::fstatat(
            parent_fd,
            name.as_ptr(),
            stat.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc != 0 {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::ENOENT) {
            return Ok(None);
        }
        return Err(error.into());
    }
    let stat = unsafe { stat.assume_init() };
    if stat.st_mode & libc::S_IFMT != libc::S_IFREG || stat.st_uid != unsafe { libc::geteuid() } {
        return Err(SecretFileError::UnsafeDestination);
    }
    Ok(Some(stat))
}

fn different_folders(jwt: &std::path::Path, context: &std::path::Path) -> SecretFileError {
    SecretFileError::DifferentOutputFolders {
        jwt: jwt.into(),
        context: context.into(),
    }
}

#[cfg(unix)]
fn component_cstring(name: &OsStr) -> Result<CString, SecretFileError> {
    CString::new(name.as_bytes()).map_err(|_| SecretFileError::UnsafeParent)
}

#[cfg(not(any(unix, windows)))]
pub fn write_secret_atomic(_path: &Path, _secret: &[u8]) -> Result<(), SecretFileError> {
    Err(SecretFileError::UnsupportedPlatform)
}

#[derive(Debug, Error)]
pub enum SecretFileError {
    #[cfg(unix)]
    #[error("refusing unsafe secret folder {path}; use a folder you own that other users cannot write to (mode 0700 under a shared temporary folder). If the folder is yours, this makes it private: chmod go-w {path}")]
    UnsafeUnixParent { path: PathBuf },
    #[cfg(windows)]
    #[error("LOCALAPPDATA is unavailable; cannot locate CortexKit account state")]
    LocalAppDataUnavailable,
    #[cfg(windows)]
    #[error("refusing a network or unknown volume for secret files: {path}")]
    NonLocalVolume { path: PathBuf },
    #[cfg(windows)]
    #[error("The file cannot be written in {path} because other users can change that folder; choose a private directory.")]
    UnsafeWindowsParent { path: PathBuf },
    #[error("HOME is unavailable and XDG_STATE_HOME is not set")]
    HomeUnavailable,
    #[error("Token and sign-in context outputs must use different paths.")]
    SameDestination,
    #[error("Token output {jwt} and sign-in context output {context} must share one folder.")]
    DifferentOutputFolders { jwt: PathBuf, context: PathBuf },
    #[error("Could not publish the token ({publish}) or restore the previous sign-in context ({rollback}).")]
    PairRollback {
        publish: String,
        rollback: io::Error,
    },
    #[error("This path names a folder. Give the path of the file to write.")]
    NamesFolder,
    #[error("secret-file path has no parent directory")]
    MissingParent,
    #[error("refusing a JWT path with a symlink, non-directory, or parent traversal")]
    UnsafeParent,
    #[error("refusing a symlink, non-file, or foreign-owned JWT destination")]
    UnsafeDestination,
    #[cfg(not(any(unix, windows)))]
    #[error("secure JWT persistence is not implemented for this platform")]
    UnsupportedPlatform,
    #[error("JWT file was replaced, but syncing its parent directory failed: {0}")]
    DirectorySync(std::io::Error),
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

#[cfg(all(test, unix))]
pub(crate) mod test_helpers {
    use super::*;

    pub(crate) fn fifo(path: &Path) {
        let name = component_cstring(path.as_os_str()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    }

    pub(crate) fn promptly<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
        let (send, receive) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = send.send(f());
        });
        receive
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("state operation blocked on a FIFO")
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::{
        fs,
        os::unix::fs::{symlink, MetadataExt, PermissionsExt},
    };

    #[test]
    fn atomically_replaces_with_private_modes_without_chmodding_existing_parent() {
        let dir = crate::test_support::private_tempdir();
        let parent = dir.path().canonicalize().unwrap().join("private");
        fs::create_dir(&parent).unwrap();
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o750)).unwrap();
        let path = parent.join("account.jwt");
        write_secret_atomic(&path, b"first").unwrap();
        write_secret_atomic(&path, b"second").unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "second\n");
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
        assert_eq!(fs::metadata(&parent).unwrap().mode() & 0o777, 0o750);
    }

    #[test]
    fn a_path_that_asks_for_a_folder_never_replaces_the_file_of_that_name() {
        let dir = crate::test_support::private_tempdir();
        let path = dir.path().canonicalize().unwrap().join("notes");
        fs::write(&path, "keep").unwrap();
        for ending in ["/", "//", "/.", "/./"] {
            let mut folder = path.clone().into_os_string();
            folder.push(ending);
            let folder = Path::new(&folder);
            assert!(matches!(
                write_secret_atomic(folder, b"secret"),
                Err(SecretFileError::NamesFolder)
            ));
            assert!(matches!(
                OutputPair::prepare(&path.with_file_name("token"), folder),
                Err(SecretFileError::NamesFolder)
            ));
            assert_eq!(fs::read_to_string(&path).unwrap(), "keep");
        }
        write_secret_atomic(&path, b"secret").unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "secret\n");
    }

    #[test]
    fn creates_missing_directories_privately() {
        let dir = crate::test_support::private_tempdir();
        let path = dir
            .path()
            .canonicalize()
            .unwrap()
            .join("private/nested/account.jwt");
        write_secret_atomic(&path, b"secret").unwrap();
        assert_eq!(
            fs::metadata(path.parent().unwrap()).unwrap().mode() & 0o777,
            0o700
        );
    }

    #[test]
    fn refuses_writable_output_folder_and_ancestor_unless_the_group_is_private() {
        for mode in [0o770, 0o775, 0o777, 0o702] {
            let dir = crate::test_support::private_tempdir();
            let shared = dir.path().canonicalize().unwrap().join("shared");
            fs::create_dir(&shared).unwrap();
            fs::set_permissions(&shared, fs::Permissions::from_mode(mode)).unwrap();
            // Whether this account has a group of its own depends on the test machine.
            let gid = fs::metadata(&shared).unwrap().gid();
            let accepted = mode & 0o002 == 0 && crate::private_group::is_private_to_caller(gid);
            for path in [shared.join("account.jwt"), shared.join("child/account.jwt")] {
                let result = write_secret_atomic(&path, b"secret");
                assert_eq!(result.is_ok(), accepted, "mode {mode:o}");
                assert_eq!(path.exists(), accepted);
                if !accepted {
                    assert!(matches!(
                        result,
                        Err(SecretFileError::UnsafeUnixParent { path }) if path == shared
                    ));
                }
            }
            assert_eq!(shared.join("child").exists(), accepted);
        }
    }

    #[test]
    fn refuses_foreign_owned_output_folder() {
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("skipped: chown to another UID requires root");
            return;
        }
        let dir = crate::test_support::private_tempdir();
        let foreign = dir.path().canonicalize().unwrap().join("foreign");
        fs::create_dir(&foreign).unwrap();
        let name = component_cstring(foreign.as_os_str()).unwrap();
        assert_eq!(unsafe { libc::chown(name.as_ptr(), 65534, 65534) }, 0);
        let path = foreign.join("account.jwt");
        assert!(matches!(
            write_secret_atomic(&path, b"secret"),
            Err(SecretFileError::UnsafeUnixParent { path }) if path == foreign
        ));
        assert!(!path.exists());
    }

    #[test]
    fn sticky_shared_folder_requires_an_owned_0700_child() {
        let dir = crate::test_support::private_tempdir();
        let shared = dir.path().canonicalize().unwrap().join("shared");
        let child = shared.join("child");
        fs::create_dir_all(&child).unwrap();
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o1777)).unwrap();
        fs::set_permissions(&child, fs::Permissions::from_mode(0o750)).unwrap();
        assert!(write_secret_atomic(&shared.join("account.jwt"), b"secret").is_err());
        let path = child.join("account.jwt");
        assert!(write_secret_atomic(&path, b"secret").is_err());
        fs::set_permissions(&child, fs::Permissions::from_mode(0o700)).unwrap();
        write_secret_atomic(&path, b"secret").unwrap();
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn refuses_a_mac_acl_granting_write_access_despite_private_mode() {
        let dir = crate::test_support::private_tempdir();
        let parent = dir.path().canonicalize().unwrap();
        let result = std::process::Command::new("/bin/chmod")
            .args(["+a", "everyone allow add_file"])
            .arg(&parent)
            .status()
            .unwrap();
        assert!(result.success());
        let path = parent.join("account.jwt");
        assert!(matches!(
            write_secret_atomic(&path, b"secret"),
            Err(SecretFileError::UnsafeUnixParent { path }) if path == parent
        ));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn new_secret_has_no_inherited_read_acl() {
        use std::os::unix::fs::OpenOptionsExt;

        let dir = crate::test_support::private_tempdir();
        let parent = dir.path().canonicalize().unwrap();
        let result = std::process::Command::new("/bin/chmod")
            .args(["+a", "everyone allow read,file_inherit,only_inherit"])
            .arg(&parent)
            .output()
            .unwrap();
        if !result.status.success() {
            let stderr = String::from_utf8_lossy(&result.stderr);
            if [
                "Operation not supported",
                "Operation not permitted",
                "Permission denied",
            ]
            .iter()
            .any(|reason| stderr.contains(reason))
            {
                eprintln!("skipped: could not set an inheritable ACL: {stderr}");
                return;
            }
            panic!("could not create the inherited ACL fixture: {stderr}");
        }
        let control = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(parent.join("control"))
            .unwrap();
        assert!(
            darwin_acl::has_entries(control.as_raw_fd()).unwrap(),
            "fixture did not inherit the ACL"
        );
        let path = parent.join("account.jwt");
        write_secret_atomic(&path, b"secret").unwrap();
        let file = File::open(path).unwrap();
        assert!(!darwin_acl::has_entries(file.as_raw_fd()).unwrap());
        assert_eq!(file.metadata().unwrap().mode() & 0o777, 0o600);
    }

    #[test]
    fn refuses_symlink_destination_without_touching_target() {
        let dir = crate::test_support::private_tempdir();
        let root = dir.path().canonicalize().unwrap();
        let target = root.join("target");
        fs::write(&target, "safe").unwrap();
        let link = root.join("account.jwt");
        symlink(&target, &link).unwrap();
        assert!(matches!(
            write_secret_atomic(&link, b"secret"),
            Err(SecretFileError::UnsafeDestination)
        ));
        assert_eq!(fs::read_to_string(target).unwrap(), "safe");
    }

    #[test]
    fn refuses_symlink_in_any_ancestor() {
        let dir = crate::test_support::private_tempdir();
        let root = dir.path().canonicalize().unwrap();
        let real = root.join("real");
        fs::create_dir(&real).unwrap();
        let link = root.join("link");
        symlink(&real, &link).unwrap();
        let result = write_secret_atomic(&link.join("nested/account.jwt"), b"secret");
        assert!(matches!(result, Err(SecretFileError::UnsafeParent)));
        assert!(!real.join("nested/account.jwt").exists());
    }

    #[test]
    fn refuses_parent_traversal() {
        let result = write_secret_atomic(Path::new("safe/../account.jwt"), b"secret");
        assert!(matches!(result, Err(SecretFileError::UnsafeParent)));
    }

    #[test]
    fn publishes_the_pair_only_in_the_directory_pinned_at_prepare() {
        let dir = crate::test_support::private_tempdir();
        let root = dir.path().canonicalize().unwrap();
        let original = root.join("output");
        let moved = root.join("moved");
        let jwt = original.join("account.jwt");
        let context = original.join("signin.context");
        let pair = OutputPair::prepare(&jwt, &context).unwrap();
        fs::rename(&original, &moved).unwrap();
        fs::create_dir(&original).unwrap();
        pair.publish(b"current token", b"current context").unwrap();
        assert!(!jwt.exists() && !context.exists());
        assert_eq!(
            fs::read(moved.join("account.jwt")).unwrap(),
            b"current token\n"
        );
        assert_eq!(
            fs::read(moved.join("signin.context")).unwrap(),
            b"current context\n"
        );
    }

    #[test]
    fn failed_jwt_rename_rolls_back_the_already_published_context() {
        let dir = crate::test_support::private_tempdir();
        let root = dir.path().canonicalize().unwrap();
        let jwt = root.join("account.jwt");
        let context = root.join("signin.context");
        write_secret_atomic(&jwt, b"old token").unwrap();
        for old_context in [None, Some(b"old context\n".as_slice())] {
            if old_context.is_some() {
                write_secret_atomic(&context, b"old context").unwrap();
            }
            let pair = OutputPair::prepare(&jwt, &context).unwrap();
            let result = pair.publish_with(b"new token", b"new context", |jwt_stage, _| {
                assert_eq!(fs::read(&context).unwrap(), b"new context\n");
                assert_eq!(fs::read(&jwt).unwrap(), b"old token\n");
                jwt_stage.install(&CString::new(".").unwrap())
            });
            assert!(matches!(result, Err(SecretFileError::Io(_))));
            assert_eq!(fs::read(&jwt).unwrap(), b"old token\n");
            assert_eq!(fs::read(&context).ok().as_deref(), old_context);
            assert_eq!(
                fs::read_dir(&root).unwrap().count(),
                1 + usize::from(old_context.is_some())
            );
        }
    }
}
