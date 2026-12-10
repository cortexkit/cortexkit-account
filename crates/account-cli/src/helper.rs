use std::{
    fs, io,
    path::{Path, PathBuf},
    process::Command,
};

#[derive(Clone)]
pub(crate) enum Helper {
    Ck,
    Auth,
    #[cfg(feature = "test-seam")]
    AuthOverride(PathBuf),
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("Could not locate ck-account in the expected CortexKit install layout (<root>/bin/ck-account): {0}")]
    CurrentExe(#[source] io::Error),
    #[error("ck-account is not installed in the expected CortexKit layout (<root>/bin/ck-account): {}", .0.display())]
    Layout(PathBuf),
    #[error("Refusing CortexKit helper installation entry {}: {source}", .path.display())]
    UnsafeEntry {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
}

impl serde::Serialize for Error {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl Helper {
    pub(crate) fn command(&self) -> Result<Command, Error> {
        #[cfg(feature = "test-seam")]
        {
            let override_path = match self {
                Self::Ck => std::env::var_os("CK_BIN").map(PathBuf::from),
                Self::Auth => std::env::var_os("CK_AUTH_BIN").map(PathBuf::from),
                Self::AuthOverride(path) => Some(path.clone()),
            };
            if let Some(path) = override_path {
                return Ok(Command::new(path));
            }
        }
        let exe = std::env::current_exe().map_err(Error::CurrentExe)?;
        Ok(Command::new(installed_path(&exe, self)?))
    }
}

fn installed_path(exe: &Path, helper: &Helper) -> Result<PathBuf, Error> {
    // The CortexKit setup installer owns this layout: ck-account and ck-auth are
    // in bin, and ck is in cmd.
    // Anchor paths to the installed binary, not PATH or a data-directory variable.
    let exe = exe.canonicalize().map_err(Error::CurrentExe)?;
    let bin = exe
        .parent()
        .filter(|bin| bin.file_name().is_some_and(|name| name == "bin"))
        .ok_or_else(|| Error::Layout(exe.clone()))?;
    let root = bin.parent().ok_or_else(|| Error::Layout(exe.clone()))?;
    let cmd = root.join("cmd");
    let name = match helper {
        Helper::Ck => "ck",
        _ => "ck-auth",
    };
    let folder = if matches!(helper, Helper::Ck) {
        &cmd
    } else {
        bin
    };
    let path = folder.join(format!("{name}{}", std::env::consts::EXE_SUFFIX));
    for (entry, directory) in [(root, true), (bin, true), (&cmd, true), (&path, false)] {
        check_entry(entry, directory).map_err(|source| Error::UnsafeEntry {
            path: entry.to_path_buf(),
            source,
        })?;
    }
    Ok(path)
}

fn check_entry(path: &Path, directory: bool) -> io::Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if (directory && !meta.is_dir()) || (!directory && !meta.is_file()) {
        return Err(io::Error::other(if directory {
            "expected a directory, not a symlink"
        } else {
            "expected a regular file, not a symlink"
        }));
    }
    check_permissions(path, &meta, directory)
}

#[cfg(unix)]
fn check_permissions(_path: &Path, meta: &fs::Metadata, _directory: bool) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;

    // SAFETY: geteuid has no arguments or memory safety requirements.
    let user = unsafe { libc::geteuid() };
    if (meta.uid() != 0 && meta.uid() != user) || meta.mode() & 0o022 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "must be owned by the current user or root and not writable by group or others",
        ));
    }
    Ok(())
}

#[cfg(windows)]
fn check_permissions(path: &Path, meta: &fs::Metadata, directory: bool) -> io::Result<()> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use subc_os::windows_acl;

    const REPARSE_POINT: u32 = 0x400;
    const OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    if meta.file_attributes() & REPARSE_POINT != 0 {
        return Err(io::Error::other(
            "reparse points are not installed helpers or directories",
        ));
    }
    if directory {
        windows_acl::verify_private_dir(path)
    } else {
        let file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(OPEN_REPARSE_POINT)
            .open(path)?;
        windows_acl::verify_owner_only(&file)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn install() -> (tempfile::TempDir, PathBuf, PathBuf, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap().join("cortexkit");
        for folder in [&root, &root.join("bin"), &root.join("cmd")] {
            #[cfg(unix)]
            fs::create_dir(folder).unwrap();
            #[cfg(windows)]
            subc_os::windows_acl::create_private_dir(folder).unwrap();
        }
        let exe = root.join(format!("bin/ck-account{}", std::env::consts::EXE_SUFFIX));
        let ck = root.join(format!("cmd/ck{}", std::env::consts::EXE_SUFFIX));
        let auth = root.join(format!("bin/ck-auth{}", std::env::consts::EXE_SUFFIX));
        for file in [&exe, &ck, &auth] {
            #[cfg(unix)]
            fs::write(file, b"").unwrap();
            #[cfg(windows)]
            subc_os::windows_acl::create_private_file(file).unwrap();
        }
        (dir, exe, ck, auth)
    }

    fn assert_refused(exe: &Path, helper: &Helper, expected: &Path) {
        let error = installed_path(exe, helper).unwrap_err();
        assert!(
            matches!(error, Error::UnsafeEntry { ref path, .. } if path == expected),
            "{error}"
        );
    }

    #[test]
    fn resolves_helpers_beside_the_installed_binary_and_refuses_other_layouts() {
        let (_dir, exe, ck, auth) = install();
        assert_eq!(installed_path(&exe, &Helper::Ck).unwrap(), ck);
        assert_eq!(installed_path(&exe, &Helper::Auth).unwrap(), auth);
        assert!(matches!(
            installed_path(&ck, &Helper::Auth),
            Err(Error::Layout(_))
        ));
        fs::remove_file(&ck).unwrap();
        fs::create_dir(&ck).unwrap();
        assert_refused(&exe, &Helper::Ck, &ck);
    }

    #[cfg(unix)]
    #[test]
    fn refuses_writable_helpers_and_install_directories_and_never_follows_helper_symlinks() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let (_dir, exe, ck, auth) = install();
        let bin = auth.parent().unwrap();
        let cmd = ck.parent().unwrap();
        let root = bin.parent().unwrap();
        for (entry, unsafe_mode) in [
            (&ck as &Path, 0o775),
            (&auth, 0o777),
            (root, 0o777),
            (bin, 0o775),
            (cmd, 0o775),
        ] {
            let original = fs::metadata(entry).unwrap().permissions();
            fs::set_permissions(entry, fs::Permissions::from_mode(unsafe_mode)).unwrap();
            assert_refused(
                &exe,
                if entry == auth {
                    &Helper::Auth
                } else {
                    &Helper::Ck
                },
                entry,
            );
            fs::set_permissions(entry, original).unwrap();
        }
        fs::remove_file(&ck).unwrap();
        symlink(&auth, &ck).unwrap();
        assert_refused(&exe, &Helper::Ck, &ck);
    }

    #[cfg(windows)]
    #[test]
    fn refuses_helpers_and_install_directories_with_foreign_write_access() {
        use subc_os::windows_acl::{create_private_dir, test_support::apply_sddl};

        let (_dir, exe, ck, auth) = install();
        let bin = auth.parent().unwrap();
        let cmd = ck.parent().unwrap();
        let root = bin.parent().unwrap();
        for entry in [root, bin, cmd] {
            apply_sddl(entry, "D:P(A;;FA;;;WD)", false).unwrap();
            assert_refused(&exe, &Helper::Auth, entry);
            create_private_dir(entry).unwrap();
        }
        apply_sddl(&auth, "D:P(A;;FA;;;WD)", false).unwrap();
        assert_refused(&exe, &Helper::Auth, &auth);
    }
}
