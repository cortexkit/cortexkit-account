#![allow(dead_code)]

use std::{
    fs,
    path::{Path, PathBuf},
};

#[cfg(unix)]
pub const STATE_ENV: &str = "XDG_STATE_HOME";
#[cfg(windows)]
pub const STATE_ENV: &str = "LOCALAPPDATA";

pub fn closed_stdout() -> std::process::Stdio {
    use std::process::{Command, Stdio};

    // Listing tests runs none of them. Waiting for the harness to exit ensures
    // the reader is already gone before the command inherits the write end.
    let mut reader = Command::new(std::env::current_exe().unwrap())
        .arg("--list")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let writer = reader.stdin.take().unwrap();
    assert!(reader.wait().unwrap().success());
    Stdio::from(writer)
}

/// A temp folder the secret-file checks accept even beneath a sticky shared
/// folder such as `/tmp`: owned and exactly `0700` on Unix. On Windows the
/// default temp folder is kept and the private-folder rule is applied after
/// creation.
pub fn tempdir() -> tempfile::TempDir {
    #[cfg(unix)]
    let dir = {
        use std::os::unix::fs::PermissionsExt;
        tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(std::env::temp_dir().canonicalize().unwrap())
            .unwrap()
    };
    #[cfg(not(unix))]
    let dir = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    #[cfg(windows)]
    subc_os::windows_acl::create_private_dir(dir.path()).unwrap();
    dir
}

/// Same private folder as [`tempdir`], rooted at `path` instead of the default
/// temp folder, for tests that must keep the folder under a chosen volume.
pub fn tempdir_in(path: &Path) -> tempfile::TempDir {
    #[cfg(unix)]
    let dir = {
        use std::os::unix::fs::PermissionsExt;
        tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(path)
            .unwrap()
    };
    #[cfg(not(unix))]
    let dir = tempfile::tempdir_in(path).unwrap();
    #[cfg(windows)]
    subc_os::windows_acl::create_private_dir(dir.path()).unwrap();
    dir
}

pub fn assert_private_file(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    #[cfg(windows)]
    subc_os::windows_acl::test_support::assert_owner_only(path, false, true);
}

pub fn assert_private_dir(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(path).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }
    #[cfg(windows)]
    subc_os::windows_acl::test_support::assert_owner_only(path, true, true);
}

pub fn vault_path(root: &Path) -> PathBuf {
    #[cfg(unix)]
    {
        root.join("ck-auth")
    }
    #[cfg(windows)]
    {
        root.join("ckdev-account-test-vault.exe")
    }
}

#[cfg(feature = "test-seam")]
pub fn native_vault(root: &Path, config: serde_json::Value) -> PathBuf {
    let path = vault_path(root);
    if !path.exists() {
        fs::copy(env!("CARGO_BIN_EXE_ckdev-account-test-vault"), &path).unwrap();
    }
    fs::write(root.join("native-vault.json"), config.to_string()).unwrap();
    path
}
