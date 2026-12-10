#![allow(dead_code)]

use std::{
    fs,
    path::{Path, PathBuf},
};

#[cfg(unix)]
pub const STATE_ENV: &str = "XDG_STATE_HOME";
#[cfg(windows)]
pub const STATE_ENV: &str = "LOCALAPPDATA";

pub fn tempdir() -> tempfile::TempDir {
    let dir = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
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
