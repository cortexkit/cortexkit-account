use super::*;
use subc_os::windows_acl::test_support::{apply_sddl, assert_owner_only};

fn directory_acl_bytes(path: &Path) -> Vec<u8> {
    let output = std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", "$acl = Get-Acl -LiteralPath $env:CK_ACCOUNT_TEST_DIRECTORY; [Console]::Write([Convert]::ToBase64String($acl.GetSecurityDescriptorBinaryForm()))"])
        .env("CK_ACCOUNT_TEST_DIRECTORY", path)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "could not read the directory security descriptor"
    );
    assert!(!output.stdout.is_empty());
    output.stdout
}

#[test]
fn preserves_the_acl_of_an_existing_user_chosen_output_directory() {
    let root = tempfile::tempdir().unwrap();
    apply_sddl(root.path(), "D:P(A;OICI;FA;;;WD)", false).unwrap();
    let directory = root.path().join("chosen-output");
    fs::create_dir(&directory).unwrap();
    let before = directory_acl_bytes(&directory);
    let was_private = windows_acl::verify_private_dir(&directory).is_ok();
    let result = write_secret_atomic(&directory.join("account.jwt"), b"test-secret");
    assert_eq!(
        directory_acl_bytes(&directory),
        before,
        "the existing directory's security descriptor must remain byte-for-byte unchanged"
    );
    if was_private {
        result.unwrap();
    } else {
        let message = result.unwrap_err().to_string();
        assert!(
            message.contains(&directory.display().to_string()),
            "{message}"
        );
        assert!(
            message.contains("other users can change that folder"),
            "{message}"
        );
        assert!(!directory.join("account.jwt").exists());
    }
}

#[test]
fn windows_state_path_uses_only_localappdata_and_refuses_an_absent_root() {
    assert_eq!(
        super::super::windows_jwt_path(Some(r"C:\Users\tester\AppData\Local".into())).unwrap(),
        PathBuf::from(r"C:\Users\tester\AppData\Local\cortexkit\account\account.jwt")
    );
    assert!(matches!(
        super::super::windows_jwt_path(None),
        Err(SecretFileError::LocalAppDataUnavailable)
    ));
    assert!(super::super::windows_jwt_path(Some("".into())).is_err());
}

#[test]
fn refuses_streams_and_dos_normalized_names() {
    let root = tempfile::tempdir().unwrap();
    for name in [
        "account.jwt:bearer",
        "account.jwt.",
        "account.jwt ",
        "NUL",
        "COM1",
    ] {
        assert!(matches!(
            write_secret_atomic(&root.path().join(name), b"secret"),
            Err(SecretFileError::UnsafeParent)
        ));
    }
}

#[test]
fn creates_and_replaces_files_and_missing_directories_owner_only() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("private/nested/account.jwt");
    write_secret_atomic(&path, b"first").unwrap();
    assert_owner_only(path.parent().unwrap(), true, true);
    assert_owner_only(&root.path().join("private"), true, true);
    assert_owner_only(&path, false, true);
    write_secret_atomic(&path, b"second").unwrap();
    assert_eq!(fs::read(&path).unwrap(), b"second\n");
    assert_owner_only(&path, false, true);
}

#[test]
fn replacement_never_truncates_an_existing_file() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("account.jwt");
    write_secret_atomic(&path, b"original").unwrap();
    let alias = root.path().join("retained.jwt");
    fs::hard_link(&path, &alias).unwrap();
    write_secret_atomic(&path, b"replacement").unwrap();
    // A hard-link sentinel still names the original file after publication. If
    // the writer had truncated it in place, this entry would change too.
    assert_eq!(fs::read(alias).unwrap(), b"original\n");
    assert_eq!(fs::read(path).unwrap(), b"replacement\n");
}

#[test]
fn refuses_existing_and_missing_case_aliased_outputs_without_truncation() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("account.jwt");
    let alias = root.path().join("ACCOUNT.JWT");
    assert!(matches!(
        OutputPair::prepare(&path, &alias),
        Err(SecretFileError::SameDestination)
    ));
    assert!(!path.exists(), "empty alias probe must be removed");
    write_secret_atomic(&path, b"retained").unwrap();
    assert!(matches!(
        OutputPair::prepare(&path, &alias),
        Err(SecretFileError::SameDestination)
    ));
    assert_eq!(fs::read(&path).unwrap(), b"retained\n");
    OutputPair::prepare(&path, &root.path().join("context")).unwrap();
}

#[test]
fn refuses_hard_link_outputs_in_the_same_directory() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("a/account.jwt");
    let alias = root.path().join("a/context");
    write_secret_atomic(&path, b"retained").unwrap();
    fs::hard_link(&path, &alias).unwrap();
    assert!(matches!(
        OutputPair::prepare(&path, &alias),
        Err(SecretFileError::SameDestination)
    ));
    assert_eq!(fs::read(path).unwrap(), b"retained\n");
}

#[test]
fn refuses_unc_paths_before_io_to_either_volume() {
    let root = tempfile::tempdir().unwrap();
    let local = root.path().join("must-not-be-created/account.jwt");
    for path in [
        Path::new(r"\\uncontacted-server\secrets\account.jwt"),
        Path::new(r"\\?\UNC\uncontacted-server\secrets\account.jwt"),
    ] {
        assert!(matches!(
            Parent::open(path, false),
            Err(SecretFileError::NonLocalVolume { .. })
        ));
        assert!(matches!(
            write_secret_atomic(path, b"secret"),
            Err(SecretFileError::NonLocalVolume { .. })
        ));
        assert!(matches!(
            OutputPair::prepare(&local, path),
            Err(SecretFileError::NonLocalVolume { .. })
        ));
    }
    assert!(!local.parent().unwrap().exists());
}

#[test]
fn restores_the_previous_context_when_windows_refuses_jwt_replacement() {
    let root = tempfile::tempdir().unwrap();
    let jwt = root.path().join("state/account.jwt");
    let context = root.path().join("state/signin.context");
    write_secret_atomic(&jwt, b"old token").unwrap();
    write_secret_atomic(&context, b"old context").unwrap();
    let pair = OutputPair::prepare(&jwt, &context).unwrap();
    let pins_jwt = OpenOptions::new()
        .read(true)
        .share_mode(SHARE_READ_WRITE)
        .open(&jwt)
        .unwrap();
    assert!(matches!(
        pair.publish(b"new token", b"new context"),
        Err(SecretFileError::Io(_))
    ));
    assert_eq!(fs::read(&jwt).unwrap(), b"old token\n");
    assert_eq!(fs::read(&context).unwrap(), b"old context\n");
    drop(pins_jwt);
}

#[test]
fn refuses_broad_existing_destination_without_repairing_or_truncating_it() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("account.jwt");
    write_secret_atomic(&path, b"retained").unwrap();
    apply_sddl(&path, "D:P(A;;FA;;;WD)", false).unwrap();
    assert!(matches!(
        write_secret_atomic(&path, b"replacement"),
        Err(SecretFileError::UnsafeDestination)
    ));
    assert_eq!(fs::read(path).unwrap(), b"retained\n");
}

fn junction(link: &Path, target: &Path) {
    let status = std::process::Command::new("cmd.exe")
        .args(["/D", "/C", "mklink", "/J"])
        .arg(link)
        .arg(target)
        .status()
        .unwrap();
    assert!(status.success(), "junction fixture creation failed");
}

#[test]
fn refuses_a_reparse_point_in_any_parent_before_creating_children() {
    let root = tempfile::tempdir().unwrap();
    let real = root.path().join("real");
    fs::create_dir(&real).unwrap();
    let link = root.path().join("link");
    junction(&link, &real);
    assert!(write_secret_atomic(&link.join("nested/account.jwt"), b"secret").is_err());
    assert!(!real.join("nested").exists());
    fs::remove_dir(link).unwrap();
}

#[test]
fn refuses_a_reparse_destination_without_touching_its_target() {
    let root = tempfile::tempdir().unwrap();
    let real = root.path().join("real");
    fs::create_dir(&real).unwrap();
    fs::write(real.join("sentinel"), b"retained").unwrap();
    let link = root.path().join("account.jwt");
    junction(&link, &real);
    assert!(matches!(
        write_secret_atomic(&link, b"secret"),
        Err(SecretFileError::UnsafeDestination)
    ));
    assert_eq!(fs::read(real.join("sentinel")).unwrap(), b"retained");
    fs::remove_dir(link).unwrap();
}

#[test]
fn pins_ancestors_and_serializes_publication_until_handles_are_released() {
    let root = tempfile::tempdir().unwrap();
    let slot = root.path().join("slot");
    let path = slot.join("nested/account.jwt");
    let parent = Parent::open(&path, true).unwrap();
    assert!(fs::rename(&slot, root.path().join("moved")).is_err());
    let lock = parent.lock().unwrap();
    assert_eq!(parent.try_lock().unwrap_err().raw_os_error(), Some(32));
    drop(lock);
    drop(parent.try_lock().unwrap());
    drop(parent);
    fs::rename(slot, root.path().join("moved")).unwrap();
}

#[test]
fn refuses_parent_traversal() {
    let root = tempfile::tempdir().unwrap();
    assert!(matches!(
        write_secret_atomic(&root.path().join("safe/../account.jwt"), b"secret"),
        Err(SecretFileError::UnsafeParent)
    ));
    assert!(!root.path().join("safe").exists());
}
