use std::process::Command;

#[test]
fn the_cause_list_needs_no_setup() {
    let home = tempfile::tempdir().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_ck-account"))
        .arg("--causes")
        .env("HOME", home.path())
        .env("XDG_STATE_HOME", home.path())
        .env("LOCALAPPDATA", home.path())
        .current_dir(home.path())
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty());
    assert!(std::fs::read_dir(home.path()).unwrap().next().is_none());
    let list = cortexkit_causes::CauseList::parse(&output.stdout).unwrap();
    assert_eq!(list.file_name(), "causes-account.json");
    assert_eq!(list.to_json().as_bytes(), output.stdout);
    assert_eq!(
        output.stdout,
        include_bytes!("../../../causes-account.json")
    );
}

#[test]
fn standalone_version_reports_package_version_and_build_revision() {
    let expected = format!(
        "ck-account {} ({})\n",
        env!("CARGO_PKG_VERSION"),
        option_env!("CK_BUILD_REV").unwrap_or("unknown")
    );
    for flag in ["--version", "-V"] {
        let output = Command::new(env!("CARGO_BIN_EXE_ck-account"))
            .arg(flag)
            .env("CK_BUILD_REV", "not-the-build-revision")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{flag}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(String::from_utf8(output.stdout).unwrap(), expected);
    }
}
