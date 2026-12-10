use std::process::Command;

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
