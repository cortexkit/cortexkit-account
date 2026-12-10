#[path = "support/platform.rs"]
mod platform;

use std::{fs, process::Command};

#[test]
fn aliased_token_and_context_outputs_are_refused_before_authentication() {
    let dir = platform::tempdir();
    let root = dir.path().canonicalize().unwrap();
    let output = root.join("pair");
    fs::write(&output, "existing token").unwrap();
    for context in [output.clone(), root.join("./pair")] {
        let result = Command::new(env!("CARGO_BIN_EXE_ck-account"))
            .args([
                "--base-url",
                "http://127.0.0.1:1",
                "--no-browser",
                "human-token",
                "--method",
                "github",
                "--output",
            ])
            .arg(&output)
            .arg("--signin-context-output")
            .arg(context)
            .output()
            .unwrap();
        assert!(!result.status.success());
        let stderr = String::from_utf8_lossy(&result.stderr);
        assert!(
            stderr.contains("Token and sign-in context outputs must use different paths."),
            "{stderr}"
        );
        assert_eq!(fs::read_to_string(&output).unwrap(), "existing token");
    }
}

#[test]
fn outputs_in_different_folders_are_refused_before_authentication() {
    let dir = platform::tempdir();
    let output = dir.path().join("jwt/account.jwt");
    let context = dir.path().join("context/enroll.context");
    let result = Command::new(env!("CARGO_BIN_EXE_ck-account"))
        .args([
            "--base-url",
            "http://127.0.0.1:1",
            "human-token",
            "--output",
        ])
        .arg(&output)
        .arg("--signin-context-output")
        .arg(&context)
        .output()
        .unwrap();
    assert!(!result.status.success());
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(stderr.contains("must share one folder"), "{stderr}");
    assert!(stderr.contains(&output.display().to_string()), "{stderr}");
    assert!(stderr.contains(&context.display().to_string()), "{stderr}");
    assert!(!output.exists() && !context.exists());
}
