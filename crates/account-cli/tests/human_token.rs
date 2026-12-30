#[path = "support/platform.rs"]
mod platform;
#[path = "support/standin.rs"]
mod standin;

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

#[test]
fn a_named_rate_limit_wait_is_the_only_wait_in_human_token_output() {
    let replies: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/account-login-v1/replies.json")).unwrap();
    let limited = replies
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["name"] == "start-ip-rate-limited")
        .unwrap();
    let server = standin::StandIn::new(vec![standin::Step::new(
        "POST",
        "/v1/login/start",
        serde_json::Value::Null,
    )
    .status(429)
    .raw_reply(limited["body"].as_str().unwrap())
    .header(
        "Retry-After",
        limited["headers"]["retry-after"].as_str().unwrap(),
    )]);
    let dir = platform::tempdir();
    let result = Command::new(env!("CARGO_BIN_EXE_ck-account"))
        .args([
            "--base-url",
            &server.base,
            "--no-browser",
            "human-token",
            "--method",
            "github",
            "--output",
        ])
        .arg(dir.path().join("written"))
        .output()
        .unwrap();
    server.finish();
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert_eq!(result.status.code(), Some(1), "{stderr}");
    assert_eq!(stderr.matches("wait 900 seconds").count(), 1, "{stderr}");
    assert!(!stderr.contains("Try again later"), "{stderr}");
    assert!(!stderr.contains("in a few minutes"), "{stderr}");
}

#[test]
fn an_output_that_asks_for_a_folder_is_refused_before_the_command_starts() {
    let dir = platform::tempdir();
    let file = dir.path().join("notes");
    fs::write(&file, "keep").unwrap();
    let separators: &[&str] = if cfg!(windows) { &["/", "\\"] } else { &["/"] };
    for separator in separators {
        for ending in [separator.to_string(), format!("{separator}.")] {
            let folder = format!("{}{ending}", file.display());
            for args in [
                vec!["human-token", "--output", &folder],
                vec![
                    "human-token",
                    "--output",
                    "token",
                    "--signin-context-output",
                    &folder,
                ],
                vec!["link", "--output", &folder],
            ] {
                let result = Command::new(env!("CARGO_BIN_EXE_ck-account"))
                    .current_dir(dir.path())
                    .args(["--base-url", "http://127.0.0.1:1"])
                    .args(&args)
                    .output()
                    .unwrap();
                let stderr = String::from_utf8_lossy(&result.stderr);
                // 2 is how a wrong argument ends, before anything is asked or sent.
                assert_eq!(result.status.code(), Some(2), "{args:?}: {stderr}");
                assert!(
                    stderr
                        .contains("This path names a folder. Give the path of the file to write."),
                    "{args:?}: {stderr}"
                );
                assert_eq!(fs::read_to_string(&file).unwrap(), "keep");
            }
        }
    }
}
