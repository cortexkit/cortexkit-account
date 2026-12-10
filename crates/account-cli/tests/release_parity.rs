#![cfg(not(feature = "test-seam"))]

#[path = "support/platform.rs"]
mod platform;

use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_ck-account");
const TEST_OPTIONS: [&str; 4] = [
    "--base-url",
    "--relay-base-url",
    "--catalog-base-url",
    "--catalog-claim-test-age-seconds",
];

#[test]
fn release_rendezvous_accepts_only_the_production_origin() {
    use cortexkit_account_cli::pair_login::{PairError, Rendezvous};

    assert!(Rendezvous::new("https://rdv.cortexkit.io").is_ok());
    for origin in [
        "https://rdv.cortexkit.io:8443",
        "https://rdv.cortexkit.io.invalid",
        "https://127.0.0.1",
        "http://[::1]:8080",
    ] {
        assert!(matches!(
            Rendezvous::new(origin),
            Err(PairError::UntrustedRendezvous)
        ));
    }
}

#[test]
fn release_help_and_parser_exclude_test_endpoint_and_age_overrides() {
    let mut pending = vec![Vec::<String>::new()];
    let mut visited = Vec::new();
    while let Some(path) = pending.pop() {
        let output = Command::new(BIN)
            .args(&path)
            .arg("--help")
            .output()
            .unwrap();
        assert!(output.status.success(), "{path:?}: {output:?}");
        let help = String::from_utf8(output.stdout).unwrap();
        for option in TEST_OPTIONS {
            assert!(!help.contains(option), "{path:?} help mentions {option}");
            // --help prevents running a command even if the option were accidentally accepted.
            let output = Command::new(BIN)
                .args(&path)
                .arg(format!("{option}=42"))
                .arg("--help")
                .output()
                .unwrap();
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert_eq!(
                output.status.code(),
                Some(2),
                "{path:?} {option}: {output:?}"
            );
            assert!(
                stderr.contains("unexpected argument") && stderr.contains(option),
                "{path:?} {option}: {stderr}"
            );
        }
        if let Some((_, commands)) = help.split_once("\nCommands:\n") {
            for line in commands.lines().take_while(|line| line.starts_with("  ")) {
                let mut child = path.clone();
                child.push(line.split_whitespace().next().unwrap().into());
                pending.push(child);
            }
        }
        visited.push(path.join(" "));
    }
    for path in [
        "publisher-key",
        "login",
        "relay connect",
        "devices list",
        "link cancel",
    ] {
        assert!(
            visited.iter().any(|entry| entry == path),
            "did not check {path}"
        );
    }
}

#[test]
fn release_helpers_ignore_environment_overrides_and_require_install_layout() {
    let state = platform::tempdir();
    let command = || {
        let mut command = Command::new(BIN);
        command
            .env("HOME", state.path())
            .env("XDG_STATE_HOME", state.path())
            .env("LOCALAPPDATA", state.path())
            .env("CK_AUTH_BIN", BIN)
            .env("CK_BIN", BIN);
        command
    };
    for args in [
        ["publisher-key", "--scope", "alpha"].as_slice(),
        ["rename", "Test"].as_slice(),
    ] {
        let output = command().args(args).output().unwrap();
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!output.status.success());
        assert!(
            text.contains("expected CortexKit layout"),
            "{args:?}: {text}"
        );
    }
}
