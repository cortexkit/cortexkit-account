use std::process::Command;

#[test]
fn help_lists_every_public_subcommand_and_login_options() {
    let run = |args: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_ck-account"))
            .args(args)
            .output()
            .unwrap();
        assert!(output.status.success());
        String::from_utf8(output.stdout).unwrap()
    };
    let full = run(&["--help"]);
    let commands = full
        .split("Commands:\n")
        .nth(1)
        .unwrap()
        .split("\nOptions:")
        .next()
        .unwrap();
    let mut checked = 0;
    for line in commands.lines() {
        let trimmed = line.trim();
        let Some((command, summary)) = trimmed.split_once("  ") else {
            continue;
        };
        if command == "help" {
            continue;
        }
        assert!(!summary.trim().is_empty(), "missing summary: {line}");
        checked += 1;
    }
    assert_eq!(checked, 10);
    assert!(commands
        .lines()
        .any(|line| line.trim_start().starts_with("rename ")));
    assert!(commands
        .lines()
        .any(|line| line.trim_start().starts_with("publisher-key ")));
    let login = run(&["login", "--help"]);
    assert!(login.contains("--account <ACCOUNT>"));
    assert!(login.contains("stdin or stdout is not a terminal"));
    assert!(login.contains("this clears it from this computer and signs in anew"));

    let delete = run(&["delete", "--help"]);
    assert!(delete.contains("Usage: ck account delete"));
    assert!(delete.contains("48 hours") && delete.contains("--cancel"));
    let forget = run(&["forget", "--help"]);
    assert!(forget.contains("Usage: ck account forget"));
    assert!(forget.contains("typed confirmation") && forget.contains("ck account login"));

    let rename = run(&["rename", "--help"]);
    assert!(rename.contains("Usage: ck account rename") && rename.contains("<NAME>"));
    assert!(rename.contains("No approval is needed"));

    let publisher_key = run(&["publisher-key", "--help"]);
    assert!(publisher_key.contains("Usage: ck account publisher-key"));
    assert!(publisher_key.contains("--scope <SCOPE>") && publisher_key.contains("--org <ULID>"));
    assert!(publisher_key.contains("private key stays in your vault"));
    assert!(publisher_key.contains("claims it after you authorize GitHub"));
}

/// Machine enrollment can't use email, so the --method help names exactly the four
/// methods it accepts instead of listing every value the shared method type parses.
#[test]
fn login_method_help_names_only_the_four_enrollment_methods() {
    for flag in ["--help", "-h"] {
        let output = Command::new(env!("CARGO_BIN_EXE_ck-account"))
            .args(["login", flag])
            .output()
            .unwrap();
        assert!(output.status.success());
        let help = String::from_utf8(output.stdout).unwrap();
        let (_, after) = help
            .split_once("--method <METHOD>")
            .unwrap_or_else(|| panic!("no --method entry in {flag}:\n{help}"));
        // The entry runs until the next option line.
        let mut lines = after.lines();
        let mut method = lines.next().unwrap().to_owned();
        for line in lines.take_while(|line| !line.trim_start().starts_with('-')) {
            method.push(' ');
            method.push_str(line);
        }
        assert!(!method.to_lowercase().contains("email"), "{flag}: {method}");
        assert!(!method.contains("Possible values"), "{flag}: {method}");
        let method = method.split_whitespace().collect::<Vec<_>>().join(" ");
        for name in ["github", "google", "apple", "passkey"] {
            assert!(method.contains(name), "{flag}: {method}");
        }
        assert!(
            method.contains("Without a terminal, use github (default), passkey, apple or google"),
            "{flag}: {method}"
        );
    }
}
