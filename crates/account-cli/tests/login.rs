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
    assert!(login.contains("ck account forget"));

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
