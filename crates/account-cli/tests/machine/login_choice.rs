//! `ck account login` in a terminal asks where the sign-in page opens, then which
//! sign-in method to use, before a new sign-in starts. These runs drive the real
//! binary: the test build's `CK_ACCOUNT_TEST_ASSUME_TTY` makes piped input count as
//! a terminal, the answers arrive on stdin, and `CK_ACCOUNT_TEST_BROWSER_LOG` records
//! each browser launch in a file instead of opening a browser.

use super::*;
use std::path::{Path, PathBuf};

const WHERE: &str = "Where should the sign-in page open?";
const OPEN_HERE: &str = "  1. Open browser here";
const SHOW_LINK: &str = "  2. Show link to copy (sign in on another device)";
const WHICH: &str = "Sign in with:";
const LINK_STEPS: &str = "To sign in on another device:";
const PRESS_ENTER: &str = "Press Enter to open your browser...";
const PRINTED_URL: &str = "Open this page in a browser: ";
const NOT_CHOSEN: &str = "No sign-in option was chosen, so no new sign-in was started.";
const PAIR_HINT: &str =
    "To connect this computer to your other devices with one sign-in, run `ck account login --pair`.";
const EMAIL_APPROVAL: &str = "Email works only for an account that you already have; to make one, choose Passkey: it needs no other account. One of your devices has to allow this computer. If nobody answers, it gets in after 48 hours, or up to 7 days.";

/// A state folder and vault for one computer, plus the runs made on it.
struct Home {
    dir: tempfile::TempDir,
    auth: PathBuf,
}

struct Run {
    status: Option<i32>,
    stdout: String,
    stderr: String,
}

impl Run {
    fn has(&self, text: &str) -> bool {
        self.stdout.contains(text)
    }

    /// Where `text` first appears in stdout, for checking the order of output.
    fn at(&self, text: &str) -> usize {
        self.stdout
            .find(text)
            .unwrap_or_else(|| panic!("{text:?} missing from stdout:\n{}", self.stdout))
    }

    fn succeeded(&self) {
        assert_eq!(
            self.status,
            Some(0),
            "stdout:\n{}\nstderr:\n{}",
            self.stdout,
            self.stderr
        );
    }
}

impl Home {
    fn new() -> Self {
        let dir = dir();
        let auth = fake_vault(dir.path(), false);
        Self { dir, auth }
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }

    fn login(&self, base: &str, args: &[&str], terminal: bool, input: &str) -> Run {
        run(self.command(base, args, terminal), input)
    }

    fn command(&self, base: &str, args: &[&str], terminal: bool) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_ck-account"));
        command
            .args(["--base-url", base])
            .args(args)
            .env("CK_ACCOUNT_TEST_SYSTEM_NAME", "Vector workstation")
            .env("CK_AUTH_BIN", &self.auth)
            // Connected Devices runs through the same logging vault, so any staging
            // attempt is recorded with the vault calls.
            .env("CK_BIN", &self.auth)
            .env(platform::STATE_ENV, self.path().join("state"))
            .env(
                "CK_ACCOUNT_TEST_BROWSER_LOG",
                self.path().join("browser.log"),
            )
            .env_remove("CK_ACCOUNT_TEST_ASSUME_TTY")
            // These menus offer both a local browser and a copied link.
            .env("DISPLAY", ":0")
            .env_remove("WAYLAND_DISPLAY");
        if terminal {
            command.env("CK_ACCOUNT_TEST_ASSUME_TTY", "1");
        }
        command
    }

    fn browser_log(&self) -> Option<String> {
        fs::read_to_string(self.path().join("browser.log")).ok()
    }

    /// Every vault and Connected Devices command this computer ran, as argv lists.
    fn vault_calls(&self) -> Vec<Value> {
        fs::read_to_string(self.path().join("argv.jsonl"))
            .unwrap_or_default()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    fn account_file(&self, name: &str) -> PathBuf {
        self.path().join("state/cortexkit/account").join(name)
    }
}

fn run(mut command: Command, input: &str) -> Run {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    Run {
        status: output.status.code(),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

/// One recorded machine enrollment, replayed in order.
struct Ceremony {
    method: &'static str,
    account: &'static str,
    steps: Vec<Value>,
    code: String,
    approval_url: String,
}

fn ceremony(recording: &'static str) -> Ceremony {
    let start = start_with_platform(method_enrollment(recording, "start"));
    let completion = method_enrollment(recording, "complete");
    let code = body(&completion, "request")["completion_code"]
        .as_str()
        .unwrap()
        .to_owned();
    let approval_url = s(&body(&start, "reply"), "approval_url").to_owned();
    // The new sign-in must start in paste mode, as each recording did.
    assert_eq!(body(&start, "request")["handoff_mode"], "paste");
    Ceremony {
        method: recording.split(':').next().unwrap(),
        account: recorded_account(recording),
        steps: vec![
            start,
            method_enrollment(recording, "challenge"),
            completion.clone(),
            registration_step(&completion),
        ],
        code,
        approval_url,
    }
}

impl Ceremony {
    /// The approval link as this run sees it: the stand-in serves it on its own origin.
    fn url_on(&self, base: &str) -> String {
        self.approval_url
            .replace("https://account.cortexkit.io", base)
    }

    fn check_enrolled(&self, home: &Home) {
        let saved = Machine::load(&home.account_file("machine.json")).unwrap();
        assert!(saved.key_id.is_some());
        assert_eq!(saved.signin_method.as_deref(), Some(self.method));
    }
}

/// The number each method has in the menu.
fn menu_number(method: &str) -> &'static str {
    match method {
        "github" => "1",
        "google" => "2",
        "apple" => "3",
        "passkey" => "4",
        other => panic!("{other} is not offered"),
    }
}

#[test]
fn a_copied_link_returns_by_paste_for_each_non_email_method() {
    for recording in ["github", "google", "apple", "passkey"] {
        let ceremony = ceremony(recording);
        let server = Server::new(ceremony.steps.clone());
        let url = ceremony.url_on(&server.base);
        let home = Home::new();
        let run = home.login(
            &server.base,
            &["login", "--account", ceremony.account],
            true,
            &format!("2\n{}\n{}\n", menu_number(ceremony.method), ceremony.code),
        );
        server.finish();
        run.succeeded();
        // The copied-link steps come before the method, and the codes come after it.
        assert!(run.at(WHERE) < run.at(SHOW_LINK));
        assert!(run.at(SHOW_LINK) < run.at(LINK_STEPS));
        assert!(run.at(LINK_STEPS) < run.at(WHICH));
        assert!(run.at(WHICH) < run.at("  Your code: "));
        for line in [
            OPEN_HERE,
            "  1. GitHub",
            "  2. Google",
            "  3. Apple",
            "  4. Passkey (needs no other account)",
            "  5. Email (only if you have a CortexKit account already)",
        ] {
            assert!(run.has(line), "{recording}: {line:?}");
        }
        assert!(!run.has(EMAIL_APPROVAL));
        assert!(!run.has(PRESS_ENTER));
        assert!(run.has(&format!("{PRINTED_URL}{url}")));
        assert!(run.has("Machine enrolled for account"));
        assert_eq!(run.stdout.lines().last(), Some(PAIR_HINT));
        assert_eq!(run.stdout.matches(PAIR_HINT).count(), 1);
        assert!(!run.has(&ceremony.code));
        assert_eq!(home.browser_log(), None);
        ceremony.check_enrolled(&home);
    }
}

#[test]
fn email_enrollment_prints_the_approval_note_once_before_the_link() {
    for (flags, terminal, input) in [
        (&[][..], true, "2\n5\n"),
        (&["--paste"][..], true, "5\n"),
        (&["--method", "email", "--paste"][..], false, ""),
    ] {
        // The browser may refuse to give back a code. End input without one: only
        // the enrollment start should have reached the account service.
        let start = start_with_platform(r6_observation("r6:email:machine_enroll:start"));
        let server = Server::new_guarded(vec![start]);
        let home = Home::new();
        let mut args = vec!["login", "--account", "r6@example.test"];
        args.extend_from_slice(flags);
        let run = home.login(&server.base, &args, terminal, input);
        assert_eq!(run.status, Some(1));
        assert_eq!(
            run.stdout
                .lines()
                .filter(|line| *line == EMAIL_APPROVAL)
                .count(),
            1
        );
        let hint = run.stdout.find(EMAIL_APPROVAL);
        let link = run.stdout.find(PRINTED_URL);
        assert!(link.is_some() && hint < link);
        assert_eq!(
            run.has("  5. Email (only if you have a CortexKit account already)"),
            terminal
        );
        assert!(run.has("this command still waits: press Ctrl-C here to stop it"));
        assert!(run
            .stderr
            .contains("Sign-in stopped. No completion code was sent."));
        assert!(home.browser_log().is_none());
        assert!(!home.account_file("machine.json").exists());
        assert_eq!(server.requests.lock().unwrap().len(), 1);
        server.finish();
    }
}

#[test]
fn an_enrolled_computer_is_not_asked_again() {
    let server = Server::new(
        [
            "enrollment:start",
            "enrollment:challenge",
            "enrollment:complete",
            "enroll:accepted",
            "worker:cortexkit-account:challenge",
            "worker:cortexkit-account:accepted",
        ]
        .map(observation)
        .to_vec(),
    );
    let code = body(&observation("enrollment:complete"), "request")["completion_code"]
        .as_str()
        .unwrap()
        .to_owned();
    let home = Home::new();
    let first = home.login(
        &server.base,
        &["login", "--account", "Vector-Owner"],
        true,
        &format!("2\n1\n{code}\n"),
    );
    first.succeeded();
    assert!(first.has(WHERE) && first.has(WHICH));
    let second = home.login(
        &server.base,
        &["login", "--account", &pending_machine().account],
        true,
        "2\n1\n",
    );
    second.succeeded();
    assert!(second.has("already in your account"));
    assert_eq!(second.stdout.lines().last(), Some(PAIR_HINT));
    assert_eq!(second.stdout.matches(PAIR_HINT).count(), 1);
    assert!(!second.has(WHERE) && !second.has(WHICH));
    server.finish();
}

#[test]
fn an_explicit_method_still_gives_pair_guidance_after_sign_in_if_not_offered() {
    let ceremony = ceremony("passkey");
    let server = Server::new(ceremony.steps.clone());
    let home = Home::new();
    let run = home.login(
        &server.base,
        &[
            "login",
            "--method",
            "passkey",
            "--account",
            ceremony.account,
        ],
        true,
        &format!("2\n{}\n", ceremony.code),
    );
    server.finish();
    run.succeeded();
    assert!(run.has(WHERE) && run.has(LINK_STEPS));
    assert!(!run.has(WHICH));
    assert_eq!(run.stdout.lines().last(), Some(PAIR_HINT));
    assert_eq!(run.stdout.matches(PAIR_HINT).count(), 1);
    ceremony.check_enrolled(&home);
}

#[test]
fn explicit_paste_prints_the_link_without_opening_a_browser() {
    let ceremony = ceremony("apple");
    let server = Server::new(ceremony.steps.clone());
    let url = ceremony.url_on(&server.base);
    let home = Home::new();
    // The only answers are Apple and the completion code.
    let run = home.login(
        &server.base,
        &["login", "--paste", "--account", ceremony.account],
        true,
        &format!("3\n{}\n", ceremony.code),
    );
    assert_eq!(run.status, Some(0), "pasted sign-in did not finish");
    server.finish();
    assert!(!run.has(WHERE) && !run.has(LINK_STEPS) && !run.has(PRESS_ENTER));
    assert!(run.has(WHICH));
    assert!(run.has(&format!("{PRINTED_URL}{url}")));
    assert!(home.browser_log().is_none());
    ceremony.check_enrolled(&home);
}

#[test]
fn an_incomplete_completion_code_can_be_pasted_again() {
    let ceremony = ceremony("google");
    let server = Server::new(ceremony.steps.clone());
    let home = Home::new();
    let part = &ceremony.code[..ceremony.code.len() - 1];
    let run = home.login(
        &server.base,
        &[
            "--no-browser",
            "login",
            "--paste",
            "--method",
            "google",
            "--account",
            ceremony.account,
        ],
        true,
        &format!("{part}\n{}\n", ceremony.code),
    );
    run.succeeded();
    server.finish();
    assert!(run.has("Paste the full completion code"));
    assert!(!run.has(part));
    ceremony.check_enrolled(&home);
}

#[test]
fn a_blank_completion_code_stops_login_before_submitting_any_code() {
    let stopped = "Sign-in stopped. No completion code was sent.";
    for (input, retries) in [("\n", 0), ("  \t\r\n", 0), ("", 0), ("bad\n", 1)] {
        let ceremony = ceremony("google");
        let server = Server::new(vec![ceremony.steps[0].clone()]);
        let home = Home::new();
        let run = home.login(
            &server.base,
            &["login", "--method", "google", "--paste", "--no-browser"],
            true,
            input,
        );
        server.finish();
        assert!(run.has("Paste the completion code"));
        assert_eq!(
            run.stdout.matches("Paste the full completion code").count(),
            retries
        );
        assert_eq!(run.status, Some(1));
        assert!(run.stderr.trim() == format!("ck account: {stopped}"));
        assert!(!home.account_file("machine.json").exists());
    }
}

#[test]
fn explicit_no_browser_with_paste_skips_the_open_question_and_never_launches() {
    let ceremony = ceremony("google");
    let server = Server::new(ceremony.steps.clone());
    let url = ceremony.url_on(&server.base);
    let home = Home::new();
    let run = home.login(
        &server.base,
        &[
            "--no-browser",
            "login",
            "--paste",
            "--account",
            ceremony.account,
        ],
        true,
        &format!("2\n{}\n", ceremony.code),
    );
    server.finish();
    run.succeeded();
    assert!(!run.has(WHERE) && !run.has(LINK_STEPS) && !run.has(PRESS_ENTER));
    assert!(run.has(WHICH));
    assert!(run.has(&format!("{PRINTED_URL}{url}")));
    assert_eq!(home.browser_log(), None);
    ceremony.check_enrolled(&home);
}

/// The help says what another device needs, so it has to match what each command asks for.
#[test]
fn the_help_names_the_commands_whose_link_needs_paste_on_another_device() {
    let login = "/v1/machine/enroll/start";
    let token = "/v1/login/start";
    for (args, path, handoff) in [
        (
            &["login", "--account", "Vector-Owner"][..],
            login,
            json!("loopback"),
        ),
        (
            &["login", "--account", "Vector-Owner", "--paste"][..],
            login,
            json!("paste"),
        ),
        (
            &["human-token", "--output", "token"][..],
            token,
            Value::Null,
        ),
    ] {
        let server = standin::StandIn::new(vec![standin::Step::new("POST", path, Value::Null)
            .refusal(503, "authentication_unavailable")
            .expect(move |request| assert_eq!(request.body()["handoff_mode"], handoff))]);
        let home = Home::new();
        let mut command = home.command(&server.base, args, false);
        // A Linux computer with a desktop session, where the page can return.
        command
            .current_dir(home.path())
            .arg("--no-browser")
            .env("DISPLAY", ":0");
        let refused = run(command, "");
        assert_eq!(refused.status, Some(1), "{args:?}: {}", refused.stderr);
        server.finish();
    }
    let help = Home::new().login("http://127.0.0.1:1", &["--help"], false, "");
    let help = help.stdout.split_whitespace().collect::<Vec<_>>().join(" ");
    // clap leaves out the period at the end of a help text.
    for text in [
        "For `login`, `devices remove` and `relay unbind`, the page returns to this computer. To open their link on another device, add --paste. All other links work on any device",
        "The page then doesn't return to this computer. Only for `login`, `devices remove` and `relay unbind`",
    ] {
        assert!(help.contains(text), "{help}");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn explicit_no_browser_alone_skips_the_open_question() {
    let ceremony = ceremony("github");
    let server = Server::new(ceremony.steps.clone());
    let home = Home::new();
    let mut command = home.command(
        &server.base,
        &["--no-browser", "login", "--account", ceremony.account],
        true,
    );
    command.env_remove("DISPLAY");
    let run = run(command, &format!("1\n{}\n", ceremony.code));
    server.finish();
    run.succeeded();
    assert!(!run.has(WHERE) && !run.has(PRESS_ENTER));
    assert!(run.has(WHICH));
    assert_eq!(run.stdout.lines().last(), Some(PAIR_HINT));
    assert_eq!(run.stdout.matches(PAIR_HINT).count(), 1);
    assert_eq!(home.browser_log(), None);
    ceremony.check_enrolled(&home);
}

#[cfg(target_os = "linux")]
#[test]
fn screenless_login_prints_the_link_without_consuming_the_completion_code_as_enter() {
    for paste in [false, true] {
        let ceremony = ceremony("google");
        let server = Server::new(ceremony.steps.clone());
        let url = ceremony.url_on(&server.base);
        let home = Home::new();
        let mut command = home.command(
            &server.base,
            &["login", "--method", "google", "--account", ceremony.account],
            true,
        );
        if paste {
            command
                .arg("--paste")
                .env("DISPLAY", "")
                .env("WAYLAND_DISPLAY", "");
        } else {
            command.env_remove("DISPLAY");
        }
        let run = run(command, &format!("{}\n", ceremony.code));
        server.finish();
        run.succeeded();
        assert!(!run.has(WHERE) && !run.has(WHICH) && !run.has(PRESS_ENTER));
        let link = run.at(&format!("{PRINTED_URL}{url}"));
        assert!(run.at("  Your code: ") < link && link < run.at("Paste the completion code"));
        assert_eq!(home.browser_log(), None);
        ceremony.check_enrolled(&home);
    }
}

#[test]
fn without_a_terminal_nothing_is_asked_and_github_is_the_default() {
    let ceremony = ceremony("github");
    let server = Server::new(ceremony.steps.clone());
    let home = Home::new();
    let run = home.login(
        &server.base,
        &[
            "--no-browser",
            "login",
            "--paste",
            "--account",
            ceremony.account,
        ],
        false,
        &format!("{}\n", ceremony.code),
    );
    server.finish();
    run.succeeded();
    assert!(!run.has(WHERE) && !run.has(WHICH) && !run.has(PRESS_ENTER));
    assert!(!run.has(PAIR_HINT));
    ceremony.check_enrolled(&home);
}

#[test]
fn cancelling_or_ending_input_at_either_question_starts_nothing() {
    for (args, input, refusal) in [
        // The open question: end of input, an empty answer, an unlisted number.
        (&["login"][..], "", NOT_CHOSEN),
        (&["login"][..], "\n", NOT_CHOSEN),
        (&["login"][..], "3\n", NOT_CHOSEN),
        // The method question, after either answer about where to open the page.
        (&["login"][..], "1\n", NOT_CHOSEN),
        (&["login"][..], "2\n\n", NOT_CHOSEN),
        (&["login"][..], "1\n6\n", NOT_CHOSEN),
        (&["login"][..], "1\nemail\n", NOT_CHOSEN),
        // Flags answer one question; the other can still be cancelled.
        (&["login", "--method", "github"][..], "", NOT_CHOSEN),
        (&["login", "--paste"][..], "", NOT_CHOSEN),
        (&["--no-browser", "login"][..], "\n", NOT_CHOSEN),
        // With --pair, before Connected Devices stages anything.
        (&["login", "--pair"][..], "", NOT_CHOSEN),
        (&["login", "--pair"][..], "2\n", NOT_CHOSEN),
        (
            &["login", "--pair", "--method", "apple"][..],
            "\n",
            NOT_CHOSEN,
        ),
    ] {
        let server = Server::new_guarded(vec![]);
        let home = Home::new();
        let run = home.login(&server.base, args, true, input);
        assert_eq!(run.status, Some(1), "{args:?} {input:?}: {}", run.stderr);
        // A cancelled run never gets the reminder at the end, because no sign-in happened.
        assert!(!run.has(PAIR_HINT));
        assert!(
            run.stderr.contains(refusal),
            "{args:?} {input:?}: {}",
            run.stderr
        );
        assert!(
            server.requests.lock().unwrap().is_empty(),
            "{args:?} {input:?}: the account service was contacted"
        );
        server.finish();
        // Reading which machine keys exist is all that may happen: no key is minted
        // or granted, and Connected Devices is never asked to stage.
        for call in home.vault_calls() {
            assert_eq!(call, json!(["list", "--json"]), "{args:?} {input:?}");
        }
        assert!(!home.path().join("minted").exists());
        assert_eq!(home.browser_log(), None);
        assert!(!home.account_file("machine.json").exists());
        assert!(!home.account_file("enrollment.json").exists());
    }
}
