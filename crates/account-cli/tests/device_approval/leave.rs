//! `ck account devices leave` with each half of a sign-in there, gone or out of reach. The account
//! service and Connected Devices are both stand-ins that accept only the expected requests, in
//! their order.

use super::*;
use std::{
    io::Write,
    path::Path,
    process::{Command, Stdio},
};

const CHALLENGE: &str = "/v1/machine/removals/self/challenge";
const DECIDE: &str = "/v1/machine/removals/self";
const ELSEWHERE: &str = "01K00000000000000000000080";
const STAYS: &str = "This computer is out of your account.\nSign-ins and keys that were copied to your other computers stay there.\n";
const CHECK: &str = "Connected Devices now asks you to verify it's you, once: in its own window, or here in this terminal.\n";
const LAST_APPROVER: &str = "Once this computer has left your account, none of your devices can approve a new one. A new device then waits 48 hours after all warnings arrive, or up to 7 days.\n";
const ASKS: &str = "Take this computer out of your account? [y/N] ";
const UNCHANGED: &str = "Nothing was changed. This computer is still in your account.";
const KEY_LEFT: &str = "Connected Devices on this computer is out of your account, but its account key isn't yet. Try again to finish it.";

/// One computer, over as many calls as a test makes.
struct Computer(tempfile::TempDir);

struct Run {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

impl Run {
    fn lines(&self) -> Vec<Value> {
        assert_eq!(self.stderr, "", "an app reads only stdout");
        self.stdout
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }
}

impl Computer {
    fn new() -> Self {
        let computer = Self::without_key();
        machine_state()
            .save(&computer.state().join("machine.json"))
            .unwrap();
        computer
    }

    fn without_key() -> Self {
        let dir = temp_state_home();
        platform::native_vault(
            dir.path(),
            json!({"mode": "pair-login", "seed": hex(&SEED)}),
        );
        fs::write(
            dir.path().join("key-present"),
            json!(["signing:ck-account-machine:1"]).to_string(),
        )
        .unwrap();
        Self(dir)
    }

    fn state(&self) -> PathBuf {
        self.0.path().join("cortexkit/account")
    }

    fn command(&self, server: &StandIn, steps: &[Value], args: &[&str]) -> Command {
        fs::write(
            self.0.path().join("callosum-steps.json"),
            json!(steps).to_string(),
        )
        .unwrap();
        let _ = fs::remove_file(called(self.0.path()));
        let program = platform::vault_path(self.0.path());
        let mut command = Command::new(env!("CARGO_BIN_EXE_ck-account"));
        command
            .args(["--base-url", &server.base, "devices", "leave"])
            .args(args)
            .env(platform::STATE_ENV, self.0.path())
            .env("CK_AUTH_BIN", &program)
            .env("CK_BIN", &program)
            .env("CK_ACCOUNT_TEST_ASSUME_TTY", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    }

    fn run(&self, http: Vec<Step>, steps: &[Value], args: &[&str], answers: &str) -> Run {
        let server = StandIn::new(http);
        let mut child = self.command(&server, steps, args).spawn().unwrap();
        let _ = child.stdin.take().unwrap().write_all(answers.as_bytes());
        let run = self.end(child);
        server.finish();
        run
    }

    fn end(&self, child: std::process::Child) -> Run {
        let output = child.wait_with_output().unwrap();
        let text = |bytes| String::from_utf8(bytes).unwrap().replace("\r\n", "\n");
        let run = Run {
            code: output.status.code(),
            stdout: text(output.stdout),
            stderr: text(output.stderr),
        };
        let left = fs::read_to_string(self.0.path().join("callosum-steps.json")).unwrap();
        assert_eq!(left, "[]", "{}\n{}", run.stdout, run.stderr);
        run
    }

    fn text(&self, http: Vec<Step>, steps: &[Value], answers: &str) -> Run {
        self.run(http, steps, &[], answers)
    }

    fn json(&self, http: Vec<Step>, steps: &[Value]) -> Run {
        self.run(http, steps, &["--json"], "")
    }

    /// The file with the memory of an earlier yes.
    fn remembers(&self) -> bool {
        self.state().join("leaving.json").exists()
    }
}

fn called(root: &Path) -> PathBuf {
    root.join("callosum-called")
}

/// The key works, and the service gives the challenge for its removal.
fn works() -> Vec<Step> {
    let mut steps = token_steps();
    steps.push(Step::new("POST", CHALLENGE, self_challenge()));
    steps
}

fn works_as_last_approver() -> Vec<Step> {
    let mut steps = works();
    let challenge = steps.pop().unwrap();
    steps.push(challenge.header("ck-last-approver", "true"));
    steps
}

fn removed() -> Step {
    Step::new(
        "POST",
        DECIDE,
        json!({"removal": reply_removal(&self_challenge(), "retiring")}),
    )
}

fn then(mut steps: Vec<Step>, more: impl IntoIterator<Item = Step>) -> Vec<Step> {
    steps.extend(more);
    steps
}

/// The account has no such key any more.
fn gone() -> Vec<Step> {
    let mut steps = token_steps();
    let last = steps.pop().unwrap();
    steps.push(last.refusal(401, "machine_revoked"));
    steps
}

fn joined() -> Value {
    json!({"step": "status", "exit": 0, "reply": {"state": "active", "account": ACCOUNT}})
}

fn out() -> Value {
    json!({"step": "status", "exit": 0, "reply": {"state": "none"}})
}

fn leaves() -> Value {
    json!({"step": "leave", "input": {}, "exit": 0, "reply": {"left": ACCOUNT, "new": 1}})
}

fn refuses(exit: i32, code: &str) -> Value {
    json!({"step": "leave", "input": {}, "exit": exit,
        "reply": {"error": {"code": "join_refused", "message": "m", "detail": {"reason": code}}}})
}

fn done() -> Value {
    json!({"event": "done", "left": ACCOUNT})
}

fn confirm() -> Value {
    json!({"event": "confirm"})
}

/// Both halves leave with one question, which Connected Devices asks, and in this order: nothing
/// is asked before the service answers, and the key goes only after Connected Devices.
#[test]
fn both_halves_leave_after_one_question_of_connected_devices() {
    for json_lines in [true, false] {
        let computer = Computer::new();
        let log = called(computer.0.path());
        let before = log.clone();
        let mut http = token_steps();
        http.push(
            Step::new("POST", CHALLENGE, self_challenge())
                .expect(move |_| assert!(!before.exists())),
        );
        http.push(removed().expect(move |_| {
            assert!(fs::read_to_string(&log).unwrap().contains("leave"));
        }));
        let args: &[&str] = if json_lines { &["--json"] } else { &[] };
        let run = computer.run(http, &[joined(), leaves()], args, "");
        assert_eq!(run.code, Some(0), "{}", run.stderr);
        if json_lines {
            assert_eq!(run.lines(), [confirm(), done()]);
        } else {
            assert_eq!(run.stdout, format!("This takes this computer out of account {ACCOUNT}: its account key and Connected Devices, with every connection to your other computers.\n{CHECK}{STAYS}"));
        }
        assert!(!computer.remembers());
    }
}

#[test]
fn the_last_approver_is_warned_before_the_question() {
    let http = || then(works_as_last_approver(), [removed()]);
    let text = Computer::new().text(http(), &[joined(), leaves()], "");
    assert!(
        text.stdout.contains(&format!("{LAST_APPROVER}{CHECK}")),
        "{}",
        text.stdout
    );
    assert_eq!(text.code, Some(0));
    let json = Computer::new().json(http(), &[joined(), leaves()]);
    assert_eq!(
        json.lines(),
        [json!({"event": "confirm", "last_approver": true}), done()]
    );
}

#[test]
fn a_half_that_is_gone_or_was_never_there_counts_as_done() {
    for computer in [Computer::new(), Computer::without_key()] {
        let http = || {
            if computer.state().join("machine.json").exists() {
                gone()
            } else {
                vec![]
            }
        };
        let json = computer.json(http(), &[joined(), leaves()]);
        assert_eq!(json.lines(), [confirm(), done()]);
        let text = computer.text(http(), &[joined(), leaves()], "");
        assert!(text.stdout.starts_with(&format!("This takes Connected Devices on this computer out of account {ACCOUNT}, with every connection")));
        assert!(text.stdout.ends_with(&format!("{CHECK}{STAYS}")));

        // With neither half there is nothing to leave.
        let json = computer.json(http(), &[out()]);
        assert_eq!(json.lines()[0]["code"], "not_in_account");
        assert_eq!((json.lines().len(), json.code), (1, Some(3)));
    }
    // The key can go between the look at it and its removal.
    let http = then(works(), [removed().refusal(401, "machine_revoked")]);
    let run = Computer::new().json(http, &[joined(), leaves()]);
    assert_eq!(run.lines(), [confirm(), done()]);
}

/// Nobody but a terminal can ask here, because Connected Devices has nothing to ask about.
#[test]
fn a_computer_with_only_the_account_key_is_asked_here() {
    let computer = Computer::new();
    let yes = computer.text(then(works(), [removed()]), &[out()], "y\n");
    assert_eq!(yes.stdout, format!("This takes this computer's account key out of account {ACCOUNT}. Connected Devices isn't in an account here.\n{ASKS}{STAYS}"));
    for answer in ["n\n", "\n", ""] {
        let no = computer.text(works_as_last_approver(), &[out()], answer);
        assert!(no.stdout.ends_with(&format!("{LAST_APPROVER}{ASKS}")));
        assert_eq!(
            no.stderr,
            format!("ck account: It wasn't confirmed. {UNCHANGED}\n")
        );
        assert_eq!(no.code, Some(3));
    }
    // An app goes on as a script does with `devices remove this-computer`.
    let json = computer.json(then(works(), [removed()]), &[out()]);
    assert_eq!(json.lines(), [done()]);
    let last = computer.json(works_as_last_approver(), &[out()]);
    assert_eq!(last.lines()[0]["code"], "needs_terminal");
    assert_eq!((last.lines().len(), last.code), (1, Some(1)));
    assert!(!computer.remembers());
}

/// The second call knows from the saved file that the person has said yes, also for the last
/// approver. Nothing else tells it.
#[test]
fn a_key_that_is_left_over_goes_with_the_next_call_without_a_question() {
    let busy = || removed().refusal(503, "approval_unavailable");
    for json_first in [true, false] {
        let computer = Computer::new();
        let http = then(works_as_last_approver(), [busy()]);
        let half = if json_first {
            let half = computer.json(http, &[joined(), leaves()]);
            let refused =
                json!({"event": "refused", "code": "leave_incomplete", "message": KEY_LEFT});
            assert_eq!(
                half.lines(),
                [json!({"event": "confirm", "last_approver": true}), refused]
            );
            half
        } else {
            let half = computer.text(http, &[joined(), leaves()], "");
            assert_eq!(half.stderr, format!("ck account: {KEY_LEFT}\n"));
            half
        };
        assert_eq!(half.code, Some(1));
        assert!(computer.remembers());

        // The service still can't, so the next call has as much to do as this one.
        let again = computer.json(then(works_as_last_approver(), [busy()]), &[out()]);
        assert_eq!(again.lines().len(), 1);
        assert_eq!(again.lines()[0]["code"], "leave_incomplete");

        let http = then(works_as_last_approver(), [removed()]);
        if json_first {
            assert_eq!(computer.json(http, &[out()]).lines(), [done()]);
        } else {
            let last = computer.text(http, &[out()], "");
            assert_eq!(last.stdout, format!("Connected Devices is out of account {ACCOUNT} already. This takes out this computer's account key, too.\n{LAST_APPROVER}{STAYS}"));
        }
        assert!(!computer.remembers());
        let over = computer.json(gone(), &[out()]);
        assert_eq!(over.lines()[0]["code"], "not_in_account");
    }
    // The answer to the removal got lost, and the next call finds nothing left.
    let computer = Computer::new();
    computer.json(then(works(), [busy()]), &[joined(), leaves()]);
    assert_eq!(computer.json(gone(), &[out()]).lines(), [done()]);
    assert!(!computer.remembers());
}

/// Connected Devices never was in the account, so nothing is half done.
#[test]
fn a_key_that_cannot_go_alone_is_refused_in_the_words_of_the_service() {
    let http = || {
        let busy = removed().refusal(503, "approval_unavailable");
        then(works(), [busy])
    };
    let alone = Computer::new().json(http(), &[out()]);
    assert_eq!(alone.lines().len(), 1);
    assert_eq!(alone.lines()[0]["code"], "service_refused");
    let message = alone.lines()[0]["message"].as_str().unwrap().to_owned();
    assert!(!message.contains("Connected Devices"), "{message}");
    // After Connected Devices has left, the same refusal is about a half.
    let half = Computer::new().json(http(), &[joined(), leaves()]);
    assert_eq!(half.lines()[1]["code"], "leave_incomplete");
}

/// The page of a computer that was added with a code goes with it, also if only Connected Devices
/// is out yet. A no leaves it.
#[test]
fn the_page_of_an_added_computer_goes_with_it() {
    let with_page = || {
        let computer = Computer::new();
        fs::write(computer.state().join("new-computer.json"), "{}").unwrap();
        computer
    };
    let page = |computer: &Computer| computer.state().join("new-computer.json").exists();
    let computer = with_page();
    computer.json(works(), &[joined(), refuses(3, "not_confirmed")]);
    assert!(page(&computer));
    let left = computer.json(then(works(), [removed()]), &[joined(), leaves()]);
    assert_eq!(left.lines(), [confirm(), done()]);
    assert!(!page(&computer));

    let computer = with_page();
    let busy = removed().refusal(503, "approval_unavailable");
    computer.json(then(works(), [busy]), &[joined(), leaves()]);
    assert!(!page(&computer));
}

/// A sign-in or a code that runs has the files of this computer.
#[test]
fn leaving_changes_nothing_while_another_command_works_on_the_sign_in() {
    let computer = Computer::new();
    let lock = cortexkit_account_cli::enrollment_state::TransitionLock::acquire(
        &computer.state().join("enrollment.json"),
    )
    .unwrap();
    let busy = computer.json(vec![], &[]);
    assert_eq!(busy.lines()[0]["code"], "enrollment_busy");
    assert_eq!((busy.lines().len(), busy.code), (1, Some(1)));
    drop(lock);
    let run = computer.json(then(works(), [removed()]), &[joined(), leaves()]);
    assert_eq!(run.lines(), [confirm(), done()]);
}

/// An earlier yes was for another key, or there was none.
#[test]
fn an_earlier_yes_counts_only_for_its_key_and_not_after_a_no() {
    // The command has to have written the file itself: one that others could read counts as none.
    let half_done = || {
        let computer = Computer::new();
        let busy = removed().refusal(503, "approval_unavailable");
        let half = computer.json(then(works(), [busy]), &[joined(), leaves()]);
        assert_eq!(half.lines()[1]["code"], "leave_incomplete");
        assert!(computer.remembers());
        computer
    };
    let own = half_done().text(then(works(), [removed()]), &[out()], "");
    assert!(!own.stdout.contains(ASKS), "{}", own.stdout);
    assert_eq!(own.code, Some(0));
    // Only the key in the file changes, and the file stays private.
    let computer = half_done();
    let file = computer.state().join("leaving.json");
    let saved = fs::read_to_string(&file).unwrap();
    let own_key = machine_state().key_id.unwrap();
    assert!(saved.contains(&own_key));
    fs::write(&file, saved.replace(&own_key, OTHER_KEY_ID)).unwrap();
    let asked = computer.text(works(), &[out()], "n\n");
    assert!(asked.stdout.ends_with(ASKS), "{}", asked.stdout);
    assert_eq!(asked.code, Some(3));

    let computer = Computer::new();
    for reason in ["not_confirmed", "a_new_reason"] {
        let refused = computer.json(works(), &[joined(), refuses(3, reason)]);
        assert_eq!(refused.lines().len(), 2);
        let last = &refused.lines()[1];
        let known = reason == "not_confirmed";
        let code = if known {
            reason
        } else {
            "connected_devices_refused"
        };
        assert_eq!(last["code"], code);
        assert!(last["message"].as_str().unwrap().ends_with(UNCHANGED));
        assert_eq!(refused.code, Some(3));
        assert!(!computer.remembers());
    }
    let asked = computer.text(works(), &[out()], "n\n");
    assert!(asked.stdout.ends_with(ASKS), "{}", asked.stdout);
}

/// The person can take minutes for the check, and the challenge ends meanwhile.
#[test]
fn a_challenge_that_ran_out_is_replaced_without_a_question() {
    let expired = removed().refusal(409, "challenge_expired");
    let lost = removed().disconnect();
    for (first, again) in [
        (expired, then(works(), [removed()])),
        // The first one got through.
        (lost, gone()),
    ] {
        let http = then(then(works(), [first]), again);
        let run = Computer::new().json(http, &[joined(), leaves()]);
        assert_eq!(run.lines(), [confirm(), done()]);
    }
}

#[test]
fn nothing_is_asked_while_the_service_or_connected_devices_is_out_of_reach() {
    let computer = Computer::new();
    let mut http = token_steps();
    http.push(Step::new("POST", CHALLENGE, Value::Null).refusal(503, "approval_unavailable"));
    let run = computer.json(http, &[]);
    assert_eq!(run.lines().len(), 1);
    assert_eq!(run.lines()[0]["code"], "service_refused");
    assert!(!called(computer.0.path()).exists());

    let not_running = json!({"step": "status", "exit": 4,
        "reply": {"error": {"code": "not_running", "message": "m"}}});
    let run = computer.json(works(), &[not_running]);
    let lines = run.lines();
    assert_eq!((lines.len(), run.code), (1, Some(4)));
    assert_eq!(lines[0]["code"], "connected_devices_unavailable");
    assert_eq!(
        lines[0]["causes"],
        json!([{"code": "connected_devices_unavailable", "group": "wait"}])
    );
    assert!(!computer.remembers());
}

#[test]
fn connected_devices_that_did_not_finish_is_the_half_that_is_left() {
    // The key is out already: this is the other kind of half.
    let run = Computer::new().json(gone(), &[joined(), refuses(4, "not_running")]);
    assert_eq!(
        run.lines(),
        [
            confirm(),
            json!({"event": "refused", "code": "leave_incomplete", "message": "This computer is out of your account, but its Connected Devices isn't yet. Try again to finish it."}),
        ]
    );
    assert_eq!(run.code, Some(1));

    // The key stays as long as Connected Devices isn't out.
    let computer = Computer::new();
    let run = computer.json(works(), &[joined(), refuses(4, "not_running")]);
    assert_eq!(run.lines()[1]["code"], "connected_devices_unavailable");
    assert_eq!(run.code, Some(4));

    // Its answer got lost, but it is out: then the key goes, too.
    let lost = json!({"step": "leave", "input": {}, "exit": 9, "reply": null});
    let run = computer.json(then(works(), [removed()]), &[joined(), lost.clone(), out()]);
    assert_eq!(run.lines(), [confirm(), done()]);
    let run = computer.json(works(), &[joined(), lost, joined()]);
    assert_eq!(run.lines()[1]["code"], "connected_devices_unavailable");
}

/// Connected Devices passes the account service's refusal on.
#[test]
fn too_many_tries_are_named_with_the_time_to_wait() {
    let busy = |seconds: Value| {
        json!({"step": "leave", "input": {}, "exit": 4, "reply": {"error": {
            "code": "fed_target_unavailable", "message": "m",
            "detail": {"cloud_code": "rate_limited", "http_status": 429, "retry_after_s": seconds}}}})
    };
    let computer = Computer::new();
    let run = computer.json(works(), &[joined(), busy(json!(421))]);
    assert_eq!(run.code, Some(4));
    let refused = &run.lines()[1];
    assert_eq!(refused["code"], "connected_devices_unavailable");
    assert_eq!(
        refused["message"],
        "There were too many tries, so this computer isn't out of your account yet."
    );
    assert_eq!(refused["retry_after_s"], 421);

    let run = computer.json(works(), &[joined(), busy(Value::Null)]);
    let refused = &run.lines()[1];
    assert!(refused["message"]
        .as_str()
        .unwrap()
        .ends_with("yet. Try again later."));
    assert_eq!(refused["retry_after_s"], Value::Null);

    // The key is out already.
    let run = Computer::new().json(gone(), &[joined(), busy(json!(421))]);
    assert_eq!(run.code, Some(1));
    assert_eq!(run.lines()[1]["code"], "leave_incomplete");
    assert_eq!(run.lines()[1]["retry_after_s"], 421);
}

#[test]
fn an_older_connected_devices_points_to_the_upgrade() {
    let old = json!({"step": "leave", "usage_error": true, "exit": 1,
        "stderr": "ck-callosum: unknown join step 'leave'\nRun 'ck callosum --help' for usage."});
    let computer = Computer::new();
    let run = computer.text(works(), &[joined(), old], "");
    assert_eq!(run.stderr, format!("ck account: Connected Devices on this computer can't do this yet. Run `ck upgrade`. {UNCHANGED}\n"));
    assert!(!computer.remembers());
}

#[test]
fn a_computer_that_waits_to_join_is_told_how_to_withdraw() {
    let waits = json!({"step": "status", "exit": 0, "reply": {"state": "pending"}});
    let computer = Computer::without_key();
    let run = computer.json(vec![], &[waits.clone(), refuses(3, "not_in_account")]);
    assert_eq!(run.lines()[1]["code"], "already_waiting");
    // Connected Devices may count a computer that still has to wait for its time as in.
    let run = computer.json(vec![], &[waits, leaves()]);
    assert_eq!(run.lines(), [confirm(), done()]);

    let mut machine = machine_state();
    machine.key_id = None;
    machine
        .save(&computer.state().join("machine.json"))
        .unwrap();
    cortexkit_account_cli::enrollment_state::save(
        &computer.state().join("enrollment.json"),
        &pending_state("token", None),
    )
    .unwrap();
    let run = computer.json(vec![], &[]);
    assert_eq!(run.lines()[0]["code"], "already_waiting");
}

#[test]
fn two_accounts_are_both_named() {
    let elsewhere = json!({"step": "status", "exit": 0,
        "reply": {"state": "active", "account": ELSEWHERE}});
    let left = json!({"step": "leave", "input": {}, "exit": 0, "reply": {"left": ELSEWHERE}});
    let run = Computer::new().text(then(works(), [removed()]), &[elsewhere, left], "");
    assert!(run.stdout.starts_with(&format!("This computer's account key is in account {ACCOUNT}, and its Connected Devices in account {ELSEWHERE}. This takes out both")), "{}", run.stdout);
}

#[test]
fn without_a_terminal_only_the_json_form_works() {
    let computer = Computer::new();
    let server = StandIn::new(vec![]);
    let child = computer
        .command(&server, &[], &[])
        .env_remove("CK_ACCOUNT_TEST_ASSUME_TTY")
        .stdin(Stdio::null())
        .spawn()
        .unwrap();
    let run = computer.end(child);
    assert_eq!((run.code, run.stdout.as_str()), (Some(1), ""));
    assert!(run.stderr.contains("Run it in a terminal"));
}

#[test]
fn removing_this_computer_points_to_leave_for_both_halves() {
    let help = Command::new(env!("CARGO_BIN_EXE_ck-account"))
        .args(["devices", "remove", "--help"])
        .output()
        .unwrap();
    let help = String::from_utf8(help.stdout).unwrap();
    assert!(help.contains("To take out both, run `ck account devices leave` instead"));
}

/// Ctrl-C while Connected Devices asks isn't a yes, but only Connected Devices knows that it
/// didn't get one.
#[cfg(unix)]
#[test]
fn ctrl_c_at_the_check_says_where_things_stand() {
    use std::os::unix::process::ExitStatusExt;
    let unknown = "\nIt isn't known how far this came. Run `ck account devices leave` again: it goes on from there.\n";
    for (state, text, remembers) in [
        (joined(), format!("\n{UNCHANGED}\n"), false),
        (out(), unknown.into(), true),
    ] {
        let computer = Computer::new();
        let server = StandIn::new(works());
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut asks = leaves();
        asks["release_socket"] = json!(listener.local_addr().unwrap().to_string());
        let mut child = computer
            .command(&server, &[joined(), asks, state], &[])
            .spawn()
            .unwrap();
        let _connection = listener.accept().unwrap();
        // The child belongs to this test and hasn't been waited for.
        let sent = unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGINT) };
        assert_eq!(sent, 0);
        assert_eq!(child.wait().unwrap().signal(), Some(libc::SIGINT));
        assert_eq!(computer.end(child).stderr, text);
        assert_eq!(computer.remembers(), remembers);
        server.finish();
    }
}
