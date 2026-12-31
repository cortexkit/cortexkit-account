//! `ck account login --pair` in a terminal, on a computer whose account key works but whose
//! Connected Devices isn't signed in: one more sign-in finishes it. The answers of Connected
//! Devices come from `fixtures/join-enroll-v2`; only the account in them differs.

#[path = "connect_approval.rs"]
mod approval;

use super::account_key::{
    joined_in, key_works, with_the_account_key, without_a_usable_temp_folder, ELSEWHERE,
    NEW_KEY_ID, OTHER_HALF_MISSING,
};
use super::*;
use crate::support::standin;
use cortexkit_account_cli::{
    connected_devices::{
        Adopted, DeviceCopy, JoinStatus, JoinSteps, Material, ProofRequest, Proofs, StepError,
    },
    devices::{DevicesError, Terminal},
    join_enroll::{self, Standing},
    pair_login::PairError,
    secret_file::write_secret_atomic,
};
use sha2::{Digest, Sha256};
use std::{cell::RefCell, path::Path};

const CASES: &str = include_str!("../fixtures/join-enroll-v2/cases.json");
const EARLIER_CASES: &str = include_str!("../fixtures/join-enroll-v1/cases.json");
/// The answers with the date on which a waiting computer joins by itself.
const DATE_CASES: &str = include_str!("../fixtures/join-waiting-date-v1/cases.json");
/// The account and the request in the recorded answers.
const RECORDED_ACCOUNT: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
const REQUEST: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAW";
const REQUEST_CODE: &str = "4862-0469-1599";
const OTHER_ACCOUNT: &str = "01K00000000000000000000F99";
const OTHER_REQUEST: &str = "01K00000000000000000000F98";
const DUE: &str = "1800000000000";

const ONE_MORE: &str = "This computer is in your account, but its Connected Devices isn't signed in. One more sign-in to the same account finishes it.";
const FINAL_WORDS: &str = "This computer was approved and is on your account now.\n";
const WITHDRAW: &str = "To withdraw it, press Ctrl-C and run `ck account devices cancel`.";

fn recorded(recording: &str, name: &str) -> Value {
    let all: Value = serde_json::from_str(recording).unwrap();
    let cases = all["cases"].as_array().unwrap();
    let case = cases.iter().find(|case| case["name"] == name);
    case.unwrap_or_else(|| panic!("recorded case {name}"))
        .clone()
}

/// The answer `name` of Connected Devices, for a computer in `account`.
fn answer_for(name: &str, account: &str) -> Value {
    recorded_answer(CASES, name, account)
}

fn recorded_answer(recording: &str, name: &str, account: &str) -> Value {
    let case = recorded(recording, name);
    let method = s(&case["request"], "method").to_owned();
    let step = method.strip_prefix("callosum.join_").unwrap();
    let input = match (step, name) {
        ("enroll", "malformed") => json!({}),
        ("enroll", _) => {
            json!({"account_token": app_token(ACCOUNT), "signin_context": SIGNIN_CONTEXT})
        }
        _ => Value::Null,
    };
    let (reply, exit) = if case["error"].is_null() {
        (case["reply"].clone(), 0)
    } else if case["error"]["code"] == "fed_target_unavailable" {
        (json!({"error": case["error"]}), 4)
    } else {
        (json!({"error": case["error"]}), 3)
    };
    let reply = reply.to_string().replace(RECORDED_ACCOUNT, account);
    let mut answer = json!({"step": step, "input": input, "raw_reply": reply, "exit": exit});
    if step == "cancel" {
        answer["enrollment"] = json!(REQUEST);
    }
    answer
}

fn answer(name: &str) -> Value {
    answer_for(name, ACCOUNT)
}

/// Connected Devices isn't signed in, and has the command: it refuses the question for it, which
/// carries no sign-in.
fn missing(replay: &PairReplay) -> Vec<Value> {
    let mut script = not_joined(replay);
    script.push(answer("malformed"));
    script
}

fn not_joined(replay: &PairReplay) -> Vec<Value> {
    vec![
        step("status", Value::Null, json!({"state": "none"})),
        replay.material("https://rdv.cortexkit.io"),
        cancel(),
    ]
}

/// The ordinary sign-in of `ck account human-token`, to `account`.
fn sign_in(method: &'static str, account: &str) -> [Step; 2] {
    let page = match method {
        "google" => "https://www.google.com/device",
        _ => "https://github.com/login/device",
    };
    [
        Step::new(
            "POST",
            "/v1/login/start",
            json!({"login_handle": "login-handle", "user_code": "ABCD-1234",
                "verification_uri": page, "interval": 1, "expires_in": 600}),
        )
        .expect(move |request| assert_eq!(request.body(), &json!({"method": method}))),
        Step::new(
            "POST",
            "/v1/login/poll",
            json!({"status": "complete", "account_jwt": app_token(account),
                "signin_context": SIGNIN_CONTEXT}),
        ),
    ]
}

/// An account service that accepts this computer's key and then serves `later`.
fn account_with(later: impl IntoIterator<Item = Step>) -> StandIn {
    let mut steps = Vec::from(key_works(NEW_KEY_ID));
    steps.extend(later);
    StandIn::new(steps)
}

fn in_the_account() -> PairReplay {
    let replay = PairReplay::new();
    with_the_account_key(&replay);
    replay
}

fn with_dates(mut script: Vec<Value>) -> Vec<Value> {
    for step in &mut script {
        if step["step"] == "status" && step.get("with_waiting_date").is_none() {
            step["with_waiting_date"] = json!(true);
        }
    }
    script
}

/// `login --pair` in a terminal.
fn person(replay: &PairReplay, server: &StandIn, script: Vec<Value>) -> Command {
    fs::write(replay.script_path(), json!(with_dates(script)).to_string()).unwrap();
    let mut command = replay.cli(&server.base);
    command
        .args(["login", "--pair", "--no-browser"])
        .env("CK_ACCOUNT_TEST_ASSUME_TTY", "1");
    command
}

fn run(command: &mut Command, input: &str) -> (Option<i32>, String, String) {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // A run that asks nothing may have ended before this is written.
    let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
    let output = finished(child);
    let text = |bytes| String::from_utf8(bytes).unwrap();
    (
        output.status.code(),
        text(output.stdout),
        text(output.stderr),
    )
}

/// Where the vault looks for a waiting request, so neither the name nor the folder can change.
fn request_file(replay: &PairReplay) -> PathBuf {
    let account = replay.run._dir.path().join("cortexkit/account");
    account.join("connected-devices-request.json")
}

/// Leaves what a stopped run leaves whose request to join `account` still waits.
pub(super) fn save_request(replay: &PairReplay, account: &str, due: &str) -> PathBuf {
    let path = request_file(replay);
    let saved = json!({"account": account, "enrollment_id": REQUEST, "code": REQUEST_CODE,
        "activate_after_ms": due});
    write_secret_atomic(&path, saved.to_string().as_bytes()).unwrap();
    path
}

/// The account key is as it was, and the two secrets went nowhere but to Connected Devices.
fn assert_untouched(replay: &PairReplay, machine: &[u8], shown: &str) {
    assert_eq!(fs::read(&replay.run.paths.machine).unwrap(), machine);
    assert_eq!(
        super::start_again::vault_keys(replay),
        json!([MACHINE_KEY_ID])
    );
    assert_no_app_secret(shown);
    let mut folders = vec![replay.run._dir.path().to_owned()];
    while let Some(folder) = folders.pop() {
        for entry in fs::read_dir(folder).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                folders.push(path);
            } else if path != replay.ck {
                // This also covers the arguments of every call, which the stand-in writes down.
                assert_no_app_secret(&String::from_utf8_lossy(&fs::read(&path).unwrap()));
            }
        }
    }
}

#[test]
fn one_more_sign_in_signs_in_connected_devices() {
    for method in ["github", "google"] {
        let replay = in_the_account();
        let mut state = Machine::load(&replay.run.paths.machine).unwrap();
        state.signin_method = Some(method.into());
        state.save(&replay.run.paths.machine).unwrap();
        let machine = fs::read(&replay.run.paths.machine).unwrap();
        let server = account_with(sign_in(method, ACCOUNT));
        let mut script = missing(&replay);
        script.extend([permissions::supported_probe(), permissions::confirm(0)]);
        script.push(answer("it_joins_at_once"));
        // The first method is the one that this computer joined with.
        let (exit, stdout, stderr) = run(&mut person(&replay, &server, script), "1\n");
        assert_eq!(exit, Some(0), "{stdout}\n{stderr}");
        replay.finish_script();
        server.finish();
        assert!(
            stdout.find(ONE_MORE).unwrap() < stdout.find("Sign in with:").unwrap(),
            "{stdout}"
        );
        assert!(stdout.ends_with(FINAL_WORDS), "{stdout}");
        assert_eq!(permissions::probe_count(&replay), 1);
        assert!(!request_file(&replay).exists());
        assert_untouched(&replay, &machine, &format!("{stdout}{stderr}"));
    }
}

#[test]
fn returning_connected_devices_honors_paste_and_offers_the_browser_choice() {
    for (flag, answer, opens_browser) in [
        (Some("--paste"), "", false),
        (Some("--no-browser"), "", false),
        (None, "2\n", false),
        (None, "1\n", true),
    ] {
        let replay = in_the_account();
        let server = account_with(sign_in("github", ACCOUNT));
        let mut script = missing(&replay);
        script.push(answer_for("it_joins_at_once", ACCOUNT));
        fs::write(replay.script_path(), json!(with_dates(script)).to_string()).unwrap();
        let browser_log = replay.run._dir.path().join("browser.log");
        let mut command = replay.cli(&server.base);
        command
            .args(["login", "--pair", "--method", "github"])
            .args(flag)
            .env("CK_ACCOUNT_TEST_ASSUME_TTY", "1")
            .env("CK_ACCOUNT_TEST_BROWSER_LOG", &browser_log)
            .env("DISPLAY", ":0");
        let (exit, stdout, _) = run(&mut command, answer);
        assert_eq!(exit, Some(0), "returning sign-in did not finish");
        assert_eq!(
            stdout.contains("Where should the sign-in page open?"),
            flag.is_none()
        );
        assert_eq!(
            stdout.contains("Open this URL manually: https://github.com/login/device"),
            !opens_browser
        );
        assert_eq!(browser_log.exists(), opens_browser);
        replay.finish_script();
        server.finish();
    }
}

/// Connected Devices doesn't know the account of this computer's key. It would join any account
/// that the person signs in to, so it may not even hear of this sign-in.
#[test]
fn a_sign_in_to_another_account_never_reaches_connected_devices() {
    let replay = in_the_account();
    let machine = fs::read(&replay.run.paths.machine).unwrap();
    let server = account_with(sign_in("github", OTHER_ACCOUNT));
    let mut script = missing(&replay);
    script.extend([permissions::supported_probe(), permissions::confirm(0)]);
    let (exit, stdout, stderr) = run(&mut person(&replay, &server, script), "1\n");
    assert_eq!(exit, Some(1), "{stdout}\n{stderr}");
    let other = PairError::OtherAccountSignedIn {
        signed_in: OTHER_ACCOUNT.into(),
        computer: ACCOUNT.into(),
    };
    assert_eq!(stderr, format!("ck account: {other}\n"));
    assert!(stderr.contains(OTHER_ACCOUNT) && stderr.contains(ACCOUNT));
    assert_eq!(permissions::probe_count(&replay), 0);
    let left: Vec<Value> =
        serde_json::from_slice(&fs::read(replay.script_path()).unwrap()).unwrap();
    assert_eq!(
        left,
        [permissions::supported_probe(), permissions::confirm(0)]
    );
    assert_eq!(super::account_key::callosum_calls(&replay).len(), 4);
    server.finish();
    assert!(!request_file(&replay).exists());
    assert_untouched(&replay, &machine, &format!("{stdout}{stderr}"));
}

/// An older version doesn't have the command. The person learns the way by hand, and hasn't
/// signed in for nothing.
#[test]
fn an_older_connected_devices_leaves_the_steps_by_hand() {
    for exit in [1, 2] {
        let replay = in_the_account();
        let server = account_with([]);
        let mut script = not_joined(&replay);
        script.push(json!({"step": "enroll", "usage_error": true, "exit": exit}));
        let command = person(&replay, &server, script);
        let (exit, stdout, stderr) = run(&mut without_a_usable_temp_folder(command), "1\n");
        assert_eq!(exit, Some(3), "{stdout}\n{stderr}");
        assert_eq!(stderr, format!("ck account: {OTHER_HALF_MISSING}\n"));
        assert_eq!(stdout, "");
        replay.finish_script();
        server.finish();
    }
}

/// If Connected Devices can't answer, the person doesn't sign in for nothing either.
#[test]
fn a_stopped_connected_devices_ends_the_run_before_the_sign_in() {
    let replay = in_the_account();
    let server = account_with([]);
    let mut script = not_joined(&replay);
    script.push(join_error("enroll", json!({}), 4, "not_running", "stopped"));
    let (exit, stdout, stderr) = run(&mut person(&replay, &server, script), "1\n");
    assert_eq!(exit, Some(4), "{stdout}\n{stderr}");
    assert!(
        stderr.contains("Connected Devices is not running."),
        "{stderr}"
    );
    assert!(!stdout.contains(ONE_MORE), "{stdout}");
    replay.finish_script();
    server.finish();
}

#[test]
fn choosing_no_method_starts_no_sign_in() {
    let replay = in_the_account();
    let server = account_with([]);
    let (exit, _, stderr) = run(&mut person(&replay, &server, missing(&replay)), "\n");
    assert_eq!(exit, Some(1));
    assert!(stderr.contains("no new sign-in was started"), "{stderr}");
    replay.finish_script();
    server.finish();
}

/// What a person reads about each refusal of the sign-in, and the exit code.
#[test]
fn every_refusal_of_the_sign_in_is_said_in_words() {
    let said = |error: PairError| error.to_string();
    let stop = "Don't sign in on this computer, and ask for help at cortexkit.io/support.";
    let own = answer("a_persons_own_request_waits");
    let mut own_status = own.clone();
    own_status["step"] = json!("status");
    own_status["input"] = Value::Null;
    for (script, text, exit) in [
        (
            vec![answer_for("this_computer_is_signed_in", OTHER_ACCOUNT)],
            ELSEWHERE.to_owned(),
            3,
        ),
        // Only `join status` tells a person's own request from one that this program can finish.
        (vec![own, own_status], said(PairError::OwnRequestWaits), 3),
        (
            vec![answer("a_join_of_the_whole_computer_has_begun")],
            said(PairError::WaitsForAnother),
            3,
        ),
        (
            vec![answer("the_account_is_full")],
            said(PairError::TooManyDevices),
            1,
        ),
        (
            vec![answer("the_service_is_busy")],
            said(PairError::ServiceBusy),
            4,
        ),
        (vec![answer("the_account_has_another_key")], stop.into(), 3),
        // The join-enroll-v1 message suggested accepting a changed key. Both
        // versions must stop sign-in and direct the person to support instead.
        (
            vec![recorded_answer(
                EARLIER_CASES,
                "the_account_has_another_key",
                ACCOUNT,
            )],
            stop.into(),
            3,
        ),
        (
            vec![answer("the_accounts_key_is_not_proven")],
            said(PairError::AnswerNotProven),
            3,
        ),
        // Without words of their own, these keep their code, which is the only clue.
        (
            vec![answer("the_sign_in_is_of_another_account")],
            "(mismatch): This version of ck account doesn't know the reason.".into(),
            3,
        ),
        (
            vec![answer("not_a_sign_in")],
            "(invalid_request): This version of ck account doesn't know the reason.".into(),
            3,
        ),
    ] {
        let replay = in_the_account();
        let machine = fs::read(&replay.run.paths.machine).unwrap();
        let server = account_with(sign_in("github", ACCOUNT));
        let mut steps = missing(&replay);
        // A refused sign-in is the same one that was asked for.
        steps.extend(script.into_iter().map(|mut step| {
            if step["step"] == "enroll" {
                step["input"] = answer("it_joins_at_once")["input"].clone();
            }
            step
        }));
        let (ended, stdout, stderr) = run(&mut person(&replay, &server, steps), "1\n");
        assert!(stderr.contains(&text), "{text}\n{stdout}\n{stderr}");
        assert!(!format!("{stdout}{stderr}").contains("accept-new-key"));
        assert_eq!(ended, Some(exit), "{stderr}");
        assert!(!stdout.contains(FINAL_WORDS), "{stdout}");
        replay.finish_script();
        server.finish();
        assert!(!request_file(&replay).exists());
        assert_untouched(&replay, &machine, &format!("{stdout}{stderr}"));
    }
}

/// Connected Devices joined the same account in another way while the person signed in.
#[test]
fn connected_devices_that_joined_meanwhile_is_a_success() {
    let replay = in_the_account();
    let server = account_with(sign_in("github", ACCOUNT));
    let mut script = missing(&replay);
    script.push(answer("this_computer_is_signed_in"));
    let (exit, stdout, stderr) = run(&mut person(&replay, &server, script), "1\n");
    assert_eq!(exit, Some(0), "{stdout}\n{stderr}");
    assert!(stdout.ends_with(FINAL_WORDS), "{stdout}");
    replay.finish_script();
    server.finish();
}

/// The first question already tells where Connected Devices is, so the person isn't asked to sign
/// in.
#[test]
fn what_is_known_before_the_sign_in_asks_for_none() {
    let mut own = answer("a_persons_own_request_waits");
    own["step"] = json!("status");
    own["input"] = Value::Null;
    let replay = PairReplay::new();
    let none = step("status", Value::Null, json!({"state": "none"}));
    for (script, exit, text) in [
        (
            vec![answer("status_after_the_approval")],
            0,
            "already in your account",
        ),
        (
            vec![answer("status_once_it_has_joined")],
            0,
            "already in your account",
        ),
        (
            vec![none, joined_in(&replay, ACCOUNT)],
            0,
            "already in your account",
        ),
        (
            vec![answer_for("status_once_it_has_joined", OTHER_ACCOUNT)],
            3,
            ELSEWHERE,
        ),
        (vec![own], 3, "`ck callosum enroll --resume`"),
    ] {
        let replay = in_the_account();
        // Whatever Connected Devices says here, the request that this file is about is over.
        let saved = save_request(&replay, ACCOUNT, DUE);
        let server = account_with([]);
        let (ended, stdout, stderr) = run(&mut person(&replay, &server, script), "1\n");
        assert_eq!(ended, Some(exit), "{stdout}\n{stderr}");
        assert!(format!("{stdout}{stderr}").contains(text), "{stderr}");
        assert!(!stdout.contains(ONE_MORE), "{stdout}");
        assert!(!stdout.contains("ck account login --pair"), "{stdout}");
        assert!(!saved.exists());
        replay.finish_script();
        server.finish();
    }
}

/// The person hears that the request they waited for is over, and only if it was that one.
#[test]
fn a_request_that_ended_since_the_last_run_is_named_before_the_new_sign_in() {
    let over = "The last request to sign in Connected Devices is over without an approval.";
    for name in [
        "status_after_the_cancel",
        "status_after_another_device_refused_it",
    ] {
        for had_saved_it in [true, false] {
            let replay = in_the_account();
            if had_saved_it {
                save_request(&replay, ACCOUNT, DUE);
            }
            let server = account_with([]);
            let mut script = missing(&replay);
            script[0] = answer(name);
            let (exit, stdout, _) = run(&mut person(&replay, &server, script), "\n");
            assert_eq!(exit, Some(1));
            assert_eq!(stdout.contains(over), had_saved_it, "{stdout}");
            assert!(stdout.contains(ONE_MORE), "{stdout}");
            assert!(!request_file(&replay).exists());
            replay.finish_script();
            server.finish();
        }
    }
}

/// Reads what the run shows up to and including the line with `last`.
pub(super) fn shown_until(stream: &Stream, last: &str) -> String {
    let mut shown = String::new();
    while !shown.contains(last) {
        let line = stream
            .lines
            .recv_timeout(Duration::from_secs(20))
            .unwrap_or_else(|error| panic!("waiting for {last:?}: {error}: {shown}"));
        shown.push_str(&line);
    }
    shown
}

/// Ctrl-C in the terminal of a waiting run.
pub(super) fn interrupt(mut stream: Stream) {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        // SAFETY: the child is still ours to signal, because nobody has waited for it.
        let sent = unsafe { libc::kill(stream.child.id() as libc::pid_t, libc::SIGINT) };
        assert_eq!(sent, 0);
        assert_eq!(
            wait_for_exit(&mut stream.child).signal(),
            Some(libc::SIGINT)
        );
    }
    #[cfg(not(unix))]
    {
        stream.child.kill().unwrap();
        stream.child.wait().unwrap();
    }
}

/// The person closes the terminal while the request waits. Later runs show the same code again
/// and ask for no sign-in, and the last one sees the approval.
#[test]
fn a_waiting_request_survives_ctrl_c_and_goes_on_without_a_new_sign_in() {
    let replay = in_the_account();
    let machine = fs::read(&replay.run.paths.machine).unwrap();
    let server = account_with(sign_in("github", ACCOUNT));
    let mut script = missing(&replay);
    script.push(answer("it_waits_for_approval"));
    let mut stream = Stream::start(&mut person(&replay, &server, script));
    stream.write("1\n");
    let code = format!("  Code: {REQUEST_CODE}\n");
    let shown = shown_until(&stream, &code);
    // It was saved before it was shown.
    let file = request_file(&replay);
    platform::assert_private_file(&file);
    let saved: Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
    assert_eq!(
        saved,
        json!({"account": ACCOUNT, "enrollment_id": REQUEST, "code": REQUEST_CODE,
            "activate_after_ms": "172801000"})
    );
    let shown = shown + &shown_until(&stream, WITHDRAW);
    assert!(shown.contains("It joins by itself"), "{shown}");
    interrupt(stream);
    replay.finish_script();
    server.finish();
    assert_untouched(&replay, &machine, &shown);

    for resume in [false, true] {
        let server = account_with([]);
        let script = vec![answer("status_while_it_waits")];
        let mut command = person(&replay, &server, script);
        if resume {
            command.arg("--resume");
        }
        let stream = Stream::start(&mut command);
        let shown = shown_until(&stream, WITHDRAW);
        assert!(shown.contains(&code), "{shown}");
        assert!(!shown.contains(ONE_MORE), "{shown}");
        interrupt(stream);
        replay.finish_script();
        server.finish();
        assert!(file.exists());
    }

    // Keep the interruptible waits above real. On the final run, record the delay
    // before the second status request rather than spending that minute in CI.
    let server = account_with([]);
    let script = vec![
        answer("status_while_it_waits"),
        answer("status_after_the_approval"),
    ];
    let waits = replay.run._dir.path().join("waits");
    let mut command = person(&replay, &server, script);
    command.env("CK_ACCOUNT_TEST_WAIT_LOG", &waits);
    let (exit, stdout, stderr) = run(&mut command, "");
    assert_eq!(exit, Some(0), "{stdout}\n{stderr}");
    assert!(stdout.ends_with(FINAL_WORDS), "{stdout}");
    let seconds: u64 = fs::read_to_string(waits).unwrap().trim().parse().unwrap();
    assert!((48..=72).contains(&seconds), "one minute with jitter");
    replay.finish_script();
    server.finish();
    assert!(!file.exists());
    assert_untouched(&replay, &machine, &format!("{stdout}{stderr}"));
}

/// Another program made the request, or the file is lost. Then the code isn't known here, and
/// the person reads what they can do. A file about another request isn't shown.
#[test]
fn a_waiting_request_without_its_code_goes_on_too() {
    for after_the_sign_in in [true, false] {
        for file in ["none", "unreadable", "another request"] {
            let replay = in_the_account();
            let path = request_file(&replay);
            match file {
                "unreadable" => write_secret_atomic(&path, b"not JSON").unwrap(),
                "another request" => {
                    let other = fs::read_to_string(save_request(&replay, ACCOUNT, DUE)).unwrap();
                    let other = other.trim_end().replace(REQUEST, OTHER_REQUEST);
                    write_secret_atomic(&path, other.as_bytes()).unwrap();
                }
                _ => {}
            }
            let (server, script) = if after_the_sign_in {
                let mut script = missing(&replay);
                script.extend([answer("it_waits_already"), answer("status_while_it_waits")]);
                (account_with(sign_in("github", ACCOUNT)), script)
            } else {
                (account_with([]), vec![answer("status_while_it_waits")])
            };
            let mut stream = Stream::start(&mut person(&replay, &server, script));
            if after_the_sign_in {
                stream.write("1\n");
            }
            let shown = shown_until(&stream, "`ck callosum join cancel`");
            assert!(!shown.contains("Code:"), "{shown}");
            interrupt(stream);
            assert!(!path.exists(), "{file}");
            replay.finish_script();
            server.finish();
        }
    }
}

/// Apps read these answers, so nothing about them changes, also if a request waits. `--resume`
/// never starts a sign-in, whoever runs it.
#[test]
fn without_a_person_nothing_is_signed_in() {
    let waiting = |replay: &PairReplay| {
        let mut refusal = answer("it_waits_already");
        refusal["step"] = json!("material");
        refusal["input"] = json!({"machine_key_id": replay.key_id});
        vec![answer("status_while_it_waits"), refusal]
    };
    let waits = "Connected Devices refused this step (already_waiting): Another request of this computer is still waiting.";
    for in_a_terminal in [true, false] {
        for (request, text) in [(false, OTHER_HALF_MISSING), (true, waits)] {
            let replay = in_the_account();
            save_request(&replay, ACCOUNT, DUE);
            let server = account_with([]);
            let script = if request {
                waiting(&replay)
            } else {
                not_joined(&replay)
            };
            let mut command =
                without_a_usable_temp_folder(replay.command(&server.base, script, None));
            if in_a_terminal {
                command.env("CK_ACCOUNT_TEST_ASSUME_TTY", "1");
            }
            Stream::start(&mut command).finish(vec![refused("connected_devices_refused", text)], 3);
            replay.finish_script();
            server.finish();
        }
    }

    // The same without --json, for a script that a person reads later.
    for (resume, text, exit) in [
        (false, OTHER_HALF_MISSING, 3),
        (true, "This computer has no request to go on with.", 1),
    ] {
        for in_a_terminal in [true, false] {
            if in_a_terminal && !resume {
                continue;
            }
            let replay = in_the_account();
            let server = account_with([]);
            let mut script = not_joined(&replay);
            // Only a terminal waits for Connected Devices and needs its updated date.
            script[0]["with_waiting_date"] = json!(in_a_terminal);
            let mut command = without_a_usable_temp_folder(person(&replay, &server, script));
            if !in_a_terminal {
                command.env_remove("CK_ACCOUNT_TEST_ASSUME_TTY");
            }
            if resume {
                command.arg("--resume");
            }
            let (ended, stdout, stderr) = run(&mut command, "1\n");
            assert_eq!(ended, Some(exit), "{stdout}\n{stderr}");
            assert!(stderr.contains(text), "{stderr}");
            assert_eq!(stdout, "");
            replay.finish_script();
            server.finish();
        }
    }
}

/// The vault starts this for the saved request. It asks once, reports with the states that a
/// request for the account key has, and asks nothing on a computer without the file.
#[test]
fn the_quiet_run_finishes_a_waiting_request() {
    let unavailable = || join_error("status", Value::Null, 4, "not_running", "stopped");
    let of_another_request = || {
        let mut other = answer("status_while_it_waits");
        other["raw_reply"] = json!(s(&other, "raw_reply").replace(REQUEST, OTHER_REQUEST));
        other
    };
    for (script, sample, stays) in [
        (vec![answer("status_while_it_waits")], "waiting", true),
        (vec![answer("status_after_the_approval")], "finished", false),
        (vec![answer("status_after_the_cancel")], "cancelled", true),
        (
            vec![answer("status_after_another_device_refused_it")],
            "cancelled",
            true,
        ),
        (vec![unavailable()], "unreachable", true),
        (vec![of_another_request()], "none", false),
        (
            vec![step("status", Value::Null, json!({"state": "none"}))],
            "none",
            false,
        ),
        (
            vec![answer_for("status_once_it_has_joined", OTHER_ACCOUNT)],
            "none",
            false,
        ),
    ] {
        let replay = in_the_account();
        let machine = fs::read(&replay.run.paths.machine).unwrap();
        let server = StandIn::new(vec![]);
        // Without the file, nothing is asked, also not on a computer that joined long ago.
        super::finish::run_quiet(&replay, &server, vec![], "none");
        let file = save_request(&replay, ACCOUNT, DUE);
        super::finish::run_quiet(&replay, &server, with_dates(script), sample);
        assert_eq!(file.exists(), stays, "{sample}");
        assert_eq!(fs::read(&replay.run.paths.machine).unwrap(), machine);
        server.finish();
    }

    // Nobody could look, so the vault has to ask again.
    let refused = |reason: &str| {
        let mut refused = join_error("status", Value::Null, 3, "fed_join_refused", "no");
        refused["reply"]["error"]["detail"] = json!({"reason": reason});
        refused
    };
    let deleted = join_error("status", Value::Null, 3, "account_deleted", "deleted");
    for (unreadable, script) in [
        (Some(false), vec![]),
        (Some(true), vec![]),
        (None, vec![refused("made_up_later")]),
        (None, vec![refused("account_key_mismatch")]),
        (None, vec![deleted]),
    ] {
        let replay = in_the_account();
        let file = save_request(&replay, ACCOUNT, DUE);
        if let Some(machine) = unreadable {
            let path = if machine {
                &replay.run.paths.machine
            } else {
                &file
            };
            write_secret_atomic(path, b"not JSON").unwrap();
        }
        let server = StandIn::new(vec![]);
        super::finish::run_quiet(&replay, &server, with_dates(script), "unreachable");
        assert!(file.exists());
        server.finish();
    }

    // The file is of another account, or there is no account key that it belongs to.
    for (account, has_key) in [(OTHER_ACCOUNT, true), (ACCOUNT, false)] {
        let replay = PairReplay::new();
        if has_key {
            with_the_account_key(&replay);
        }
        let file = save_request(&replay, account, DUE);
        let server = StandIn::new(vec![]);
        super::finish::run_quiet(&replay, &server, vec![], "none");
        assert!(file.exists());
        server.finish();
    }
}

fn pending_at(date: &str) -> Value {
    step(
        "status",
        Value::Null,
        json!({
            "state":"pending", "enrollment_id": REQUEST, "activate_after_ms": date,
        }),
    )
}

#[test]
fn a_connected_devices_wait_updates_only_the_date_and_keeps_the_same_code() {
    let replay = in_the_account();
    let server = account_with([]);
    let path = save_request(&replay, ACCOUNT, DUE);
    let dates = ["1924519200000", "1924951200000", "1924524600000"];
    let mut script: Vec<_> = dates
        .iter()
        .flat_map(|date| [pending_at(date), pending_at(date)])
        .collect();
    script.push(answer("status_after_the_approval"));
    let mut command = person(&replay, &server, script);
    command.env(
        "CK_ACCOUNT_TEST_WAIT_LOG",
        replay.run._dir.path().join("waits"),
    );
    command.env("CK_ACCOUNT_TEST_NOW_MS", "1790000000000");
    let (exit, stdout, stderr) = run(&mut command, "");
    assert_eq!(exit, Some(0), "{stdout}\n{stderr}");
    assert_eq!(stdout.matches(REQUEST_CODE).count(), 1);
    let rendered = |date: &str| cortexkit_account_cli::notice::local_moment(date.parse().unwrap());
    assert!(!stdout.contains(&rendered(DUE)));
    let mut rest = stdout.as_str();
    for date in dates {
        let value = rendered(date);
        assert_eq!(stdout.matches(&value).count(), 1, "{stdout}");
        rest = rest.split_once(&value).unwrap().1;
    }
    assert!(!path.exists());
    replay.finish_script();
    server.finish();
}

/// The recorded answers in the order in which a person can meet them. An answer without a date
/// and one that failed leave the shown date as it is.
#[test]
fn the_recorded_waiting_dates_are_shown_once_each() {
    let dated = |name: &str| recorded_answer(DATE_CASES, name, ACCOUNT);
    let replay = in_the_account();
    let server = account_with([]);
    save_request(&replay, ACCOUNT, DUE);
    let script = vec![
        dated("initial_date"),
        dated("date_moves_later"),
        dated("saved_date_during_floor"),
        dated("missing_cloud_date"),
        dated("date_moves_earlier"),
        dated("legacy_pending"),
        answer("status_after_the_approval"),
    ];
    let mut command = person(&replay, &server, script);
    command.env(
        "CK_ACCOUNT_TEST_WAIT_LOG",
        replay.run._dir.path().join("waits"),
    );
    command.env("CK_ACCOUNT_TEST_NOW_MS", "1000");
    let (exit, stdout, stderr) = run(&mut command, "");
    assert_eq!(exit, Some(0), "{stdout}\n{stderr}");
    assert_eq!(stdout.matches(REQUEST_CODE).count(), 1);
    let mut rest = stdout.as_str();
    for name in ["initial_date", "date_moves_later", "date_moves_earlier"] {
        let date = s(&recorded(DATE_CASES, name)["reply"], "activate_after_ms").to_owned();
        let shown = cortexkit_account_cli::notice::local_moment(date.parse().unwrap());
        assert_eq!(stdout.matches(&shown).count(), 1, "{name}: {stdout}");
        rest = rest.split_once(&shown).unwrap().1;
    }
    replay.finish_script();
    server.finish();
}

#[test]
fn only_an_old_helpers_argument_refusal_allows_a_plain_status_retry() {
    let usage = "ck-callosum: unexpected argument \"--with-waiting-date\"\nRun 'ck callosum join status --help' for usage.";
    for (exit, stdout, stderr, fallback) in [
        (1, None, usage, true),
        (1, Some(""), usage, false), // A blank line is still output.
        (1, Some("{}"), usage, false),
        (2, None, usage, false),
        (1, None, "helper stopped", false),
        (1, None, "", false),
    ] {
        let replay = in_the_account();
        let server = StandIn::new(vec![]);
        save_request(&replay, ACCOUNT, DUE);
        let mut script = vec![json!({"step":"status", "usage_error":true, "exit":exit,
            "stdout":stdout, "stderr":stderr, "with_waiting_date":true})];
        if fallback {
            script.push(answer("status_while_it_waits"));
        }
        super::finish::run_quiet(
            &replay,
            &server,
            script,
            if fallback { "waiting" } else { "unreachable" },
        );
        server.finish();
    }
}

#[test]
fn quiet_completion_uses_only_a_valid_date_on_the_saved_request() {
    for (date, sample) in [
        (DUE, "waiting"),
        ("-1", "unreachable"),
        ("later", "unreachable"),
    ] {
        let replay = in_the_account();
        let server = StandIn::new(vec![]);
        save_request(&replay, ACCOUNT, "1924519200000");
        super::finish::run_quiet(&replay, &server, with_dates(vec![pending_at(date)]), sample);
        server.finish();
    }
}

/// `ck account devices cancel` withdraws this request, too, if Connected Devices says that it
/// still waits.
#[test]
fn a_waiting_request_is_withdrawn_on_its_own_computer() {
    let replay = in_the_account();
    let machine = fs::read(&replay.run.paths.machine).unwrap();
    let file = save_request(&replay, ACCOUNT, DUE);
    let server = StandIn::new(vec![]);
    // Once before the question and once after it, because the answer can take long.
    let waits = || answer("status_while_it_waits");
    let script = vec![waits(), waits(), answer("cancel")];
    let output = super::halves::withdraw(&replay, &server, script);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let shown = String::from_utf8_lossy(&output.stdout);
    assert!(shown.contains("The request is withdrawn."), "{shown}");
    assert!(!file.exists());
    assert_eq!(fs::read(&replay.run.paths.machine).unwrap(), machine);

    let other = || {
        let mut other = waits();
        other["raw_reply"] = json!(s(&other, "raw_reply").replace(REQUEST, OTHER_REQUEST));
        other
    };
    for (script, text, stays) in [
        (
            vec![answer("status_after_the_approval")],
            "has joined your account already",
            false,
        ),
        (
            vec![answer("status_after_the_cancel")],
            "has no request that waits",
            false,
        ),
        (vec![other()], "has no request that waits", false),
        // Another request took its place while the question was open.
        (vec![waits(), other()], "that one was left alone", true),
        (
            vec![join_error(
                "status",
                Value::Null,
                4,
                "not_running",
                "stopped",
            )],
            "nothing was withdrawn",
            true,
        ),
    ] {
        save_request(&replay, ACCOUNT, DUE);
        let output = super::halves::withdraw(&replay, &server, script);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let shown = String::from_utf8_lossy(&output.stderr);
        assert!(shown.contains(text), "{shown}");
        assert_eq!(file.exists(), stays, "{text}");
    }
    server.finish();
}

/// A Connected Devices that can be told the request stops no other one, also if another one took
/// the place after the question. An older one refuses the option before it does anything, and is
/// then asked the old way.
#[test]
fn only_the_named_request_is_stopped_and_an_older_connected_devices_still_works() {
    let recorded = |name: &str| {
        let all: Value =
            serde_json::from_str(include_str!("../fixtures/join-cancel-v1/cases.json")).unwrap();
        let cases = all["cases"].as_array().unwrap();
        let case = cases.iter().find(|case| case["name"] == name).unwrap();
        let mut step = cancel_request(&json!(REQUEST));
        if case["error"].is_null() {
            step["reply"] = case["reply"].clone();
        } else {
            step["reply"] = json!({"error": case["error"]});
            step["exit"] = json!(3);
        }
        step
    };
    let old = |exit: i32, stdout: Option<&str>, diagnostic: &str| {
        json!({"step": "cancel", "enrollment": REQUEST, "usage_error": true,
               "exit": exit, "stdout": stdout, "stderr": diagnostic})
    };
    let usage = "ck-callosum: unexpected argument \"--enrollment\"\nRun 'ck callosum join cancel --help' for usage.";
    let waits = || answer("status_while_it_waits");
    let mut another = waits();
    another["raw_reply"] = json!(another["raw_reply"]
        .as_str()
        .unwrap()
        .replace(REQUEST, OTHER_REQUEST));
    let uncertain = Some("may still wait to join");
    let mut unavailable = join_error("cancel", Value::Null, 4, "not_running", "stopped");
    unavailable["enrollment"] = json!(REQUEST);
    for (stop, left) in [
        (vec![recorded("this_join_waits")], None),
        (vec![recorded("none_waits")], None),
        (vec![old(1, None, usage), waits(), cancel()], None),
        (vec![old(1, None, usage), another], uncertain),
        (vec![old(1, None, "ck: broken pipe")], uncertain),
        (vec![old(1, Some("{}"), usage)], uncertain),
        (vec![old(2, None, usage)], uncertain),
        (vec![old(101, None, "panic")], uncertain),
        (
            vec![recorded("another_join_waits")],
            Some("that one was left alone"),
        ),
        (
            vec![recorded("the_saved_request_cannot_be_read")],
            Some("that one was left alone"),
        ),
        (vec![unavailable], Some("may still wait to join")),
    ] {
        let replay = in_the_account();
        save_request(&replay, ACCOUNT, DUE);
        let server = StandIn::new(vec![]);
        let mut script = vec![waits(), waits()];
        script.extend(stop);
        let expected_calls = script.len();
        let output = super::halves::withdraw(&replay, &server, script);
        assert_eq!(
            super::account_key::callosum_calls(&replay).len(),
            expected_calls
        );
        assert_eq!(output.status.success(), left.is_none(), "{output:?}");
        let shown = String::from_utf8_lossy(&output.stderr);
        assert!(left.is_none_or(|left| shown.contains(left)), "{shown}");
        server.finish();
    }
}

/// The account is deleted, so nobody could finish the request any more.
#[test]
fn forget_stops_a_waiting_request_of_the_deleted_account_only() {
    for own in [true, false] {
        let replay = in_the_account();
        let account = if own { ACCOUNT } else { OTHER_ACCOUNT };
        let file = save_request(&replay, account, DUE);
        let server = StandIn::new(vec![Step::new(
            "POST",
            "/v1/machine/token/challenge",
            Value::Null,
        )
        .refusal(403, "account_deleted")]);
        let script = if own {
            vec![answer("status_while_it_waits"), answer("cancel")]
        } else {
            vec![]
        };
        let output = super::finish::forget(&replay, &server, script);
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        assert!(!replay.run.paths.machine.exists());
        assert_eq!(file.exists(), !own);
        let shown = String::from_utf8_lossy(&output.stdout);
        assert_eq!(
            shown.contains("belongs to another account or key"),
            !own,
            "{shown}"
        );
        server.finish();
    }
}

/// Answers `join status` from a list. Nothing else may be asked during a wait.
struct Answers(RefCell<Vec<Result<JoinStatus, StepError>>>);

impl JoinSteps for Answers {
    fn material(&self, _: &str) -> Result<Material, StepError> {
        unreachable!("a request waits")
    }
    fn device_copy(&self) -> Result<Option<DeviceCopy>, StepError> {
        unreachable!("a request waits")
    }
    fn proofs(&self, _: &ProofRequest) -> Result<Proofs, StepError> {
        unreachable!("a request waits")
    }
    fn adopt(&self, _: &Zeroizing<Vec<u8>>) -> Result<Adopted, StepError> {
        unreachable!("a request waits")
    }
    fn status(&self) -> Result<JoinStatus, StepError> {
        self.0.borrow_mut().remove(0)
    }
    fn cancel(&self) -> Result<(), StepError> {
        unreachable!("a wait never cancels")
    }
}

/// Takes no time to wait, and keeps the waits and what the person reads.
#[derive(Default)]
struct Watched {
    waits: RefCell<Vec<u64>>,
    shown: RefCell<String>,
}

impl Terminal for Watched {
    fn prompt(&self, _: &str) -> Result<String, DevicesError> {
        Err(DevicesError::NeedsTerminal)
    }
    fn now_ms(&self) -> u64 {
        machine::now_ms()
    }
    fn show(&self, text: &str) {
        self.shown.borrow_mut().push_str(text);
    }
    async fn wait(&self, seconds: u64) {
        self.waits.borrow_mut().push(seconds);
    }
    fn enrollment_progress(
        &self,
        progress: machine::EnrollmentProgress<'_>,
    ) -> Result<(), machine::Error> {
        if let machine::EnrollmentProgress::Notice(line) = progress {
            self.show(line);
        }
        Ok(())
    }
}

fn state(state: &str, request: &str, account: Option<&str>) -> Result<JoinStatus, StepError> {
    Ok(JoinStatus {
        state: state.into(),
        enrollment_id: Some(request.into()),
        account: account.map(str::to_owned),
    })
}

fn waits() -> Result<JoinStatus, StepError> {
    state("pending", REQUEST, None)
}

fn no_answer() -> Result<JoinStatus, StepError> {
    Err(StepError::Unavailable {
        code: "not_running".into(),
        message: "Connected Devices is not running.".into(),
        helper_replied: true,
    })
}

fn refuses(code: &str) -> Result<JoinStatus, StepError> {
    Err(StepError::Refused {
        code: code.into(),
        message: "m".into(),
        detail: None,
    })
}

/// Goes on with the waiting request, whose file was saved, through `answers`.
async fn goes_on(
    answers: Vec<Result<JoinStatus, StepError>>,
) -> (Result<(), PairError>, Watched, bool) {
    let replay = PairReplay::new();
    let path = save_request(&replay, ACCOUNT, DUE);
    let mut all = vec![waits()];
    all.extend(answers);
    let join = Answers(RefCell::new(all));
    let standing = join_enroll::standing(&join, MACHINE_KEY_ID, ACCOUNT, &path).unwrap();
    let Standing::Waits(request) = standing else {
        panic!("the request waits");
    };
    let watched = Watched::default();
    let result = join_enroll::wait(
        &join,
        ACCOUNT,
        &request,
        &path,
        &watched,
        join_enroll::WaitFor::Approval,
    )
    .await;
    assert!(join.0.borrow().is_empty(), "every answer was asked for");
    (result, watched, path.exists())
}

#[tokio::test]
async fn the_wait_asks_every_minute_and_outlasts_a_stopped_connected_devices() {
    let (result, watched, saved) = goes_on(vec![
        waits(),
        no_answer(),
        no_answer(),
        waits(),
        no_answer(),
        state("active", REQUEST, Some(ACCOUNT)),
    ])
    .await;
    result.unwrap();
    assert!(!saved);
    let waited = watched.waits.borrow();
    assert_eq!(waited.len(), 6, "a wait comes before every question");
    // One minute, with the jitter of every other wait for an approval.
    assert!(
        waited.iter().all(|wait| (48..=72).contains(wait)),
        "{waited:?}"
    );
    let shown = watched.shown.borrow();
    assert_eq!(shown.matches(REQUEST_CODE).count(), 1, "{shown}");
    // Told once for each time without an answer.
    assert_eq!(shown.matches("The request is safe").count(), 2, "{shown}");
}

#[tokio::test]
async fn the_wait_ends_with_the_request() {
    for (last, expected) in [
        (state("active", REQUEST, Some(OTHER_ACCOUNT)), "elsewhere"),
        (state("pending", OTHER_REQUEST, None), "another request"),
        (state("none", REQUEST, None), "over"),
        (refuses("ended"), "over"),
        (refuses("already_waiting"), "own request"),
    ] {
        let (result, _, saved) = goes_on(vec![last]).await;
        let ended = match result.unwrap_err() {
            PairError::Machine(machine::Error::ConnectedDevicesElsewhere) => "elsewhere",
            PairError::WaitsForAnother => "another request",
            PairError::RequestOver => "over",
            PairError::OwnRequestWaits => "own request",
            error => panic!("{expected}: {error}"),
        };
        assert_eq!(ended, expected);
        assert!(!saved, "{expected}");
    }
    // A reason that this version doesn't know leaves open whether the request still waits.
    let (result, _, saved) = goes_on(vec![refuses("made_up_later")]).await;
    assert!(matches!(
        result.unwrap_err(),
        PairError::Step(StepError::Refused { .. })
    ));
    assert!(saved);
}

#[test]
fn the_recorded_cases_match_their_checksums() {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    for dir in [
        "join-enroll-v1",
        "join-enroll-v2",
        "join-cancel-v1",
        "join-copy-v1",
        "join-waiting-date-v1",
    ]
    .map(|name| fixtures.join(name))
    {
        let sums = fs::read_to_string(dir.join("SHA256SUMS")).unwrap();
        let mut pinned = Vec::new();
        for line in sums.lines() {
            let (expected, name) = line.split_once("  ").unwrap();
            let bytes = fs::read(dir.join(name)).unwrap();
            assert_eq!(expected, hex(&Sha256::digest(bytes)), "{name}");
            pinned.push(name);
        }
        assert_eq!(pinned, ["README.md", "cases.json"]);
    }
    let all: Value = serde_json::from_str(CASES).unwrap();
    for case in all["cases"].as_array().unwrap() {
        standin::exactly(
            case,
            if case["error"].is_null() {
                &["name", "reply", "request"]
            } else {
                &["error", "name", "request"]
            },
        );
    }
}
