//! `ck account login --pair` in a terminal, without --json, asks the same two
//! questions as a plain login, after any earlier request is resumed and before
//! Connected Devices stages anything. `--pair --json` never asks.

use super::*;

const WHERE: &str = "Where should the sign-in page open?";
const WHICH: &str = "Sign in with:";
const LINK_STEPS: &str = "To sign in on another device:";

/// A terminal `login --pair` run with Connected Devices following `steps`.
pub(super) fn run_in_terminal(
    replay: &PairReplay,
    base: &str,
    steps: Vec<Value>,
    input: &str,
) -> Output {
    let mut child = terminal_command(replay, base, steps)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // Dropping the handle closes stdin, so a question without an answer reads end of input.
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    finished(child)
}

fn terminal_command(replay: &PairReplay, base: &str, steps: Vec<Value>) -> Command {
    fs::write(replay.script_path(), json!(steps).to_string()).unwrap();
    let mut command = replay.cli(base);
    command
        .args(["login", "--pair"])
        .env(
            "CK_ACCOUNT_TEST_SYSTEM_NAME",
            s(replay.replay.computer(), "name"),
        )
        .env("CK_BIN", &replay.ck)
        .env("CK_ACCOUNT_TEST_ASSUME_TTY", "1")
        .env("DISPLAY", ":0")
        .env(
            "CK_ACCOUNT_TEST_BROWSER_LOG",
            replay.run._dir.path().join("browser.log"),
        );
    command
}

pub(super) fn paste_start(replay: &PairReplay) -> Step {
    let flow_id = replay.replay.flow_id();
    let token = URL_SAFE_NO_PAD.encode([29; 32]);
    Step::new("POST", "/v1/machine/enroll/start", Value::Null).reply_with(move |req| {
        let base = format!("http://{}", req.header("host").unwrap());
        json!({
            "flow_id": flow_id, "open_token": token,
            "approval_url": approval_url(&base, &flow_id, &token),
            "comparison_phrase": PHRASE, "expires_at_ms": machine::now_ms() + 120_000,
            "paste_user_code": "ABCD-EFGH"
        })
    })
}

#[cfg(target_os = "linux")]
#[test]
fn opening_here_launches_the_browser_once_without_a_second_enter_prompt() {
    let replay = PairReplay::new();
    let fresh = Fresh::new(&replay, true, start_again::join_steps(&replay));
    let browser = replay.run._dir.path().join("browser.log");
    let script = json!([
        replay.material(&fresh.server.base),
        no_copy(),
        replay.proofs(),
        replay.adopt(),
        replay.status("pending"),
        replay.status("active"),
    ]);
    fs::write(replay.script_path(), script.to_string()).unwrap();
    let mut stream = Stream::start(
        replay
            .cli(&fresh.server.base)
            .args(["login", "--pair", "--account", ACCOUNT])
            .env(
                "CK_ACCOUNT_TEST_SYSTEM_NAME",
                s(replay.replay.computer(), "name"),
            )
            .env("CK_BIN", &replay.ck)
            .env("CK_ACCOUNT_TEST_ASSUME_TTY", "1")
            .env("CK_ACCOUNT_TEST_BROWSER_LOG", &browser)
            .env_remove("DISPLAY")
            .env("WAYLAND_DISPLAY", "wayland-0"),
    );
    stream.write("1\n1\n");
    drop(stream.child.stdin.take());
    let mut shown = String::new();
    while !shown.contains("Waiting for you to approve") {
        shown.push_str(&stream.lines.recv_timeout(Duration::from_secs(10)).unwrap());
    }
    let address = sign_in::opened_address(&browser);
    fresh.assert_opens(&sign_in::get(&address, None));
    fresh.return_code();
    let status = wait_for_exit(&mut stream.child);
    shown.extend(stream.lines.iter());
    assert_eq!(status.code(), Some(0), "{shown}");
    assert!(shown.find(WHERE).unwrap() < shown.find(WHICH).unwrap());
    assert!(shown.find(WHICH).unwrap() < shown.find("  Your code: ").unwrap());
    assert!(!shown.contains(LINK_STEPS) && !shown.contains("Press Enter"));
    assert!(!shown.contains("Open this page in a browser:"));
    // Exactly one launch, and only with the one-time address.
    assert_eq!(fs::read_to_string(browser).unwrap(), format!("{address}\n"));
    assert_eq!(
        Machine::load(&replay.run.paths.machine).unwrap().account,
        ACCOUNT
    );
    replay.finish_script();
    fresh.server.finish();
}

#[test]
fn a_blank_completion_code_stops_pair_login_and_releases_the_staged_keys() {
    let replay = PairReplay::new();
    let server = StandIn::new(vec![paste_start(&replay)]);
    let output = run_in_terminal(
        &replay,
        &server.base,
        vec![replay.material(&server.base), cancel()],
        "2\n2\n\n",
    );
    server.finish();
    replay.finish_script();
    assert!(String::from_utf8_lossy(&output.stdout).contains("Paste the completion code"));
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        String::from_utf8_lossy(&output.stderr).trim(),
        "ck account: Sign-in stopped. No completion code was sent."
    );
}

#[test]
fn a_new_pair_in_the_terminal_waits_for_connected_devices_before_signing_in() {
    let replay = PairReplay::new();
    let path = replay.script_path();
    let server = StandIn::new(vec![paste_start(&replay).expect(move |_| {
        // Only the cancellation that follows the blank completion code remains.
        let remaining: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(remaining, json!([cancel()]));
    })]);
    let script = vec![
        material_error(&replay, 4, "not_running"),
        material_error(&replay, 4, "fed_target_unavailable"),
        material_error(&replay, 4, "vault_unavailable"),
        replay.material(&server.base),
        cancel(),
    ];
    let waits = replay.run._dir.path().join("waits");
    let mut command = terminal_command(&replay, &server.base, script);
    command.env("CK_ACCOUNT_TEST_WAIT_LOG", &waits);
    let mut stream = Stream::start(&mut command);
    stream.write("2\n2\n\n");
    drop(stream.child.stdin.take());
    let shown = connect::shown_until(&stream, "Paste the completion code");
    assert_eq!(shown.matches(STARTING_NOTICE).count(), 1);
    assert_eq!(wait_for_exit(&mut stream.child).code(), Some(1));
    assert!(stream
        .lines
        .iter()
        .all(|line| !line.contains(STARTING_NOTICE)));
    assert_eq!(fs::read_to_string(waits).unwrap(), "3\n3\n3\n");
    replay.finish_script();
    assert_eq!(server.requests().len(), 1);
    server.finish();
    assert_no_pair_files(&replay);
}

#[cfg(unix)]
#[test]
fn ctrl_c_stops_a_new_pair_while_connected_devices_is_starting() {
    let replay = PairReplay::new();
    let server = StandIn::new(vec![]);
    let script = vec![material_error(&replay, 4, "not_ready")];
    let mut stream = Stream::start(&mut terminal_command(&replay, &server.base, script));
    stream.write("2\n2\n");
    connect::shown_until(&stream, STARTING_NOTICE);
    connect::interrupt(stream);
    replay.finish_script();
    server.finish();
    assert_no_pair_files(&replay);
}

#[test]
fn malformed_pasted_completion_codes_are_reprompted_on_the_same_sign_in() {
    let replay = PairReplay::new();
    let server = StandIn::new(vec![paste_start(&replay)]);
    let output = run_in_terminal(
        &replay,
        &server.base,
        vec![replay.material(&server.base), cancel()],
        "2\n2\nAA\nnot a code!\n\n",
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(stdout.matches("Paste the full completion code").count(), 2);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        String::from_utf8_lossy(&output.stderr).trim(),
        "ck account: Sign-in stopped. No completion code was sent."
    );
    server.finish();
    replay.finish_script();
}

#[test]
fn the_chosen_link_and_method_reach_the_pair_start_after_staging() {
    let replay = PairReplay::new();
    let computer = replay.replay.computer();
    let expected = json!({
        "method": "apple",
        "ed25519_pubkey_hex": computer["device"]["machine_ed25519_hex"],
        "label": computer["name"],
        "replaces": null,
        "platform": test_platform(),
        "pair": true,
        "handoff_mode": "paste",
    });
    // The service refuses the start, which ends the run before any browser step and
    // makes the login hand back what Connected Devices staged.
    let server = StandIn::new(vec![Step::new(
        "POST",
        "/v1/machine/enroll/start",
        Value::Null,
    )
    .refusal(503, "authentication_unavailable")
    .expect(move |req| assert_eq!(req.body(), &expected))]);
    let output = run_in_terminal(
        &replay,
        &server.base,
        vec![replay.material(&server.base), cancel()],
        "2\n3\n",
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(
        output.status.code(),
        Some(1),
        "{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let at = |text: &str| {
        stdout
            .find(text)
            .unwrap_or_else(|| panic!("{text:?}: {stdout}"))
    };
    assert!(at(WHERE) < at(LINK_STEPS) && at(LINK_STEPS) < at(WHICH));
    replay.finish_script();
    server.finish();
    assert!(!replay.run._dir.path().join("browser.log").exists());
}

/// An account keeps its signing key. There is no reset that permits accepting a different
/// one, even if the Connected Devices error message suggests it.
#[test]
fn a_signing_key_mismatch_stops_sign_in_and_points_to_support() {
    let replay = PairReplay::new();
    let server = StandIn::new(vec![]);
    let mut refused = join_error(
        "material",
        json!({"machine_key_id": replay.key_id}),
        3,
        "fed_join_refused",
        "If you reset the account, run ck callosum join accept-new-key.",
    );
    refused["reply"]["error"]["detail"] = json!({"reason": "account_key_mismatch"});
    let output = run_in_terminal(&replay, &server.base, vec![refused], "2\n3\n");
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    let shown = [output.stdout, output.stderr].concat();
    let shown = String::from_utf8_lossy(&shown);
    assert!(shown.contains("(account_key_mismatch)"), "{shown}");
    assert!(
        shown.contains("Don't sign in on this computer, and ask for help at cortexkit.io/support."),
        "{shown}"
    );
    assert!(!shown.contains("accept-new-key"), "{shown}");
    assert!(!shown.contains("reset the account"), "{shown}");
    replay.finish_script();
    server.finish();
}

/// Connected Devices never hears by itself that a request was cancelled, so it goes on
/// refusing new joins after the account half of that request is gone from this computer.
#[test]
fn a_join_without_its_account_half_is_dropped_and_the_new_sign_in_starts() {
    let waiting = |replay: &PairReplay| {
        let mut step = join_error(
            "material",
            json!({"machine_key_id": replay.key_id}),
            3,
            "fed_join_refused",
            "a request of this computer is still waiting",
        );
        step["reply"]["error"]["detail"] = json!({"reason": "already_waiting"});
        step
    };
    let replay = PairReplay::new();
    // The refused start ends the run once the new sign-in has begun.
    let server = StandIn::new(vec![Step::new(
        "POST",
        "/v1/machine/enroll/start",
        Value::Null,
    )
    .refusal(503, "authentication_unavailable")]);
    let script = vec![
        waiting(&replay),
        cancel(),
        replay.material(&server.base),
        cancel(),
    ];
    let output = run_in_terminal(&replay, &server.base, script, "2\n3\n");
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    replay.finish_script();
    server.finish();

    // It is dropped once. A second refusal is shown, and no sign-in starts.
    let replay = PairReplay::new();
    let server = StandIn::new(vec![]);
    let script = vec![waiting(&replay), cancel(), waiting(&replay)];
    let output = run_in_terminal(&replay, &server.base, script, "2\n3\n");
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    replay.finish_script();
    server.finish();
}

/// The output goes to a file while the input is still a terminal, so nobody sees the question to
/// press Enter. The next line that the person types must not answer it.
#[cfg(unix)]
#[test]
fn a_hidden_question_before_the_browser_takes_no_line() {
    use std::{
        io::Read,
        os::fd::{AsRawFd, FromRawFd},
    };
    let replay = PairReplay::new();
    let flow_id = replay.replay.flow_id();
    let token = URL_SAFE_NO_PAD.encode([33; 32]);
    let server = StandIn::new(vec![Step::new(
        "POST",
        "/v1/machine/enroll/start",
        Value::Null,
    )
    .reply_with(move |request| {
        let base = format!("http://{}", request.header("host").unwrap());
        // Nobody finishes this sign-in.
        json!({"flow_id": flow_id, "open_token": token,
            "approval_url": approval_url(&base, &flow_id, &token),
            "comparison_phrase": PHRASE, "expires_at_ms": machine::now_ms() + 900_000})
    })]);
    let (mut person, mut terminal) = (-1, -1);
    // Both descriptors are initialized and owned after a successful openpty.
    let opened = unsafe {
        libc::openpty(
            &mut person,
            &mut terminal,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    assert_eq!(opened, 0);
    let (mut person, mut terminal) = unsafe {
        (
            fs::File::from_raw_fd(person),
            fs::File::from_raw_fd(terminal),
        )
    };
    person.write_all(b"y\n").unwrap();
    let browser = replay.run._dir.path().join("browser.log");
    let output = replay
        .cli(&server.base)
        .args(["login", "--method", "github", "--account", ACCOUNT])
        .env(
            "CK_ACCOUNT_TEST_SYSTEM_NAME",
            s(replay.replay.computer(), "name"),
        )
        .env("CK_ACCOUNT_TEST_BROWSER_LOG", &browser)
        .env("CK_ACCOUNT_TEST_SIGN_IN_MS", "5000")
        .env_remove("CK_ACCOUNT_TEST_ASSUME_TTY")
        // Without a display, Linux would ask for the code instead of opening a page.
        .env("DISPLAY", ":0")
        .stdin(terminal.try_clone().unwrap())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let shown = String::from_utf8_lossy(&output.stdout);
    assert!(!shown.contains("Press Enter"), "{shown}");
    assert!(browser.exists(), "{shown}");

    // The typed line is still there. If it isn't, this read fails and doesn't wait.
    let set = unsafe { libc::fcntl(terminal.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) };
    assert_eq!(set, 0);
    let mut typed = [0; 2];
    terminal.read_exact(&mut typed).unwrap();
    assert_eq!(&typed, b"y\n");
    server.finish();
}

#[test]
fn resuming_a_pair_request_asks_nothing() {
    let replay = PairReplay::new();
    let mut view = replay.registered()["enrollment"].clone();
    view["state"] = json!("cancelled");
    let server = StandIn::new(vec![replay.poll(view)]);
    replay.store_pending(&server.base);
    let output = run_in_terminal(
        &replay,
        &server.base,
        vec![replay.adopt(), replay.status("pending")],
        "2\n1\n",
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(3), "{stdout}");
    assert!(
        !stdout.contains(WHERE) && !stdout.contains(WHICH),
        "{stdout}"
    );
    replay.finish_script();
    server.finish();
}

#[test]
fn json_pair_login_never_asks_even_in_a_terminal() {
    let replay = PairReplay::new();
    let server = StandIn::new(vec![]);
    let script = vec![material_error(&replay, 4, "fed_target_unavailable"); 20];
    let waits = replay.run._dir.path().join("waits");
    // Every stdout line must be a JSON event, so a question would fail the stream.
    Stream::start(
        replay
            .command(&server.base, script, Some(ACCOUNT))
            .env("CK_ACCOUNT_TEST_ASSUME_TTY", "1")
            .env("CK_ACCOUNT_TEST_WAIT_LOG", waits),
    )
    .finish(vec![starting_refusal()], 4);
    replay.finish_script();
    server.finish();
}
