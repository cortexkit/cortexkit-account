//! `ck account login --pair --json --resume`: goes on with a request, and never makes one.
use super::finish::run_quiet;
use super::start_again::{
    after_the_challenge_expired, plain_login, repeat, save_lost_request, vault_keys, with_two_keys,
    SECOND_KEY_ID,
};
use super::*;

const CASES: &str = include_str!("../fixtures/login-finish-v1/resume.json");

/// Runs the command and compares every byte it prints with the sample.
fn resume(replay: &PairReplay, server: &StandIn, script: Vec<Value>, sample: &str) {
    let mut command = replay.command(&server.base, script, None);
    prints(replay, command.arg("--resume"), sample);
}

fn prints(replay: &PairReplay, command: &mut Command, sample: &str) {
    let output = output_of(command);
    replay.finish_script();
    let rows: Vec<Value> = serde_json::from_str(CASES).unwrap();
    let row = rows.iter().find(|row| row["name"] == sample).unwrap();
    let lines = row["lines"].as_array().unwrap();
    let mut expected = String::new();
    let cause = match sample {
        "cancelled" | "cancelled_account_key" => {
            Some(("enrollment_cancelled_wait", "wait", Some("yes")))
        }
        "cancelled_before_it_waited" => Some(("enrollment_cancelled", "sign_in", Some("yes"))),
        "missing" => Some(("enrollment_missing", "not_found", None)),
        "nothing" => Some(("nothing_to_resume", "not_found", None)),
        _ => None,
    };
    for (index, line) in lines.iter().enumerate() {
        let line = line.as_str().unwrap();
        if let Some((code, group, started)) = cause.filter(|_| index + 1 == lines.len()) {
            let event: Value = serde_json::from_str(line).unwrap();
            assert_eq!(event["event"], "refused");
            expected.push_str(&format!("{}\n", caused(event, code, group, started)));
        } else {
            expected.push_str(line);
        }
    }
    let stdout = String::from_utf8(output.stdout).unwrap();
    for line in stdout.lines() {
        assert_declared(&serde_json::from_str(line).unwrap());
    }
    assert_eq!(stdout, expected);
    assert_eq!(
        output.status.code().map(i64::from),
        row["exit_code"].as_i64()
    );
    assert!(output.stderr.is_empty());
}

#[test]
fn a_waiting_request_shows_its_code_again_without_a_method() {
    let replay = PairReplay::new();
    let mut steps = vec![replay.pending_poll()];
    steps.extend(replay.collect_steps());
    let server = StandIn::new(steps);
    replay.store_pending(&server.base);
    let script = vec![
        replay.adopt(),
        replay.status("pending"),
        replay.status("active"),
    ];
    resume(&replay, &server, script, "approved_while_waiting");
    assert_eq!(permissions::probe_count(&replay), 0);
    server.finish();
}

#[test]
fn a_proxy_failure_does_not_prevent_a_waiting_request_from_being_approved() {
    let replay = PairReplay::new();
    let mut steps = vec![
        replay.pending_poll(),
        replay
            .pending_poll()
            .status(502)
            .raw_reply("<html>502 Bad Gateway</html>"),
    ];
    steps.extend(replay.collect_steps());
    let server = StandIn::new(steps);
    replay.store_pending(&server.base);
    let script = vec![
        replay.adopt(),
        replay.status("pending"),
        replay.status("pending"),
        replay.status("active"),
    ];
    let log = replay.run._dir.path().join("waits");
    let mut command = replay.command(&server.base, script, None);
    command.env("CK_ACCOUNT_TEST_WAIT_LOG", &log);
    let output = output_of(command.arg("--resume"));
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    let last: Value = serde_json::from_str(stdout.lines().last().unwrap()).unwrap();
    assert_eq!(last["event"], "done");
    assert!(std::fs::read_to_string(log)
        .unwrap()
        .lines()
        .any(|line| line == "300"));
    replay.finish_script();
    server.finish();
}

#[test]
fn a_request_that_is_over_never_becomes_a_new_sign_in() {
    let replay = PairReplay::new();
    let mut view = replay.registered()["enrollment"].clone();
    view["state"] = json!("cancelled");
    let server = StandIn::new(vec![replay.poll(view)]);
    replay.store_pending(&server.base);
    let script = vec![replay.adopt(), replay.status("pending")];
    resume(&replay, &server, script, "cancelled");
    // The request is gone now.
    resume(&replay, &server, vec![], "nothing");
    server.finish();
}

/// Connected Devices was joined already, so the request was for the account key alone, and its
/// answer never came. The account says now that it was cancelled.
fn cancelled_account_key(later: Vec<Step>) -> (PairReplay, StandIn) {
    let replay = PairReplay::new();
    let public = s(&replay.replay.computer()["device"], "machine_ed25519_hex");
    let label = s(replay.replay.computer(), "name");
    let jti = "01ARZ3NDEKTSV4RRFFQ69G5FA1";
    let machine = Machine {
        account: ACCOUNT.into(),
        key_id: None,
        public_key_hex: public.into(),
        label: label.into(),
        vault_key_id: Some(MACHINE_KEY_ID.into()),
        enrollment_jti: Some(jti.into()),
        signin_method: Some("github".into()),
    };
    machine.save(&replay.run.paths.machine).unwrap();
    let challenge = json!({"purpose": "machine_recover", "account": ACCOUNT, "jti": jti,
        "key_fingerprint": machine::fingerprint(public).unwrap(), "replaces": null,
        "label_hash": machine::label_hash(label).unwrap()});
    let challenge = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(challenge.to_string()),
        URL_SAFE_NO_PAD.encode([2; 32])
    );
    let cancelled = super::account_key::waiting_view(&replay, "cancelled");
    let mut steps = vec![
        Step::new(
            "POST",
            "/v1/machine/keys/recover/challenge",
            json!({"challenge": challenge, "expires_at_ms": machine::now_ms() + 60_000}),
        ),
        Step::new(
            "POST",
            "/v1/machine/keys/recover",
            json!({"status": "cancelled", "enrollment": cancelled}),
        ),
    ];
    steps.extend(later);
    (replay, StandIn::new(steps))
}

#[test]
fn a_cancelled_request_for_the_account_key_alone_is_reported_once() {
    let (replay, server) = cancelled_account_key(vec![]);
    resume(&replay, &server, vec![], "cancelled_account_key");
    // The request is gone now.
    resume(&replay, &server, vec![], "nothing");
    server.finish();
}

/// The person hears of the cancellation, and of the time that the next request has to wait,
/// before anything starts again. Only the next run signs in.
#[test]
fn a_cancelled_request_starts_no_new_sign_in_in_the_same_run() {
    let start = || {
        Step::new("POST", "/v1/machine/enroll/start", Value::Null)
            .refusal(503, "authentication_unavailable")
    };
    let (replay, server) = cancelled_account_key(vec![start()]);
    let mut command = replay.command(&server.base, vec![], Some(ACCOUNT));
    prints(&replay, &mut command, "cancelled_account_key");
    let script = vec![replay.material(&server.base), cancel()];
    let next = output_of(&mut replay.command(&server.base, script, Some(ACCOUNT)));
    let shown = String::from_utf8(next.stdout).unwrap();
    assert!(shown.contains("[authentication_unavailable]"), "{shown}");
    replay.finish_script();
    server.finish();

    // In a terminal, without --pair.
    let (replay, server) = cancelled_account_key(vec![]);
    let output = plain_login(&replay, &server.base, "");
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    assert_eq!(
        String::from_utf8(output.stderr).unwrap(),
        format!("ck account: {}\n", machine::Error::EnrollmentCancelled)
    );
    server.finish();
}

/// What `ck callosum join status` answers from the moment it knows that the join ended
/// until somebody starts a new one: cancelled, refused and expired all read the same.
pub(super) fn join_is_over(replay: &PairReplay) -> Value {
    json!({"step": "status", "input": null, "exit": 3, "reply": {"error": {
        "code": "fed_join_refused",
        "message": "the join ended: cancelled",
        "detail": {
            "reason": "ended",
            "enrollment_id": replay.registered()["enrollment"]["enrollment_id"]
        }
    }}})
}

/// Connected Devices keeps saying that the join ended. If that alone stopped the command,
/// the saved request would stay, and this computer could never sign in again.
#[test]
fn a_request_that_connected_devices_reports_as_over_is_dropped_when_the_account_agrees() {
    for (what, service) in [
        ("cancelled", None),
        ("cancelled", Some((409, "enrollment_cancelled"))),
        ("missing", Some((404, "enrollment_not_found"))),
    ] {
        for none in [false, true] {
            let replay = PairReplay::new();
            let mut view = replay.registered()["enrollment"].clone();
            view["state"] = json!("cancelled");
            let mut poll = replay.poll(view);
            if let Some((status, code)) = service {
                poll = poll.refusal(status, code);
            }
            let server = StandIn::new(vec![poll]);
            replay.store_pending(&server.base);
            let ended = if none {
                step("status", Value::Null, json!({"state": "none"}))
            } else {
                join_is_over(&replay)
            };
            resume(&replay, &server, vec![replay.adopt(), ended], what);
            // The next run finds nothing to take up, so a new sign-in can start.
            resume(&replay, &server, vec![], "nothing");
            server.finish();
        }
    }
}

/// While the account still has the request, or doesn't answer, it stays saved.
#[test]
fn a_join_that_ended_alone_keeps_the_request() {
    for answered in [true, false] {
        let replay = PairReplay::new();
        let poll = replay.pending_poll();
        let server = StandIn::new(vec![if answered {
            poll
        } else {
            poll.refusal(500, "internal_error")
        }]);
        replay.store_pending(&server.base);
        let script = vec![replay.adopt(), join_is_over(&replay)];
        let output = replay
            .command(&server.base, script, None)
            .arg("--resume")
            .stdin(Stdio::null())
            .output()
            .unwrap();
        replay.finish_script();
        assert_eq!(output.status.code(), Some(3));
        let shown = String::from_utf8(output.stdout).unwrap();
        assert!(shown.contains("join_ended"), "{shown}");
        assert!(replay.run.paths.enrollment.exists());
        server.finish();
    }
}

/// The first try never got its answer. The next sign-in still gets the key it needs.
#[test]
fn a_lost_request_that_was_refused_never_becomes_a_new_sign_in() {
    for (status, code, sample, keys) in [
        (409, "enrollment_cancelled", "cancelled_before_it_waited", 2),
        (409, "key_retired", "nothing", 2),
        (401, "auth_failed", "nothing", 1),
    ] {
        let replay = with_two_keys(SECOND_KEY_ID);
        let server = StandIn::new(vec![repeat().refusal(status, code)]);
        save_lost_request(&replay, &server.base, after_the_challenge_expired());
        resume(&replay, &server, drops_keys(), sample);
        assert_eq!(
            vault_keys(&replay).as_array().unwrap().len(),
            keys,
            "{code}"
        );
        assert!(!replay.run.registration.exists());
        server.finish();
    }
}

#[test]
fn nothing_is_asked_or_changed_beside_another_login() {
    let replay = PairReplay::new();
    let server = StandIn::new(vec![]);
    replay.store_pending(&server.base);
    let saved = fs::read(&replay.run.paths.enrollment).unwrap();
    let _other = enrollment_state::TransitionLock::acquire(&replay.run.paths.enrollment).unwrap();
    resume(&replay, &server, vec![], "busy");
    assert_eq!(fs::read(&replay.run.paths.enrollment).unwrap(), saved);
    server.finish();
}

/// A login that waits for the approval has the sign-in of this computer to itself for as long
/// as it takes, not only for the time that `login --finish` needs.
#[test]
fn a_login_that_waits_for_the_approval_keeps_the_others_busy() {
    let replay = PairReplay::new();
    let mut poll = replay.pending_poll();
    // The next look at the request is far away, so the login surely still waits below.
    poll.reply["retry_after_s"] = json!(600);
    let server = StandIn::new(vec![poll]);
    replay.store_pending(&server.base);
    let script = vec![replay.adopt(), replay.status("pending")];
    let waiting = Stream::start(&mut replay.command(&server.base, script, None));
    waiting.expect(json!({"event": "resumed"}));
    waiting.expect(code_event());
    waiting.expect(approval_wait());
    replay.finish_script();
    resume(&replay, &server, vec![], "busy");
    run_quiet(&replay, &server, vec![], "busy");
    drop(waiting);
    server.finish();
}

#[test]
fn options_for_a_new_sign_in_are_refused() {
    for args in [
        vec!["--resume"],
        vec!["--pair", "--resume", "--method", "github"],
        vec!["--pair", "--resume", "--paste"],
        vec!["--pair", "--json", "--resume", "--signed-in"],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_ck-account"))
            .arg("login")
            .args(&args)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(output.stdout.is_empty());
    }
}
