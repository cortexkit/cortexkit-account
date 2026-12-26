//! `ck account login --pair --json --resume`: goes on with a request, and never makes one.
use super::start_again::{
    after_the_challenge_expired, repeat, save_lost_request, vault_keys, with_two_keys,
    SECOND_KEY_ID,
};
use super::*;

const CASES: &str = include_str!("../fixtures/login-finish-v1/resume.json");

/// Runs the command and compares every byte it prints with the sample.
fn resume(replay: &PairReplay, server: &StandIn, script: Vec<Value>, sample: &str) {
    let output = replay
        .command(&server.base, script, None)
        .arg("--resume")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    replay.finish_script();
    let rows: Vec<Value> = serde_json::from_str(CASES).unwrap();
    let row = rows.iter().find(|row| row["name"] == sample).unwrap();
    let expected: String = row["lines"]
        .as_array()
        .unwrap()
        .iter()
        .map(|line| line.as_str().unwrap())
        .collect();
    assert_eq!(String::from_utf8(output.stdout).unwrap(), expected);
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

/// Connected Devices was joined already, so the request was for the account key alone.
#[test]
fn a_cancelled_request_for_the_account_key_alone_is_reported_once() {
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
    let server = StandIn::new(vec![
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
    ]);
    resume(&replay, &server, vec![], "cancelled_before_it_waited");
    // The request is gone now.
    resume(&replay, &server, vec![], "nothing");
    server.finish();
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
        resume(&replay, &server, vec![cancel()], sample);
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
