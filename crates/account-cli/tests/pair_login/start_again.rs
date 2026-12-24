//! What a later login does with a join request whose reply was lost: finish it, keep it
//! for another try, or drop it and sign in again in the same run.

use super::*;
use cortexkit_account_cli::pair_login::PairError;
use std::process::Output;

/// The body an earlier run saved. It differs from every recorded one, so a test sees
/// whether the saved request or a new one is sent.
const SAVED_BODY: &str = r#"{"saved": "by an earlier run"}"#;
const SECOND_KEY_ID: &str = "signing:ck-account-machine:2";
const DAY_MS: u64 = enrollment_state::PAIR_RETRY_WINDOW_MS;
const FIRST_TRY_LOST: &str =
    "The first try to join this computer didn't get through. Starting a new sign-in.";

fn already_on_account() -> Value {
    refused("service_refused", "This computer is on the account already, or was there before. On another device, run `ck account devices list` and look for it. If it is waiting for approval, run `ck account devices cancel <enrollment-id>`. If it is one of your computers, run `ck account devices remove <name-or-key-id>` and `ck callosum devices remove <device>`. Then, or if it isn't listed any more, sign in here again.")
}

fn resumed() -> Value {
    json!({"event": "resumed"})
}

/// A join that starts with key 1 and may move on to key 2. Only the recorded computer's
/// key can complete the recorded sign-in, so `recorded` says which of the two it is.
fn with_two_keys(recorded: &'static str) -> PairReplay {
    let mut replay = PairReplay::new();
    let other = if recorded == MACHINE_KEY_ID {
        SECOND_KEY_ID
    } else {
        MACHINE_KEY_ID
    };
    let mut seeds = json!({ other: "42".repeat(32) });
    seeds[recorded] = replay.replay.computer()["machine_ed25519_seed_hex"].clone();
    replay.ck = platform::native_vault(
        replay.run._dir.path(),
        json!({"mode": "pair-login", "seeds": seeds}),
    );
    replay.key_id = recorded;
    replay
}

/// Leaves what a run leaves whose registration got no reply, saved at the
/// given time. The key is the one the vault holds as number 1.
fn save_lost_request(replay: &PairReplay, base: &str, saved_at_ms: u64) {
    let request = body(replay.replay.case("pair challenge"), "request");
    let public = if replay.key_id == MACHINE_KEY_ID {
        s(&request, "machine_ed25519_pubkey_hex").to_owned()
    } else {
        hex(SigningKey::from_bytes(&[0x42; 32])
            .verifying_key()
            .as_bytes())
    };
    Machine {
        account: ACCOUNT.into(),
        key_id: None,
        public_key_hex: public.clone(),
        label: s(replay.replay.computer(), "name").into(),
        vault_key_id: Some(MACHINE_KEY_ID.into()),
        enrollment_jti: None,
        signin_method: Some("github".into()),
    }
    .save(&replay.run.paths.machine)
    .unwrap();
    enrollment_state::save_registration(
        &replay.run.registration,
        PairRegistration {
            write_id: String::new(),
            saved_at_ms,
            rendezvous_origin: base.into(),
            service_origin: base.into(),
            account: ACCOUNT.into(),
            challenge_id: s(&replay.challenge(), "challenge_id").into(),
            machine_ed25519_pubkey_hex: public,
            x25519_pubkey_hex: s(&request, "x25519_pubkey_hex").into(),
            ed25519_pubkey_hex: s(&request, "ed25519_pubkey_hex").into(),
            body: Zeroizing::new(SAVED_BODY.into()),
        },
    )
    .unwrap();
}

/// A minute and a half ago: the challenge in the request has expired since.
fn after_the_challenge_expired() -> u64 {
    machine::now_ms() - 90_000
}

fn repeat() -> Step {
    Step::new("POST", "/v1/device/pair", Value::Null)
        .expect(|request| assert_eq!(request.raw_body, SAVED_BODY))
}

fn join_steps(replay: &PairReplay) -> Vec<Step> {
    let mut steps = vec![
        replay.challenge_step(replay.challenge()),
        replay.pair_step(),
    ];
    if !replay.active {
        steps.push(replay.pending_poll());
    }
    steps.extend(replay.collect_steps());
    steps
}

/// A run that signs in anew after `earlier` was served, with the join steps `later`.
fn new_sign_in(replay: &PairReplay, earlier: Vec<Step>, later: Vec<Step>) -> Fresh {
    Fresh::build(replay, earlier, true, later, ACCOUNT)
}

fn joins(replay: &PairReplay, earlier: Vec<Step>, saved_at_ms: u64) {
    let fresh = new_sign_in(replay, earlier, join_steps(replay));
    save_lost_request(replay, &fresh.server.base, saved_at_ms);
    fresh.run_after(
        replay,
        vec![cancel()],
        vec![
            replay.proofs(),
            replay.adopt(),
            replay.status("pending"),
            replay.status("active"),
        ],
        Some(ACCOUNT),
        vec![code_event(), approval_wait(), done()],
        0,
    );
    assert_joined(replay);
}

fn assert_joined(replay: &PairReplay) {
    let machine = Machine::load(&replay.run.paths.machine).unwrap();
    assert!(machine.key_id.is_some());
    assert_eq!(machine.vault_key_id.as_deref(), Some(replay.key_id));
    assert!(!replay.run.registration.exists());
    assert!(!replay.run.paths.enrollment.exists());
}

fn vault_keys(replay: &PairReplay) -> Value {
    serde_json::from_slice(&fs::read(replay.run._dir.path().join("key-present")).unwrap()).unwrap()
}

#[test]
fn a_request_lost_twice_and_then_refused_is_replaced_by_a_new_sign_in() {
    let replay = PairReplay::new();
    let steps = vec![
        replay.challenge_step(replay.challenge()),
        replay.pair_step().disconnect(),
        replay.pair_step().disconnect(),
    ];
    Fresh::new(&replay, true, steps).run(
        &replay,
        vec![replay.proofs()],
        Some(ACCOUNT),
        vec![refused(
            "pair_reply_lost",
            &PairError::ReplyLost.to_string(),
        )],
        1,
    );
    assert!(replay.run.registration.exists());

    // The second run needs its own server, so the saved request moves to its address.
    joins(
        &replay,
        vec![repeat().refusal(401, "auth_failed")],
        after_the_challenge_expired(),
    );
    assert_eq!(vault_keys(&replay), json!([MACHINE_KEY_ID]));
}

#[test]
fn a_request_older_than_a_day_or_from_the_future_is_replaced_without_sending_it() {
    let now = machine::now_ms();
    for saved_at_ms in [now - DAY_MS, now + 3_600_000] {
        let replay = PairReplay::new();
        joins(&replay, vec![], saved_at_ms);
        assert_eq!(vault_keys(&replay), json!([MACHINE_KEY_ID]));
    }
}

/// Saved state can't prove a GitHub login, which would stop a resumed request. A request
/// that can't be resumed must not be stopped by it for good.
#[test]
fn an_account_named_by_its_github_login_does_not_block_the_new_sign_in() {
    let replay = PairReplay::new();
    let steps = vec![Step::new("POST", "/v1/machine/enroll/start", Value::Null)
        .refusal(503, "authentication_unavailable")];
    let server = StandIn::new(steps);
    save_lost_request(&replay, &server.base, machine::now_ms() - DAY_MS);
    let script = vec![cancel(), replay.material(&server.base), cancel()];
    Stream::start(&mut replay.command(&server.base, script, Some(GITHUB_LOGIN))).finish(
        vec![refused("service_refused", "account service refused the request (503 Service Unavailable). Authentication is temporarily unavailable. [authentication_unavailable]")],
        1,
    );
    replay.finish_script();
    server.finish();
}

#[test]
fn a_request_that_counted_after_all_is_reported_with_the_way_out() {
    let replay = with_two_keys(MACHINE_KEY_ID);
    let steps = vec![
        replay.challenge_step(replay.challenge()),
        replay.pair_step().refusal(409, "enroll_conflict"),
    ];
    let fresh = new_sign_in(&replay, vec![], steps);
    save_lost_request(&replay, &fresh.server.base, machine::now_ms() - DAY_MS);
    fresh.run_after(
        &replay,
        vec![cancel()],
        vec![replay.proofs(), cancel()],
        Some(ACCOUNT),
        vec![already_on_account()],
        1,
    );
    assert!(!replay.run.registration.exists());
    assert_eq!(
        vault_keys(&replay),
        json!([MACHINE_KEY_ID, SECOND_KEY_ID]),
        "the next sign-in has a new key, and the old one stays"
    );
}

/// The service never accepts a key again that was active once, so after the removal that
/// the message asks for, the next run must sign with the next key.
#[test]
fn after_an_active_computer_was_removed_the_next_run_joins_with_the_next_key() {
    let replay = with_two_keys(SECOND_KEY_ID);
    let server = StandIn::new(vec![repeat().refusal(409, "enroll_conflict")]);
    save_lost_request(&replay, &server.base, after_the_challenge_expired());
    Stream::start(&mut replay.command(&server.base, vec![cancel()], Some(ACCOUNT)))
        .finish(vec![resumed(), already_on_account()], 1);
    replay.finish_script();
    server.finish();
    assert!(!replay.run.registration.exists());

    Fresh::new(&replay, true, join_steps(&replay)).run(
        &replay,
        vec![
            replay.proofs(),
            replay.adopt(),
            replay.status("pending"),
            replay.status("active"),
        ],
        Some(ACCOUNT),
        vec![code_event(), approval_wait(), done()],
        0,
    );
    assert_joined(&replay);
    assert_eq!(vault_keys(&replay), json!([MACHINE_KEY_ID, SECOND_KEY_ID]));
}

#[test]
fn a_cancelled_request_is_replaced_in_the_same_run_with_the_next_key() {
    let replay = with_two_keys(SECOND_KEY_ID);
    joins(
        &replay,
        vec![repeat().refusal(409, "enrollment_cancelled")],
        after_the_challenge_expired(),
    );
    assert_eq!(vault_keys(&replay), json!([MACHINE_KEY_ID, SECOND_KEY_ID]));
}

/// The service gives a computer that signs in again with the same keys the request it
/// lost, which can be active already and names the first sign-in's method.
#[test]
fn a_new_sign_in_that_gets_the_first_request_back_finishes_it() {
    for active in [false, true] {
        let mut replay = PairReplay::with_method("google");
        replay.view_method = Some("github");
        replay.active = active;
        let fresh = new_sign_in(&replay, vec![], join_steps(&replay));
        save_lost_request(&replay, &fresh.server.base, machine::now_ms() - DAY_MS);
        let mut script = vec![replay.proofs(), replay.adopt()];
        let mut events = vec![];
        if !active {
            script.push(replay.status("pending"));
            events.extend([code_event(), approval_wait()]);
        }
        script.push(replay.status("active"));
        events.push(done());
        fresh.run_after(&replay, vec![cancel()], script, Some(ACCOUNT), events, 0);
        assert_joined(&replay);
        let machine = Machine::load(&replay.run.paths.machine).unwrap();
        assert_eq!(machine.signin_method.as_deref(), Some("github"));
    }
}

#[test]
fn a_temporary_fault_keeps_the_saved_request() {
    for (status, code) in [
        (500, "internal"),
        (503, "approval_unavailable"),
        (429, "rate_limited"),
    ] {
        let replay = PairReplay::new();
        let server = StandIn::new(vec![repeat().refusal(status, code)]);
        save_lost_request(&replay, &server.base, after_the_challenge_expired());
        let saved = fs::read(&replay.run.registration).unwrap();
        Stream::start(&mut replay.command(&server.base, vec![], Some(ACCOUNT))).finish(
            vec![
                resumed(),
                refused(
                    "pair_reply_unconfirmed",
                    &PairError::ReplyUnconfirmed.to_string(),
                ),
            ],
            1,
        );
        replay.finish_script();
        server.finish();
        assert_eq!(fs::read(&replay.run.registration).unwrap(), saved, "{code}");
    }
}

#[test]
fn a_second_refusal_in_the_same_run_ends_it() {
    let replay = PairReplay::new();
    let steps = vec![
        replay.challenge_step(replay.challenge()),
        replay.pair_step().refusal(401, "auth_failed"),
    ];
    let fresh = new_sign_in(&replay, vec![repeat().refusal(401, "auth_failed")], steps);
    save_lost_request(&replay, &fresh.server.base, after_the_challenge_expired());
    fresh.run_after(
        &replay,
        vec![cancel()],
        vec![replay.proofs(), cancel()],
        Some(ACCOUNT),
        vec![refused("service_refused", "The account service refused this computer's new join request as well, so this computer has not joined [auth_failed]. Nothing is left waiting; run `ck account login --pair` again later to start over.")],
        1,
    );
    assert!(!replay.run.registration.exists());
}

/// None of these can be helped by another sign-in now, so the run ends, but the request
/// is gone and can't stop a later run.
#[test]
fn a_final_answer_drops_the_saved_request_without_a_new_sign_in() {
    let cooldown = json!({"error": "enrollment_cooldown", "retry_after_s": 5 * 3600});
    for (step, code, message, exit) in [
        (
            repeat().refusal(403, "account_deleted"),
            "account_deleted",
            deletion::DELETED_MESSAGE,
            5,
        ),
        (
            repeat().refusal(409, "account_deletion_pending"),
            "account_deletion_pending",
            deletion::PENDING_MESSAGE,
            6,
        ),
        (
            repeat().status(429).raw_reply(cooldown.to_string()),
            "service_refused",
            "An earlier request to join this computer was cancelled or declined on another device. The account accepts a new one in 5 hours. Run the same command again then.",
            1,
        ),
    ] {
        let replay = PairReplay::new();
        let server = StandIn::new(vec![step]);
        save_lost_request(&replay, &server.base, after_the_challenge_expired());
        Stream::start(&mut replay.command(&server.base, vec![cancel()], Some(ACCOUNT)))
            .finish(vec![resumed(), refused(code, message)], exit);
        replay.finish_script();
        server.finish();
        assert!(!replay.run.registration.exists(), "{code}");
        assert_eq!(vault_keys(&replay), json!([MACHINE_KEY_ID]), "{code}");
    }
}

#[test]
fn a_second_login_at_the_same_time_leaves_the_saved_request_alone() {
    let replay = PairReplay::new();
    let server = StandIn::new(vec![]);
    save_lost_request(&replay, &server.base, machine::now_ms() - DAY_MS);
    let saved = fs::read(&replay.run.registration).unwrap();
    let _first = enrollment_state::TransitionLock::acquire(&replay.run.paths.enrollment).unwrap();
    Stream::start(&mut replay.command(&server.base, vec![], Some(ACCOUNT))).finish(
        vec![refused(
            "enrollment_busy",
            &machine::Error::EnrollmentBusy.to_string(),
        )],
        1,
    );
    assert_eq!(fs::read(&replay.run.registration).unwrap(), saved);
    server.finish();
}

#[test]
fn a_terminal_run_says_that_the_first_try_did_not_get_through() {
    let replay = PairReplay::new();
    let server = StandIn::new(vec![
        repeat().refusal(401, "auth_failed"),
        Step::new("POST", "/v1/machine/enroll/start", Value::Null)
            .refusal(503, "authentication_unavailable"),
    ]);
    save_lost_request(&replay, &server.base, after_the_challenge_expired());
    let output = interactive::run_in_terminal(
        &replay,
        &server.base,
        vec![cancel(), replay.material(&server.base), cancel()],
        "2\n1\n",
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(stdout.matches(FIRST_TRY_LOST).count(), 1, "{stdout}");
    replay.finish_script();
    server.finish();
}

/// `ck account login` without --pair, its browser step answered by pasting a code.
fn plain_login(replay: &PairReplay, base: &str, code: &str) -> Output {
    let mut child = replay
        .cli(base)
        .args(["login", "--method", "github", "--paste", "--no-browser"])
        .args(["--account", ACCOUNT])
        .env(
            "CK_ACCOUNT_TEST_SYSTEM_NAME",
            s(replay.replay.computer(), "name"),
        )
        .env("CK_BIN", &replay.ck)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    writeln!(stdin, "{code}").unwrap();
    drop(stdin);
    child.wait_with_output().unwrap()
}

/// The key must stay the same here: only with it can `--pair` get the first request back.
#[test]
fn a_login_without_pair_starts_again_too_and_names_pair_if_the_request_counted() {
    let replay = PairReplay::new();
    let keys =
        Step::new("POST", "/v1/machine/keys", Value::Null).refusal(409, "key_already_enrolled");
    let fresh = Fresh::build_plain(
        &replay,
        vec![repeat().refusal(401, "auth_failed")],
        vec![keys],
    );
    save_lost_request(&replay, &fresh.server.base, after_the_challenge_expired());
    fs::write(replay.script_path(), json!([cancel()]).to_string()).unwrap();
    let output = plain_login(&replay, &fresh.server.base, &fresh.completion_code);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stdout.contains(FIRST_TRY_LOST), "{stdout}\n{stderr}");
    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr.contains("Run `ck account login --pair` to finish that join"),
        "{stderr}"
    );
    replay.finish_script();
    fresh.server.finish();
    assert!(!replay.run.registration.exists());
    assert_eq!(vault_keys(&replay), json!([MACHINE_KEY_ID]));
}
