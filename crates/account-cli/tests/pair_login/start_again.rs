//! What a later login does with a join request whose reply was lost: finish it, keep it
//! for another try, or drop it and sign in again in the same run.

use super::*;
use cortexkit_account_cli::pair_login::PairError;
use std::process::Output;

/// The body an earlier run saved. It differs from every recorded one, so a test sees
/// whether the saved request or a new one is sent.
const SAVED_BODY: &str = r#"{"saved": "by an earlier run"}"#;
pub(super) const SECOND_KEY_ID: &str = "signing:ck-account-machine:2";
const DAY_MS: u64 = enrollment_state::PAIR_RETRY_WINDOW_MS;
const FIRST_TRY_UNKNOWN: &str = "It isn't known whether this computer's first try to join arrived. If it did, signing in to the same account goes on with it.";
const FIRST_TRY_LOST: &str =
    "The first try to join this computer didn't get through. Starting a new sign-in.";

fn already_on_account() -> Value {
    refused("service_refused", "This computer is on the account already, or was there before. On another device, look for it with `ck account devices list` and with `ck callosum devices list`. If it is waiting for approval, run `ck account devices cancel <enrollment-id>`. If it is in the first list, run `ck account devices remove <name-or-key-id>`; if it is in the second, `ck callosum devices remove <device>`. Then, or if it is in neither list, sign in here again.")
}

pub(super) fn resumed() -> Value {
    json!({"event": "resumed"})
}

/// A join that starts with key 1 and may move on to key 2. Only the recorded computer's
/// key can complete the recorded sign-in, so `recorded` says which of the two it is.
pub(super) fn with_two_keys(recorded: &'static str) -> PairReplay {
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
pub(super) fn save_lost_request(replay: &PairReplay, base: &str, saved_at_ms: u64) {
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
pub(super) fn after_the_challenge_expired() -> u64 {
    machine::now_ms() - 90_000
}

pub(super) fn repeat() -> Step {
    Step::new("POST", "/v1/device/pair", Value::Null)
        .expect(|request| assert_eq!(request.raw_body, SAVED_BODY))
}

pub(super) fn join_steps(replay: &PairReplay) -> Vec<Step> {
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

pub(super) fn joins(replay: &PairReplay, earlier: Vec<Step>, saved_at_ms: u64) {
    let fresh = new_sign_in(replay, earlier, join_steps(replay));
    save_lost_request(replay, &fresh.server.base, saved_at_ms);
    // Connected Devices keeps its keys while the account may have accepted them.
    let now = machine::now_ms();
    let settled = saved_at_ms <= now && now - saved_at_ms < DAY_MS;
    fresh.run_after(
        replay,
        if settled { drops_keys() } else { vec![] },
        vec![
            no_copy(),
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

pub(super) fn assert_joined(replay: &PairReplay) {
    let machine = Machine::load(&replay.run.paths.machine).unwrap();
    assert!(machine.key_id.is_some());
    assert_eq!(machine.vault_key_id.as_deref(), Some(replay.key_id));
    assert!(!replay.run.registration.exists());
    assert!(!replay.run.paths.enrollment.exists());
}

pub(super) fn vault_keys(replay: &PairReplay) -> Value {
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
        vec![no_copy(), replay.proofs()],
        Some(ACCOUNT),
        vec![caused(
            refused("pair_reply_lost", &PairError::ReplyLost.to_string()),
            "pair_reply_unconfirmed",
            "connection",
            "unknown",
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
fn a_request_older_than_a_day_is_replaced_without_sending_it() {
    let replay = PairReplay::new();
    joins(&replay, vec![], machine::now_ms() - DAY_MS);
    assert_eq!(vault_keys(&replay), json!([MACHINE_KEY_ID]));
}

/// The account may have accepted a request that is too old for an answer, and gives it back only
/// to the same keys. So a sign-in that can't start leaves the request and those keys as they
/// were, also with a clock that was set back, and the next one goes on with them.
#[test]
fn a_request_that_may_have_arrived_stays_until_a_new_sign_in_has_replaced_it() {
    let start = || {
        Step::new("POST", "/v1/machine/enroll/start", Value::Null)
            .refusal(503, "authentication_unavailable")
    };
    let now = machine::now_ms();
    for (saved_at_ms, answers) in [
        (now - DAY_MS, vec![]),
        (
            now + 3_600_000,
            vec![
                repeat().refusal(401, "auth_failed"),
                repeat().refusal(401, "auth_failed"),
            ],
        ),
    ] {
        let replay = PairReplay::new();
        let mut steps = answers;
        // The run that may only go on with a request asks first, then the one that signs in.
        steps.push(start());
        let server = StandIn::new(steps);
        save_lost_request(&replay, &server.base, saved_at_ms);
        let saved = fs::read(&replay.run.registration).unwrap();
        let nothing = caused(
            refused(
                "nothing_to_resume",
                "This computer has no request to go on with. Run `ck account login` to sign in.",
            ),
            "nothing_to_resume",
            "not_found",
            None,
        );
        Stream::start(replay.command(&server.base, vec![], None).arg("--resume"))
            .finish(vec![nothing], 1);
        let script = vec![replay.material(&server.base)];
        let output = output_of(&mut replay.command(&server.base, script, Some(ACCOUNT)));
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        replay.finish_script();
        assert_eq!(fs::read(&replay.run.registration).unwrap(), saved);
        server.finish();

        joins(&replay, vec![], now - DAY_MS);
        assert_eq!(vault_keys(&replay), json!([MACHINE_KEY_ID]));
    }
}

/// A sign-in without --pair replaces such a request, too. Nobody hears of it any more then.
#[test]
fn a_sign_in_without_pair_replaces_a_request_that_may_have_arrived() {
    let key_id = "01BX5ZZKBKACTAV9WEVGEMMVS1";
    let added = json!({"key_id": key_id, "created_at_ms": 1_800_000_000_000_u64});
    let replay = PairReplay::new();
    let mut later = vec![Step::new("POST", "/v1/machine/keys", added)];
    later.extend(account_key::key_works(key_id));
    let fresh = Fresh::build_plain(&replay, vec![], later);
    save_lost_request(&replay, &fresh.server.base, machine::now_ms() - DAY_MS);
    let output = plain_login(&replay, &fresh.server.base, &fresh.completion_code);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stdout).contains(FIRST_TRY_UNKNOWN));

    let again = plain_login(&replay, &fresh.server.base, "");
    assert_eq!(again.status.code(), Some(0), "{again:?}");
    assert!(!String::from_utf8_lossy(&again.stdout).contains(FIRST_TRY_UNKNOWN));
    assert!(!replay.run.registration.exists());
    fresh.server.finish();
}

/// The service tells of a deletion that waits before it looks for an earlier request. The run
/// ends, but the request and the keys that it needs stay, and after the deletion is cancelled the
/// same request goes on.
#[test]
fn a_waiting_deletion_keeps_a_request_that_may_have_arrived() {
    let pending = || {
        caused(
            refused("account_deletion_pending", deletion::PENDING_MESSAGE),
            "account_deletion_pending",
            "wait",
            "unknown",
        )
    };
    // The answer to the first try was lost, and the same run repeats it.
    let replay = PairReplay::new();
    let steps = vec![
        replay.challenge_step(replay.challenge()),
        replay.pair_step().disconnect(),
        replay.pair_step().refusal(409, "account_deletion_pending"),
    ];
    Fresh::new(&replay, true, steps).run(
        &replay,
        vec![no_copy(), replay.proofs()],
        Some(ACCOUNT),
        vec![pending()],
        6,
    );
    assert!(replay.run.registration.exists());

    // An earlier run sent it.
    let replay = PairReplay::new();
    let mut steps = vec![
        repeat().refusal(409, "account_deletion_pending"),
        Step::new("POST", "/v1/device/pair", replay.registered())
            .expect(|request| assert_eq!(request.raw_body, SAVED_BODY)),
    ];
    steps.extend(replay.collect_steps());
    let server = StandIn::new(steps);
    save_lost_request(&replay, &server.base, after_the_challenge_expired());
    let saved = fs::read(&replay.run.registration).unwrap();
    Stream::start(&mut replay.command(&server.base, vec![], Some(ACCOUNT)))
        .finish(vec![resumed(), pending()], 6);
    assert_eq!(fs::read(&replay.run.registration).unwrap(), saved);
    let script = vec![replay.adopt(), replay.status("active")];
    Stream::start(&mut replay.command(&server.base, script, Some(ACCOUNT)))
        .finish(vec![resumed(), done()], 0);
    replay.finish_script();
    server.finish();
    assert_joined(&replay);
}

fn asked_of_connected_devices(replay: &PairReplay) -> Vec<String> {
    let calls = account_key::callosum_calls(replay);
    calls
        .iter()
        .map(|call| account_key::s_at(call, 2).to_owned())
        .collect()
}

/// The first request can be in the account although it is too old for an answer. The new sign-in
/// fails for a reason that says nothing about it, so its keys stay and nobody hears that nothing
/// is left waiting.
#[test]
fn a_refused_sign_in_keeps_the_keys_of_a_request_that_may_have_arrived() {
    for (status, code, line, exit) in [
        (
            409,
            "account_deletion_pending",
            caused(refused("account_deletion_pending", deletion::PENDING_MESSAGE), "account_deletion_pending", "wait", "unknown"),
            6,
        ),
        (
            401,
            "auth_failed",
            refused("service_refused", "account service refused the request (401 Unauthorized). Authentication failed. [auth_failed]"),
            1,
        ),
    ] {
        // The service can refuse the challenge already, before anything new is saved.
        for at_the_challenge in [false, true] {
            if at_the_challenge && status == 409 {
                continue;
            }
            let replay = PairReplay::new();
            let (steps, script) = if at_the_challenge {
                let challenge = replay.challenge_step(replay.challenge());
                (vec![challenge.refusal(status, code)], vec![no_copy()])
            } else {
                (refused_join(&replay, status, code), vec![no_copy(), replay.proofs()])
            };
            let fresh = new_sign_in(&replay, vec![], steps);
            save_lost_request(&replay, &fresh.server.base, machine::now_ms() - DAY_MS);
            fresh.run_after(&replay, vec![], script, Some(ACCOUNT), vec![line.clone()], exit);
            assert!(
                !asked_of_connected_devices(&replay).contains(&"cancel".to_owned()),
                "{code}"
            );
            assert!(replay.run.registration.exists());

            // The next sign-in gets the first request back with the same keys.
            joins(&replay, vec![], machine::now_ms() - DAY_MS);
        }
    }
}

/// Connected Devices waits with a request that this computer doesn't know. Dropping that join
/// could drop the keys of the request that is still saved here, so the person decides.
#[test]
fn a_new_pair_waits_beside_a_saved_request_without_dropping_it() {
    let replay = PairReplay::new();
    let server = StandIn::new(vec![]);
    save_lost_request(&replay, &server.base, machine::now_ms() - DAY_MS);
    let saved = fs::read(&replay.run.registration).unwrap();
    let mut waiting = join_error(
        "material",
        json!({"machine_key_id": replay.key_id}),
        3,
        "fed_join_refused",
        "a request of this computer is still waiting",
    );
    waiting["reply"]["error"]["detail"] = json!({"reason": "already_waiting"});
    let waits = replay.run._dir.path().join("waits");
    let mut command = replay.command(
        &server.base,
        vec![material_error(&replay, 4, "not_ready"), waiting],
        Some(ACCOUNT),
    );
    command.env("CK_ACCOUNT_TEST_WAIT_LOG", &waits);
    Stream::start(&mut command).finish(
        vec![caused(
            refused(
                "connected_devices_refused",
                &PairError::WaitsForAnother.to_string(),
            ),
            "already_waiting",
            "wait",
            None,
        )],
        3,
    );
    replay.finish_script();
    server.finish();
    assert_eq!(
        asked_of_connected_devices(&replay),
        ["material", "material"]
    );
    assert_eq!(fs::read_to_string(waits).unwrap(), "3\n");
    assert_eq!(fs::read(&replay.run.registration).unwrap(), saved);
}

/// The account refused the saved request for good. Meanwhile another program made a request of
/// its own, or Connected Devices doesn't say what it waits for. Nothing of that is dropped.
#[test]
fn a_refused_request_does_not_stop_the_join_of_another_one() {
    let another = json!({"state": "pending", "enrollment_id": "01K00000000000000000000F98"});
    let mut by_hand = join_error("status", Value::Null, 3, "fed_join_refused", "waits");
    by_hand["reply"]["error"]["detail"] = json!({"reason": "already_waiting"});
    for status in [
        step("status", Value::Null, another),
        step("status", Value::Null, json!({"state": "pending"})),
        by_hand,
        join_error("status", Value::Null, 4, "not_running", "stopped"),
    ] {
        let replay = with_two_keys(SECOND_KEY_ID);
        let server = StandIn::new(vec![repeat().refusal(409, "enroll_conflict")]);
        save_lost_request(&replay, &server.base, after_the_challenge_expired());
        Stream::start(&mut replay.command(&server.base, vec![status], Some(ACCOUNT)))
            .finish(vec![resumed(), already_on_account()], 1);
        replay.finish_script();
        server.finish();
        assert_eq!(asked_of_connected_devices(&replay), ["status"]);
        assert!(!replay.run.registration.exists());
    }
}

/// A sign-in without --pair came after the pair request, and its answer was lost, too. Only when
/// the account has answered it, it stands in the place of the pair request.
#[test]
fn a_later_sign_in_without_an_answer_does_not_replace_the_pair_request() {
    let replay = PairReplay::new();
    let recover = || Step::new("POST", "/v1/machine/keys/recover/challenge", Value::Null);
    let server = StandIn::new(vec![
        recover().disconnect(),
        recover().refusal(404, "enrollment_not_found"),
    ]);
    save_lost_request(&replay, &server.base, machine::now_ms() - DAY_MS);
    let saved = fs::read(&replay.run.registration).unwrap();
    let mut machine = Machine::load(&replay.run.paths.machine).unwrap();
    machine.enrollment_jti = Some("01ARZ3NDEKTSV4RRFFQ69G5FA1".into());
    machine.save(&replay.run.paths.machine).unwrap();
    for (code, recovering) in [("transport_error", true), ("nothing_to_resume", false)] {
        let mut command = replay.command(&server.base, vec![], None);
        let output = output_of(command.arg("--resume"));
        let shown = String::from_utf8(output.stdout).unwrap();
        assert!(shown.contains(code), "{shown}");
        assert_eq!(fs::read(&replay.run.registration).unwrap(), saved);
        let machine = Machine::load(&replay.run.paths.machine).unwrap();
        assert_eq!(machine.enrollment_jti.is_some(), recovering);
    }
    server.finish();
}

/// A clock that was set back says nothing about the age of the request, so the service is
/// asked. If it forgot the sign-in by now, it can still have accepted the request.
#[test]
fn a_request_from_the_future_is_sent_again() {
    let replay = PairReplay::new();
    let refused = vec![repeat().refusal(401, "auth_failed")];
    joins(&replay, refused, machine::now_ms() + 3_600_000);
    assert_eq!(vault_keys(&replay), json!([MACHINE_KEY_ID]));

    let replay = PairReplay::new();
    let answered = Step::new("POST", "/v1/device/pair", replay.registered())
        .expect(|request| assert_eq!(request.raw_body, SAVED_BODY));
    let mut steps = vec![answered];
    steps.extend(replay.collect_steps());
    let server = StandIn::new(steps);
    save_lost_request(&replay, &server.base, machine::now_ms() + 3_600_000);
    let script = vec![replay.adopt(), replay.status("active")];
    Stream::start(&mut replay.command(&server.base, script, Some(ACCOUNT)))
        .finish(vec![resumed(), done()], 0);
    replay.finish_script();
    server.finish();
    assert_joined(&replay);
}

/// Nobody can say after a day what became of the first try, so the person isn't told that it
/// failed.
#[test]
fn a_person_reads_that_an_old_first_try_may_have_arrived() {
    let replay = PairReplay::new();
    let server = StandIn::new(vec![Step::new(
        "POST",
        "/v1/machine/enroll/start",
        Value::Null,
    )
    .refusal(503, "authentication_unavailable")]);
    save_lost_request(&replay, &server.base, machine::now_ms() - DAY_MS);
    let script = vec![replay.material(&server.base)];
    let output = interactive::run_in_terminal(&replay, &server.base, script, "2\n1\n");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(stdout.matches(FIRST_TRY_UNKNOWN).count(), 1, "{stdout}");
    assert!(!stdout.contains(FIRST_TRY_LOST), "{stdout}");
    replay.finish_script();
    server.finish();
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
    let script = vec![replay.material(&server.base)];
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
        vec![],
        vec![no_copy(), replay.proofs(), cancel()],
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
    Stream::start(&mut replay.command(&server.base, drops_keys(), Some(ACCOUNT)))
        .finish(vec![resumed(), already_on_account()], 1);
    replay.finish_script();
    server.finish();
    assert!(!replay.run.registration.exists());

    Fresh::new(&replay, true, join_steps(&replay)).run(
        &replay,
        vec![
            no_copy(),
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

/// Somebody cancelled the request, so nothing starts again before the person has read that.
#[test]
fn a_cancelled_request_ends_the_run_and_the_next_one_joins_with_the_next_key() {
    let replay = with_two_keys(SECOND_KEY_ID);
    let server = StandIn::new(vec![repeat().refusal(409, "enrollment_cancelled")]);
    save_lost_request(&replay, &server.base, after_the_challenge_expired());
    let cancelled = "This computer's request was cancelled, and cancellation is final. Run `ck account login` to start a new request.";
    Stream::start(&mut replay.command(&server.base, drops_keys(), Some(ACCOUNT))).finish(
        vec![caused(
            refused("enrollment_cancelled", cancelled),
            "enrollment_cancelled",
            "sign_in",
            "yes",
        )],
        3,
    );
    replay.finish_script();
    server.finish();
    assert!(!replay.run.registration.exists());
    assert_eq!(vault_keys(&replay), json!([MACHINE_KEY_ID, SECOND_KEY_ID]));

    Fresh::new(&replay, true, join_steps(&replay)).run(
        &replay,
        vec![
            no_copy(),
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
        let mut script = vec![no_copy(), replay.proofs(), replay.adopt()];
        let mut events = vec![];
        if !active {
            script.push(replay.status("pending"));
            events.extend([code_event(), approval_wait()]);
        }
        script.push(replay.status("active"));
        events.push(done());
        fresh.run_after(&replay, vec![], script, Some(ACCOUNT), events, 0);
        assert_joined(&replay);
        let machine = Machine::load(&replay.run.paths.machine).unwrap();
        assert_eq!(machine.signin_method.as_deref(), Some("github"));
    }
}

/// The same, but the run that signed in with the other method stopped before its reply.
#[test]
fn a_repeat_that_gets_the_first_request_back_finishes_it_in_the_same_run() {
    for saved in [Some("google"), None] {
        let replay = PairReplay::new();
        let mut steps = vec![
            Step::new("POST", "/v1/device/pair", replay.registered())
                .expect(|request| assert_eq!(request.raw_body, SAVED_BODY)),
            replay.pending_poll(),
        ];
        steps.extend(replay.collect_steps());
        let server = StandIn::new(steps);
        save_lost_request(&replay, &server.base, after_the_challenge_expired());
        let mut machine = Machine::load(&replay.run.paths.machine).unwrap();
        machine.signin_method = saved.map(str::to_owned);
        machine.save(&replay.run.paths.machine).unwrap();
        let script = vec![
            replay.adopt(),
            replay.status("pending"),
            replay.status("active"),
        ];
        Stream::start(&mut replay.command(&server.base, script, Some(ACCOUNT)))
            .finish(vec![resumed(), code_event(), approval_wait(), done()], 0);
        replay.finish_script();
        server.finish();
        assert_joined(&replay);
        let machine = Machine::load(&replay.run.paths.machine).unwrap();
        assert_eq!(machine.signin_method.as_deref(), Some("github"));
    }
}

#[test]
fn a_temporary_fault_keeps_the_saved_request() {
    let unconfirmed = || PairError::ReplyUnconfirmed(None).to_string();
    for (status, code, message, wait, cause, group) in [
        (
            403,
            "account_not_active",
            unconfirmed(),
            None,
            "pair_reply_unconfirmed",
            "connection",
        ),
        (
            500,
            "internal",
            unconfirmed(),
            None,
            "pair_reply_unconfirmed",
            "connection",
        ),
        // A code that this program doesn't know at this place can still name a wait.
        (
            503,
            "account_check_unavailable",
            unconfirmed(),
            Some(37),
            "pair_reply_unconfirmed",
            "connection",
        ),
        (
            503,
            "approval_unavailable",
            PairError::NotReady(None).to_string(),
            Some(60),
            "pair_request_held",
            "wait",
        ),
        (
            429,
            "rate_limited",
            PairError::TooManyRequests(None).to_string(),
            Some(37),
            "rate_limited",
            "wait",
        ),
    ] {
        let replay = PairReplay::new();
        let mut refusal = repeat().refusal(status, code);
        let mut line = caused(
            refused("pair_reply_unconfirmed", &message),
            cause,
            group,
            "unknown",
        );
        if let Some(seconds) = wait {
            refusal = refusal.header("Retry-After", seconds.to_string());
            line["retry_after_s"] = json!(seconds);
        }
        let server = StandIn::new(vec![refusal]);
        save_lost_request(&replay, &server.base, after_the_challenge_expired());
        let saved = fs::read(&replay.run.registration).unwrap();
        Stream::start(&mut replay.command(&server.base, vec![], Some(ACCOUNT)))
            .finish(vec![resumed(), line], 1);
        replay.finish_script();
        server.finish();
        assert_eq!(fs::read(&replay.run.registration).unwrap(), saved, "{code}");
    }
}

/// An app gets the wait as a member. A person reads it as a line of its own.
#[test]
fn a_person_reads_how_long_a_repeated_request_has_to_wait() {
    for (status, code, error) in [
        (429, "rate_limited", PairError::TooManyRequests(None)),
        (
            503,
            "account_check_unavailable",
            PairError::ReplyUnconfirmed(None),
        ),
        (503, "approval_unavailable", PairError::NotReady(None)),
    ] {
        let replay = PairReplay::new();
        let server = StandIn::new(vec![repeat()
            .refusal(status, code)
            .header("Retry-After", "37")]);
        save_lost_request(&replay, &server.base, after_the_challenge_expired());
        let output = interactive::run_in_terminal(&replay, &server.base, vec![], "");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{stderr}");
        assert!(stderr.contains(&error.to_string()), "{stderr}");
        assert_eq!(stderr.matches("wait 37 seconds").count(), 1, "{stderr}");
        if code == "approval_unavailable" {
            assert!(
                stderr.contains("two accounts are being linked to one"),
                "{stderr}"
            );
            assert!(!stderr.contains("may have been accepted"), "{stderr}");
        }
        assert!(replay.run.registration.exists());
        server.finish();
    }
}

/// The service counts the waiting requests only after it has looked for this one, so a full
/// queue is a final answer, also to a repeat. Nothing may then be called unfinished.
#[test]
fn a_full_queue_says_what_to_do_and_keeps_no_request() {
    let full = || {
        let mut line = caused(refused("service_refused", "Too many devices are waiting to join this account, so this computer wasn't added. On one of your computers, run `ck account devices list`, then approve or cancel a waiting request. Then sign in here again."), "too_many_waiting", "limit", None);
        line["retry_after_s"] = json!(60);
        line
    };
    let replay = PairReplay::new();
    let steps = vec![
        replay.challenge_step(replay.challenge()),
        replay
            .pair_step()
            .refusal(429, "pending_limit")
            .header("Retry-After", "60"),
    ];
    Fresh::new(&replay, true, steps).run(
        &replay,
        vec![no_copy(), replay.proofs(), cancel()],
        Some(ACCOUNT),
        vec![full()],
        1,
    );
    assert!(!replay.run.registration.exists());

    let replay = PairReplay::new();
    let server = StandIn::new(vec![repeat()
        .refusal(429, "pending_limit")
        .header("Retry-After", "60")]);
    save_lost_request(&replay, &server.base, after_the_challenge_expired());
    Stream::start(&mut replay.command(&server.base, drops_keys(), Some(ACCOUNT)))
        .finish(vec![resumed(), full()], 1);
    replay.finish_script();
    assert!(!replay.run.registration.exists());
    super::finish::status_json(&replay, &server, "status_none");
    server.finish();
}

/// Without --pair a recovery ID is saved before the request goes out. Only an answer that
/// leaves open whether the account has the key may keep it.
#[test]
fn a_plain_login_is_unfinished_only_if_the_account_may_have_the_key() {
    for (status, code, sample) in [
        (429, "pending_limit", "status_none"),
        (429, "rate_limited", "status_none"),
        (409, "key_limit", "status_none"),
        (500, "internal_error", "status_unknown"),
    ] {
        let replay = PairReplay::new();
        let keys = Step::new("POST", "/v1/machine/keys", Value::Null)
            .refusal(status, code)
            .header("Retry-After", "60");
        let fresh = Fresh::build_plain(&replay, vec![], vec![keys]);
        let output = plain_login(&replay, &fresh.server.base, &fresh.completion_code);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{stderr}");
        assert_eq!(stderr.matches("wait 60 seconds").count(), 1, "{stderr}");
        if code == "pending_limit" {
            assert!(
                stderr.contains("Too many devices are waiting to join this account."),
                "{stderr}"
            );
        }
        super::finish::status_json(&replay, &fresh.server, sample);
        fresh.server.finish();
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
        drops_keys(),
        vec![no_copy(), replay.proofs(), cancel()],
        Some(ACCOUNT),
        vec![refused("service_refused", "The account service refused this computer's new join request as well, so this computer has not joined [auth_failed]. Nothing is left waiting; run `ck account login --pair` again later to start over.")],
        1,
    );
    assert!(!replay.run.registration.exists());
}

/// Another sign-in can't help now, so the run ends, but the request is gone and can't stop a
/// later run.
#[test]
fn a_final_answer_drops_the_saved_request_without_a_new_sign_in() {
    let cooldown = json!({"error": "enrollment_cooldown", "retry_after_s": 5 * 3600});
    let replay = PairReplay::new();
    let mut line = caused(refused("service_refused", "An earlier request to join this computer was cancelled or declined. The account accepts a new one in 5 hours. Run the same command again then."), "enrollment_cooldown", "wait", None);
    line["retry_after_s"] = cooldown["retry_after_s"].clone();
    let server = StandIn::new(vec![repeat().status(429).raw_reply(cooldown.to_string())]);
    save_lost_request(&replay, &server.base, after_the_challenge_expired());
    Stream::start(&mut replay.command(&server.base, drops_keys(), Some(ACCOUNT)))
        .finish(vec![resumed(), line], 1);
    replay.finish_script();
    server.finish();
    assert!(!replay.run.registration.exists());
    assert_eq!(vault_keys(&replay), json!([MACHINE_KEY_ID]));
}

/// A person reads the wait once, in hours. The service also sends it in seconds, in a header.
#[test]
fn the_wait_after_a_cancellation_is_told_once_and_in_hours() {
    let replay = PairReplay::new();
    let cooldown = json!({"error": "enrollment_cooldown", "retry_after_s": 86_285});
    let server = StandIn::new(vec![repeat()
        .status(429)
        .raw_reply(cooldown.to_string())
        .header("Retry-After", "86285")]);
    save_lost_request(&replay, &server.base, after_the_challenge_expired());
    let output = interactive::run_in_terminal(&replay, &server.base, drops_keys(), "");
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "ck account: An earlier request to join this computer was cancelled or declined. The account accepts a new one in 24 hours. Run the same command again then.\n"
    );
    assert!(!String::from_utf8_lossy(&output.stdout).contains("86285"));
    replay.finish_script();
    server.finish();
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
fn a_blank_completion_code_preserves_an_earlier_request_and_its_keys() {
    let replay = PairReplay::new();
    let server = StandIn::new(vec![interactive::paste_start(&replay)]);
    save_lost_request(&replay, &server.base, machine::now_ms() - DAY_MS);
    let saved = fs::read(&replay.run.registration).unwrap();
    let output = interactive::run_in_terminal(
        &replay,
        &server.base,
        vec![replay.material(&server.base)],
        "2\n1\n\n",
    );
    server.finish();
    replay.finish_script();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr)
        .contains("Sign-in stopped. No completion code was sent."));
    assert_eq!(fs::read(&replay.run.registration).unwrap(), saved);
    joins(&replay, vec![], machine::now_ms() - DAY_MS);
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
    let mut script = drops_keys();
    script.extend([replay.material(&server.base), cancel()]);
    let output = interactive::run_in_terminal(&replay, &server.base, script, "2\n1\n");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(stdout.matches(FIRST_TRY_LOST).count(), 1, "{stdout}");
    replay.finish_script();
    server.finish();
}

/// `ck account login` without --pair, its browser step answered by pasting a code.
pub(super) fn plain_login(replay: &PairReplay, base: &str, code: &str) -> Output {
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
    // A run that ends early may not read this.
    let _ = writeln!(stdin, "{code}");
    drop(stdin);
    finished(child)
}

/// Neither code tells whether the computer is still in the other account. The next
/// sign-in gets a new key either way, so the person is not stuck after removing it there.
const KEY_TAKEN: [&str; 2] = ["key_already_enrolled", "enrollment_conflict"];

pub(super) fn key_taken_text(command: &str) -> String {
    format!("This computer's key already belongs to a CortexKit account. If this computer is still in another account, remove it there. Then run `{command}` again.")
}

#[test]
fn a_login_without_pair_starts_again_too_and_stops_at_a_key_an_account_has() {
    for code in KEY_TAKEN {
        let replay = with_two_keys(MACHINE_KEY_ID);
        let fresh = Fresh::build_plain(
            &replay,
            vec![repeat().refusal(401, "auth_failed")],
            vec![Step::new("POST", "/v1/machine/keys", Value::Null).refusal(409, code)],
        );
        save_lost_request(&replay, &fresh.server.base, after_the_challenge_expired());
        fs::write(replay.script_path(), json!(drops_keys()).to_string()).unwrap();
        let output = plain_login(&replay, &fresh.server.base, &fresh.completion_code);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stdout.contains(FIRST_TRY_LOST), "{stdout}\n{stderr}");
        assert_eq!(output.status.code(), Some(1));
        assert!(
            stderr.contains(&key_taken_text("ck account login")),
            "{stderr}"
        );
        replay.finish_script();
        fresh.server.finish();
        assert!(!replay.run.registration.exists());
        assert_next_sign_in_uses_the_second_key(&replay);
    }
}

fn assert_next_sign_in_uses_the_second_key(replay: &PairReplay) {
    assert_eq!(vault_keys(replay), json!([MACHINE_KEY_ID, SECOND_KEY_ID]));
    let machine = Machine::load(&replay.run.paths.machine).unwrap();
    assert_eq!(machine.vault_key_id.as_deref(), Some(SECOND_KEY_ID));
    assert!(machine.key_id.is_none() && machine.enrollment_jti.is_none());
}

/// No machine.json: the newest key in the vault is used, whichever account it was in.
#[test]
fn a_pair_login_with_a_key_from_another_account_stops_and_prepares_a_new_key() {
    for code in KEY_TAKEN {
        let replay = with_two_keys(MACHINE_KEY_ID);
        let steps = vec![
            replay.challenge_step(replay.challenge()),
            replay.pair_step().refusal(409, code),
        ];
        Fresh::new(&replay, true, steps).run(
            &replay,
            vec![no_copy(), replay.proofs(), cancel()],
            Some(ACCOUNT),
            vec![refused(
                "service_refused",
                &key_taken_text("ck account login --pair"),
            )],
            1,
        );
        assert!(!replay.run.registration.exists());
        assert_next_sign_in_uses_the_second_key(&replay);
    }
}

/// The service can refuse the key as soon as the sign-in starts. Then nothing is saved on
/// this computer yet, and the next run takes the newest key in the vault.
#[test]
fn a_key_refused_at_the_start_of_the_sign_in_is_replaced_too() {
    let replay = with_two_keys(SECOND_KEY_ID);
    let start =
        |code| Step::new("POST", "/v1/machine/enroll/start", Value::Null).refusal(409, code);
    let server = StandIn::new(vec![start("key_already_enrolled")]);
    let mut material = replay.material(&server.base);
    material["input"]["machine_key_id"] = json!(MACHINE_KEY_ID);
    Stream::start(&mut replay.command(&server.base, vec![material, cancel()], Some(ACCOUNT)))
        .finish(
            vec![refused(
                "service_refused",
                &key_taken_text("ck account login --pair"),
            )],
            1,
        );
    replay.finish_script();
    server.finish();

    Fresh::new(&replay, true, join_steps(&replay)).run(
        &replay,
        vec![
            no_copy(),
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
}

#[test]
fn a_computer_name_is_sent_in_normalization_form_c() {
    let replay = PairReplay::new();
    let sent = "B\u{fc}ro \u{915}\u{93c}\u{9a1}\u{9bc}";
    let server = StandIn::new(vec![Step::new(
        "POST",
        "/v1/machine/enroll/start",
        Value::Null,
    )
    .refusal(503, "authentication_unavailable")
    .expect(move |request| assert_eq!(request.body()["label"], sent))]);
    let script = vec![replay.material(&server.base), cancel()];
    let mut command = replay.command(&server.base, script, Some(ACCOUNT));
    command.env(
        "CK_ACCOUNT_TEST_SYSTEM_NAME",
        " Bu\u{308}ro \u{958}\u{9dc} ",
    );
    let output = command.output().unwrap();
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("authentication_unavailable"),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    replay.finish_script();
    server.finish();
}

/// The join steps of a sign-in whose registration the service refuses.
pub(super) fn refused_join(replay: &PairReplay, status: u16, code: &str) -> Vec<Step> {
    vec![
        replay.challenge_step(replay.challenge()),
        replay.pair_step().refusal(status, code),
    ]
}

#[test]
fn a_retired_key_is_replaced_and_the_same_run_signs_in_once_more() {
    let replay = with_two_keys(SECOND_KEY_ID);
    // Only the recorded key can complete a sign-in, so the retired one is refused at once.
    let earlier = vec![
        Step::new("POST", "/v1/machine/enroll/start", Value::Null).refusal(409, "key_retired")
    ];
    let fresh = new_sign_in(&replay, earlier, join_steps(&replay));
    let mut first_material = replay.material(&fresh.server.base);
    first_material["input"]["machine_key_id"] = json!(MACHINE_KEY_ID);
    fresh.run_after(
        &replay,
        vec![first_material, cancel()],
        vec![
            no_copy(),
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
fn a_saved_request_with_a_retired_key_is_replaced_with_the_next_key() {
    let replay = with_two_keys(SECOND_KEY_ID);
    joins(
        &replay,
        vec![repeat().refusal(409, "key_retired")],
        after_the_challenge_expired(),
    );
    assert_eq!(vault_keys(&replay), json!([MACHINE_KEY_ID, SECOND_KEY_ID]));
}

/// The first refusal answers the join, after a whole sign-in; the second ends the run.
#[test]
fn a_second_retired_key_in_the_same_run_ends_it() {
    let replay = with_two_keys(MACHINE_KEY_ID);
    let mut later = refused_join(&replay, 409, "key_retired");
    later.push(
        Step::new("POST", "/v1/machine/enroll/start", Value::Null).refusal(409, "key_retired"),
    );
    let fresh = Fresh::new(&replay, true, later);
    let mut second_material = replay.material(&fresh.server.base);
    second_material["input"]["machine_key_id"] = json!(SECOND_KEY_ID);
    fresh.run(
        &replay,
        vec![no_copy(), replay.proofs(), cancel(), second_material, cancel()],
        Some(ACCOUNT),
        vec![caused(refused("service_refused", "account service refused the request (409 Conflict). This computer's key was removed from an account and can't be used again. [key_retired]"), "key_retired", "sign_in", None)],
        1,
    );
    assert!(!replay.run.registration.exists());
    assert_eq!(
        vault_keys(&replay),
        json!([
            MACHINE_KEY_ID,
            SECOND_KEY_ID,
            "signing:ck-account-machine:3"
        ]),
        "the next run does not meet the same refusal"
    );
}

/// A sign-in is bound to its key, so a key that is refused only at the join needs a second
/// link in the same run. Apps that show these lines test against the same file.
#[test]
fn a_key_retired_at_the_join_shows_a_second_link() {
    const SECOND_FLOW: &str = "01MCC5RM000000000000000F77";
    let replay = with_two_keys(MACHINE_KEY_ID);
    let token = URL_SAFE_NO_PAD.encode([33; 32]);
    let mut later = refused_join(&replay, 409, "key_retired");
    later.push(
        Step::new("POST", "/v1/machine/enroll/start", Value::Null).reply_with(move |request| {
            let base = format!("http://{}", request.header("host").unwrap());
            // Nobody finishes this sign-in.
            json!({"flow_id": SECOND_FLOW, "open_token": token,
                "approval_url": approval_url(&base, SECOND_FLOW, &token),
                "comparison_phrase": "cdef-0123-4567", "expires_at_ms": machine::now_ms() + 900_000})
        }),
    );
    let fresh = Fresh::new(&replay, true, later);
    let mut lines: Vec<Value> = include_str!("../fixtures/login-pair-json-v1/two-links.jsonl")
        .lines()
        .map(|line| {
            let line = line.replace("https://account.cortexkit.io", &fresh.server.base);
            serde_json::from_str(&line).unwrap()
        })
        .collect();
    let after_the_sign_in = lines.split_off(2);
    // `run` checks the first link and wait against these same values before it signs in.
    assert_eq!(
        lines,
        [
            json!({"event": "link", "url": approval_url(&fresh.server.base, &fresh.flow_id, &fresh.open_token),
                "comparison_phrase": PHRASE, "sensitive": true}),
            json!({"event": "waiting", "for": "sign_in"}),
        ]
    );
    let mut second_material = replay.material(&fresh.server.base);
    second_material["input"]["machine_key_id"] = json!(SECOND_KEY_ID);
    let base = &fresh.server.base;
    let script = vec![
        replay.material(base),
        no_copy(),
        replay.proofs(),
        cancel(),
        second_material,
        cancel(),
    ];
    let mut command = replay.command(base, script, Some(ACCOUNT));
    command.env("CK_ACCOUNT_TEST_SIGN_IN_MS", "15000");
    let mut stream = replay.stream(command);
    fresh.hand_back(&stream);
    stream.finish(after_the_sign_in, 1);
    replay.finish_script();
    fresh.server.finish();
}

#[test]
fn a_retired_key_without_pair_is_replaced_too_and_says_so_once() {
    let replay = with_two_keys(MACHINE_KEY_ID);
    let later = vec![
        Step::new("POST", "/v1/machine/keys", Value::Null).refusal(409, "key_retired"),
        Step::new("POST", "/v1/machine/enroll/start", Value::Null)
            .refusal(503, "authentication_unavailable"),
    ];
    let fresh = Fresh::build_plain(&replay, vec![], later);
    let output = plain_login(&replay, &fresh.server.base, &fresh.completion_code);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let line = "This computer gets a new key, so please sign in once more.";
    assert_eq!(stdout.matches(line).count(), 1, "{stdout}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("[authentication_unavailable]"), "{stderr}");
    let starts: Vec<_> = fresh
        .server
        .requests()
        .iter()
        .filter(|request| request.path == "/v1/machine/enroll/start")
        .map(|request| request.body()["ed25519_pubkey_hex"].clone())
        .collect();
    assert_eq!(starts.len(), 2);
    assert_ne!(starts[0], starts[1], "the second sign-in uses the new key");
    fresh.server.finish();
    assert_next_sign_in_uses_the_second_key(&replay);
}

/// The key in use elsewhere can be the Connected Devices key, so a new vault key would
/// not help and none is made.
#[test]
fn a_computer_that_is_still_in_another_account_stops_and_keeps_its_key() {
    let message = "This computer is still in another CortexKit account. On a computer of that account, look for it with `ck account devices list` and with `ck callosum devices list`, and remove it from both. Then sign in here again.";
    let replay = PairReplay::new();
    Fresh::new(
        &replay,
        true,
        refused_join(&replay, 409, "enrolled_elsewhere"),
    )
    .run(
        &replay,
        vec![no_copy(), replay.proofs(), cancel()],
        Some(ACCOUNT),
        vec![refused("service_refused", message)],
        1,
    );
    assert!(!replay.run.registration.exists());
    assert_eq!(vault_keys(&replay), json!([MACHINE_KEY_ID]));

    let server = StandIn::new(vec![repeat().refusal(409, "enrolled_elsewhere")]);
    save_lost_request(&replay, &server.base, after_the_challenge_expired());
    Stream::start(&mut replay.command(&server.base, drops_keys(), Some(ACCOUNT)))
        .finish(vec![resumed(), refused("service_refused", message)], 1);
    replay.finish_script();
    server.finish();
    assert!(!replay.run.registration.exists());
    assert_eq!(vault_keys(&replay), json!([MACHINE_KEY_ID]));
}

/// An app's sign-in saved this request, and another computer joined first. The browser
/// way then works with the same key, also in a run without the app.
#[test]
fn a_saved_request_that_is_not_the_first_computer_any_more_needs_the_browser() {
    let replay = PairReplay::new();
    joins(
        &replay,
        vec![repeat().refusal(409, "not_first_computer")],
        after_the_challenge_expired(),
    );
    assert_eq!(vault_keys(&replay), json!([MACHINE_KEY_ID]));
}

/// An older version may have saved a request with a name in another form. The new sign-in
/// sends the name in the accepted form, so it can succeed where the repeat can't.
#[test]
fn a_refused_name_is_shown_and_a_saved_request_with_it_is_replaced() {
    let replay = PairReplay::new();
    Fresh::new(&replay, true, refused_join(&replay, 400, "label_invalid")).run(
        &replay,
        vec![no_copy(), replay.proofs(), cancel()],
        Some(ACCOUNT),
        vec![caused(refused("service_refused", "account service refused the request (400 Bad Request). The computer name was refused. [label_invalid]"), "invalid_machine_name", "input", None)],
        1,
    );
    assert!(!replay.run.registration.exists());

    let replay = PairReplay::new();
    joins(
        &replay,
        vec![repeat().refusal(400, "label_invalid")],
        after_the_challenge_expired(),
    );
}

/// The answer is final, so nothing may stay behind that a later run would send again.
#[test]
fn a_full_account_says_what_to_do_and_keeps_no_request() {
    for (code, message) in [
        ("key_limit", "This account has no place left for another computer. On one of its computers, run `ck account devices list`, then `ck account devices remove <name>` for each computer that you no longer use. `ck callosum devices remove` alone doesn't free a place. Then sign in here again."),
        ("enroll_limit", "This account has no place left for another device. On one of its computers, run `ck callosum devices list`, then `ck callosum devices remove <device>` for each computer or phone that you no longer use. Then sign in here again."),
    ] {
        let full = || caused(refused("account_full", message), code, "limit", None);
        let replay = PairReplay::new();
        Fresh::new(&replay, true, refused_join(&replay, 409, code)).run(
            &replay,
            vec![no_copy(), replay.proofs(), cancel()],
            Some(ACCOUNT),
            vec![full()],
            1,
        );
        assert!(!replay.run.registration.exists(), "{code}");

        let replay = PairReplay::new();
        let server = StandIn::new(vec![repeat().refusal(409, code)]);
        save_lost_request(&replay, &server.base, after_the_challenge_expired());
        Stream::start(&mut replay.command(&server.base, drops_keys(), Some(ACCOUNT)))
            .finish(vec![resumed(), full()], 1);
        replay.finish_script();
        server.finish();
        assert!(!replay.run.registration.exists(), "{code}");
    }
}

#[test]
fn an_unknown_conflict_shows_its_code_and_keeps_the_request() {
    let replay = PairReplay::new();
    let mut steps = refused_join(&replay, 409, "later_reason");
    let answer = steps.pop().unwrap().header("Retry-After", "37");
    steps.push(answer);
    let mut line = caused(refused("pair_reply_unconfirmed", "This computer's join request is kept, because the answer to it could not be understood. account service refused the request (409 Conflict). This version of ck account doesn't know the reason. [later_reason] Run `ck account login --pair` again to retry it."), "pair_reply_unconfirmed", "connection", "unknown");
    line["retry_after_s"] = json!(37);
    Fresh::new(&replay, true, steps).run(
        &replay,
        vec![no_copy(), replay.proofs()],
        Some(ACCOUNT),
        vec![line],
        1,
    );
    assert!(replay.run.registration.exists());
    assert_eq!(vault_keys(&replay), json!([MACHINE_KEY_ID]));

    let replay = PairReplay::new();
    let keys = Step::new("POST", "/v1/machine/keys", Value::Null).refusal(409, "later_reason");
    let fresh = Fresh::build_plain(&replay, vec![], vec![keys]);
    let output = plain_login(&replay, &fresh.server.base, &fresh.completion_code);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("This version of ck account doesn't know the reason. [later_reason]"),
        "{stderr}"
    );
    fresh.server.finish();
    assert_eq!(vault_keys(&replay), json!([MACHINE_KEY_ID]));
}

#[test]
fn a_request_whose_sign_in_is_too_old_by_now_is_replaced_by_a_new_sign_in() {
    let replay = PairReplay::new();
    joins(
        &replay,
        vec![repeat().refusal(403, "signin_context_required")],
        after_the_challenge_expired(),
    );
    assert_eq!(vault_keys(&replay), json!([MACHINE_KEY_ID]));
}
